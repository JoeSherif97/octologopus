"""Load and validate signature files (YAML rules that identify log types)."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml

from octologopus.manifest import verify_manifest

KNOWN_CHECK_TYPES = frozenset(
    {"magic", "line_regex", "header_line", "field_names", "delimiter"}
)
REQUIRED_KEYS = ("id", "family", "product", "checks", "weight")
OPTIONAL_KEYS = ("record",)


class SignatureError(Exception):
    """Raised when a signature file or entry is invalid."""


@dataclass
class Signature:
    id: str
    family: str
    product: str
    weight: float
    checks: List[Dict[str, Any]]
    record: Optional[str] = None
    source: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


def _fail(source: str, message: str):
    raise SignatureError(f"{source}: {message}")


def _parse_entry(source: str, index: int, raw: Any) -> Signature:
    if not isinstance(raw, dict):
        _fail(source, f"entry #{index} is not a mapping")

    label = raw.get("id") if isinstance(raw.get("id"), str) else f"entry #{index}"

    unknown_keys = set(raw) - set(REQUIRED_KEYS) - set(OPTIONAL_KEYS)
    if unknown_keys:
        _fail(source, f"{label!r} has unknown key(s): {sorted(unknown_keys)}")

    for key in REQUIRED_KEYS:
        if key not in raw:
            _fail(source, f"{label!r} is missing '{key}'")

    for key in ("id", "family", "product"):
        value = raw[key]
        if not isinstance(value, str) or not value.strip():
            _fail(source, f"{label!r}: '{key}' must be a non-empty string")

    weight = raw["weight"]
    if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight <= 0:
        _fail(source, f"{label!r}: 'weight' must be a positive number")

    checks = raw["checks"]
    if not isinstance(checks, list) or not checks:
        _fail(source, f"{label!r}: 'checks' must be a non-empty list")
    for check in checks:
        if not isinstance(check, dict) or "type" not in check:
            _fail(source, f"{label!r}: every check needs a 'type'")
        if check["type"] not in KNOWN_CHECK_TYPES:
            _fail(
                source,
                f"{label!r}: unknown check type {check['type']!r} "
                f"(known: {sorted(KNOWN_CHECK_TYPES)})",
            )

    record = raw.get("record")
    if record is not None and (not isinstance(record, str) or not record.strip()):
        _fail(source, f"{label!r}: 'record' must be a non-empty string when given")

    return Signature(
        id=raw["id"],
        family=raw["family"],
        product=raw["product"],
        weight=float(weight),
        checks=checks,
        record=record,
        source=source,
    )


def load_signatures(directory: Union[str, Path]) -> List[Signature]:
    """Load every *.yaml file in directory, in name order, and validate it."""
    folder = Path(directory)
    if not folder.is_dir():
        raise SignatureError(f"not a directory: {folder}")

    files = sorted(folder.glob("*.yaml"))
    if not files:
        raise SignatureError(f"no signature files (*.yaml) found in {folder}")
    verify_manifest(folder)

    signatures: List[Signature] = []
    seen: Dict[str, str] = {}

    for path in files:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            _fail(path.name, f"invalid YAML: {exc}")

        if not data:
            _fail(path.name, "file has no entries")
        if not isinstance(data, list):
            _fail(path.name, "top level must be a list of entries")

        for index, raw in enumerate(data, start=1):
            sig = _parse_entry(path.name, index, raw)
            if sig.id in seen:
                _fail(path.name, f"duplicate id {sig.id!r} (already in {seen[sig.id]})")
            seen[sig.id] = path.name
            signatures.append(sig)

    return signatures