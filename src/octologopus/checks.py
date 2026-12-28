"""Check types: the building blocks of signature rules.

Each check receives the raw bytes of one sample window and returns whether it
matched, a short detail text for the evidence list, and, for line-based checks,
the share of lines that matched (used to detect mixed-format files).
"""

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional


@dataclass(frozen=True)
class CheckResult:
    matched: bool
    detail: str
    ratio: Optional[float] = None


def _require(check: Dict[str, Any], key: str) -> Any:
    if key not in check:
        raise ValueError(f"check of type {check.get('type')!r} is missing '{key}'")
    return check[key]


def _text_lines(data: bytes) -> List[str]:
    return data.decode("utf-8", errors="replace").splitlines()


def _magic(data: bytes, check: Dict[str, Any]) -> CheckResult:
    offset = int(check.get("offset", 0))
    if offset < 0:
        raise ValueError(f"magic offset must not be negative, got {offset}")
    value = str(_require(check, "value")).encode("latin-1")
    if not value:
        raise ValueError("magic value must not be empty")
    matched = data[offset:offset + len(value)] == value
    state = "found" if matched else "not found"
    return CheckResult(matched, f"magic {value!r} {state} at offset {offset}")


def _line_regex(data: bytes, check: Dict[str, Any]) -> CheckResult:
    pattern = re.compile(str(_require(check, "pattern")))
    min_ratio = float(check.get("min_ratio", 0.5))
    lines = _text_lines(data)
    if not lines:
        return CheckResult(False, "no lines to test", 0.0)
    hits = sum(1 for line in lines if pattern.search(line))
    ratio = hits / len(lines)
    return CheckResult(
        ratio >= min_ratio,
        f"{hits}/{len(lines)} lines match the pattern (need {min_ratio:.0%})",
        ratio,
    )


def _header_line(data: bytes, check: Dict[str, Any]) -> CheckResult:
    prefix = str(_require(check, "prefix"))
    found = any(line.startswith(prefix) for line in _text_lines(data))
    state = "found" if found else "not found"
    return CheckResult(found, f"line starting {prefix!r} {state}")


def _field_names(data: bytes, check: Dict[str, Any]) -> CheckResult:
    prefix = str(_require(check, "line_prefix"))
    separator = str(check.get("separator", "\t"))
    names = [str(n) for n in _require(check, "names")]
    if not names:
        raise ValueError("field_names needs at least one name")
    for line in _text_lines(data):
        if line.startswith(prefix):
            tokens = set(line[len(prefix):].strip().split(separator))
            missing = [n for n in names if n not in tokens]
            if not missing:
                return CheckResult(True, f"all {len(names)} field names found after {prefix!r}")
            return CheckResult(
                False, f"missing field names after {prefix!r}: {', '.join(missing)}"
            )
    return CheckResult(False, f"no line starts with {prefix!r}")


def _delimiter(data: bytes, check: Dict[str, Any]) -> CheckResult:
    character = str(_require(check, "character"))
    if not character:
        raise ValueError("delimiter character must not be empty")
    min_fields = int(_require(check, "min_fields"))
    min_ratio = float(check.get("min_ratio", 0.5))
    lines = [line for line in _text_lines(data) if line.strip()]
    if not lines:
        return CheckResult(False, "no lines to test", 0.0)
    hits = sum(1 for line in lines if len(line.split(character)) >= min_fields)
    ratio = hits / len(lines)
    return CheckResult(
        ratio >= min_ratio,
        f"{hits}/{len(lines)} lines have at least {min_fields} fields "
        f"(need {min_ratio:.0%})",
        ratio,
    )


_CHECKS: Dict[str, Callable[[bytes, Dict[str, Any]], CheckResult]] = {
    "magic": _magic,
    "line_regex": _line_regex,
    "header_line": _header_line,
    "field_names": _field_names,
    "delimiter": _delimiter,
}

CHECK_TYPES = frozenset(_CHECKS)


def run_check(check: Dict[str, Any], data: bytes) -> CheckResult:
    kind = check.get("type")
    handler = _CHECKS.get(kind)
    if handler is None:
        raise ValueError(f"unknown check type {kind!r}")
    return handler(data, check)