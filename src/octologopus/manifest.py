"""Verify that signature files match the reviewed manifest.

The manifest lists each signature file with its SHA-256 hash, in the same
format as the sha256sum tool. A change to a rule file that was not followed
by an updated manifest makes verification fail.
"""

import hashlib
from pathlib import Path
from typing import Dict, Union

MANIFEST_NAME = "MANIFEST.sha256"
_CHUNK = 1 << 16


class ManifestError(Exception):
    """Raised when signature files do not match the manifest."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _signature_files(folder: Path):
    return sorted(p for p in folder.glob("*.yaml") if p.is_file())


def write_manifest(signature_dir: Union[str, Path]) -> int:
    """Record the current hash of every signature file. Run by hand after review."""
    folder = Path(signature_dir)
    files = _signature_files(folder)
    if not files:
        raise ManifestError(f"no signature files to record in {folder}")
    lines = [f"{_sha256(p)}  {p.name}" for p in files]
    (folder / MANIFEST_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(files)


def read_manifest(signature_dir: Union[str, Path]) -> Dict[str, str]:
    path = Path(signature_dir) / MANIFEST_NAME
    if not path.is_file():
        raise ManifestError(f"manifest missing: {path}")

    entries: Dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise ManifestError(f"{MANIFEST_NAME} line {number} is malformed")
        digest, name = parts
        if name in entries:
            raise ManifestError(f"{MANIFEST_NAME} lists {name} more than once")
        entries[name] = digest.lower()

    if not entries:
        raise ManifestError(f"{MANIFEST_NAME} lists no files")
    return entries


def verify_manifest(signature_dir: Union[str, Path]) -> int:
    """Return the number of verified files, or raise ManifestError naming every problem."""
    folder = Path(signature_dir)
    expected = read_manifest(folder)
    actual = {p.name: p for p in _signature_files(folder)}

    problems = []
    for name, digest in expected.items():
        if name not in actual:
            problems.append(f"{name}: listed in the manifest but missing")
        elif _sha256(actual[name]) != digest:
            problems.append(f"{name}: content changed since the manifest was written")
    for name in actual:
        if name not in expected:
            problems.append(f"{name}: not in the manifest (new rule file)")

    if problems:
        raise ManifestError(
            "signature manifest check failed:\n  " + "\n  ".join(problems)
        )
    return len(expected)