"""Read representative samples from a log file: start, middle, and end."""

import gzip
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

DEFAULT_WINDOW = 4096


@dataclass
class Sample:
    path: Path
    size: int
    compressed: bool
    windows: Dict[str, bytes] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


def _open(path: Path, compressed: bool):
    return gzip.open(path, "rb") if compressed else open(path, "rb")


def _decompressed_size(path: Path) -> int:
    total = 0
    with gzip.open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
    return total


def _read_at(path: Path, compressed: bool, offset: int, length: int) -> bytes:
    with _open(path, compressed) as fh:
        fh.seek(offset)
        return fh.read(length)


def sample_file(path, window: int = DEFAULT_WINDOW) -> Sample:
    """Return start, middle, and end windows of the file's content.

    Files of 3 * window bytes or less are read in full as the "full" window.
    """
    if window <= 0:
        raise ValueError(f"window must be positive, got {window}")

    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"not a file: {p}")

    compressed = p.suffix.lower() == ".gz"
    size = _decompressed_size(p) if compressed else p.stat().st_size
    result = Sample(path=p, size=size, compressed=compressed)

    if size == 0:
        result.warnings.append("file is empty; nothing to sample")
        return result

    if size <= 3 * window:
        result.windows["full"] = _read_at(p, compressed, 0, size)
        result.warnings.append(
            f"file is {size} bytes, at most {3 * window}; read in full"
        )
        return result

    middle_offset = (size - window) // 2
    result.windows["start"] = _read_at(p, compressed, 0, window)
    result.windows["middle"] = _read_at(p, compressed, middle_offset, window)
    result.windows["end"] = _read_at(p, compressed, size - window, window)
    return result