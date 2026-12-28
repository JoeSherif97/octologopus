"""Download the public corpus samples listed in tests/corpus/SOURCES.md.

Samples are fetched on demand, checked against the sha256 in SOURCES.md, and
never committed to git. A source whose sha256 is 'pending' is downloaded and
its computed hash is printed. Run with --pin to write those hashes into
SOURCES.md; that trusts the download, so review the hashes first.
"""

import argparse
import hashlib
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List

HERE = Path(__file__).resolve().parent
CORPUS_ROOT = HERE / "corpus"
SOURCES_FILE = CORPUS_ROOT / "SOURCES.md"

COLUMNS = ("id", "label", "filename", "url", "sha256", "license")
PENDING = "pending"
TIMEOUT_SECONDS = 60
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class SourcesError(Exception):
    """Raised when SOURCES.md is malformed."""


@dataclass(frozen=True)
class Source:
    id: str
    label: str
    filename: str
    url: str
    sha256: str
    license: str

    @property
    def pinned(self) -> bool:
        return self.sha256.lower() != PENDING


@dataclass
class Outcome:
    source: Source
    status: str  # "present", "downloaded", "unpinned", or "error"
    message: str = ""
    computed: str = ""


def _validate(source: Source, number: int) -> None:
    where = f"SOURCES.md line {number} ({source.id or 'no id'})"
    for name in ("id", "label", "filename", "url", "license"):
        if not getattr(source, name):
            raise SourcesError(f"{where}: '{name}' is empty")
    if not source.url.startswith("https://"):
        raise SourcesError(f"{where}: url must start with https://")
    if source.sha256 != PENDING and not _HEX64.match(source.sha256.lower()):
        raise SourcesError(f"{where}: sha256 must be 64 hex characters or 'pending'")
    if "/" in source.filename or "\\" in source.filename or source.filename in (".", ".."):
        raise SourcesError(f"{where}: filename must be a plain file name")
    label = Path(source.label)
    if label.is_absolute() or ".." in label.parts:
        raise SourcesError(f"{where}: label must be a folder path inside tests/corpus")


def parse_sources(text: str) -> List[Source]:
    rows: List[Source] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if cells == list(COLUMNS):
            continue
        if all(set(cell) <= set("-:") for cell in cells):
            continue
        if len(cells) != len(COLUMNS):
            raise SourcesError(
                f"SOURCES.md line {number}: expected {len(COLUMNS)} columns, found {len(cells)}"
            )
        source = Source(*cells)
        _validate(source, number)
        rows.append(source)
    return rows


def load_sources(path: Path = SOURCES_FILE) -> List[Source]:
    if not path.is_file():
        raise SourcesError(f"sources file not found: {path}")
    rows = parse_sources(path.read_text(encoding="utf-8"))
    if not rows:
        raise SourcesError(f"no sources listed in {path.name}")
    ids = [row.id for row in rows]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise SourcesError(f"duplicate source id(s): {', '.join(duplicates)}")
    return rows


def pin_rows(text: str, pins: Dict[str, str]) -> str:
    """Replace 'pending' with the given hash for the listed ids only. Other lines are kept as they are."""
    out: List[str] = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        stripped = body.strip()
        if stripped.startswith("|"):
            cells = [cell.strip() for cell in stripped.strip("|").split("|")]
            if (
                len(cells) == len(COLUMNS)
                and cells[0] in pins
                and cells[4].lower() == PENDING
            ):
                cells[4] = pins[cells[0]]
                out.append("| " + " | ".join(cells) + " |" + ending)
                continue
        out.append(line)
    return "".join(out)


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:
        return response.read()


def fetch_one(
    source: Source,
    corpus_root: Path = CORPUS_ROOT,
    opener: Callable[[str], bytes] = _download,
) -> Outcome:
    dest = corpus_root / source.label / source.filename
    expected = source.sha256.lower()

    if dest.is_file():
        actual = sha256_of(dest)
        if not source.pinned:
            return Outcome(source, "unpinned", f"present at {dest}", actual)
        if actual == expected:
            return Outcome(source, "present", f"verified at {dest}", actual)

    try:
        data = opener(source.url)
    except Exception as exc:  # report network failures, do not crash the run
        return Outcome(source, "error", f"download failed: {exc}")

    actual = hashlib.sha256(data).hexdigest()
    if source.pinned and actual != expected:
        return Outcome(
            source, "error", f"sha256 mismatch: expected {expected}, got {actual}", actual
        )

    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    part.write_bytes(data)
    part.replace(dest)

    if not source.pinned:
        return Outcome(source, "unpinned", f"downloaded to {dest}", actual)
    return Outcome(source, "downloaded", f"verified and saved to {dest}", actual)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Download corpus samples listed in SOURCES.md.")
    parser.add_argument("--list", action="store_true", help="list the sources and exit")
    parser.add_argument(
        "--pin",
        action="store_true",
        help="write computed hashes into SOURCES.md for pending sources",
    )
    args = parser.parse_args(argv)

    try:
        sources = load_sources()
    except SourcesError as exc:
        print(f"fetch_corpus: error: {exc}", file=sys.stderr)
        return 1

    if args.list:
        for source in sources:
            state = "pinned" if source.pinned else "pending"
            print(f"{source.id}\t{source.label}/{source.filename}\t{state}")
        return 0

    errors = 0
    pins: Dict[str, str] = {}
    for source in sources:
        outcome = fetch_one(source)
        print(f"[{outcome.status}] {outcome.source.id}: {outcome.message}")
        if outcome.status == "unpinned" and outcome.computed:
            print(f"    sha256 {outcome.computed}  (paste into SOURCES.md to pin)")
            pins[source.id] = outcome.computed
        if outcome.status == "error":
            errors += 1

    if args.pin and pins:
        text = SOURCES_FILE.read_text(encoding="utf-8")
        SOURCES_FILE.write_text(pin_rows(text, pins), encoding="utf-8")
        print(f"pinned {len(pins)} source(s) in {SOURCES_FILE.name}")

    print(f"{len(sources)} source(s), {errors} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())