"""Evaluate the detector against the labeled samples in tests/corpus.

A sample's label is its folder path under tests/corpus. For example,
tests/corpus/linux/syslog/Linux_2k.log has the label linux/syslog, so its
expected family is 'linux' and its expected product is 'syslog'.

Acceptance in 0.1.0 is about the family, which must match exactly. The product
is reported for information only, because product-level rules arrive in 0.2.0.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

import octologopus
from octologopus.detector import detect
from octologopus.result import UNKNOWN
from octologopus.sampler import sample_file
from octologopus.signatures import Signature, load_signatures

HERE = Path(__file__).resolve().parent
CORPUS_ROOT = HERE / "corpus"
SIGNATURE_DIR = Path(octologopus.__file__).parent / "signatures"

# Labels planned for 0.1.0 and 0.2.0. The report lists them even when empty.
PLANNED_LABELS = (
    "windows/evtx",
    "windows/sysmon",
    "windows/security",
    "windows/powershell",
    "linux/syslog",
    "linux/auth",
    "network/zeek",
)
IGNORED_NAMES = frozenset({"SOURCES.md"})
IGNORED_SUFFIXES = (".part",)


@dataclass
class Case:
    path: Path
    label: str
    expected_family: str
    expected_product: Optional[str]
    family: str
    product: str
    confidence: float
    warnings: List[str] = field(default_factory=list)

    @property
    def family_ok(self) -> bool:
        return self.family == self.expected_family

    @property
    def missed(self) -> bool:
        return self.family == UNKNOWN

    @property
    def confident_wrong(self) -> bool:
        return not self.family_ok and not self.missed

    @property
    def product_ok(self) -> bool:
        return self.expected_product is None or self.product == self.expected_product


def discover(root: Path = CORPUS_ROOT) -> List[Path]:
    """Return every sample file inside a label folder. Empty if the root is missing."""
    if not root.is_dir():
        return []
    files: List[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.name in IGNORED_NAMES or path.name.endswith(IGNORED_SUFFIXES):
            continue
        if path.parent == root:
            continue  # files outside a label folder are not evaluated
        files.append(path)
    return files


def label_for(path: Path, root: Path = CORPUS_ROOT) -> str:
    return path.parent.relative_to(root).as_posix()


def evaluate(
    path: Path,
    root: Path = CORPUS_ROOT,
    signatures: Optional[Sequence[Signature]] = None,
) -> Case:
    label = label_for(path, root)
    parts = label.split("/")
    expected_family = parts[0]
    expected_product = parts[1] if len(parts) > 1 else None
    if signatures is None:
        signatures = load_signatures(SIGNATURE_DIR)
    sample = sample_file(path)
    result = detect(signatures, sample.windows, warnings=sample.warnings)
    return Case(
        path=path,
        label=label,
        expected_family=expected_family,
        expected_product=expected_product,
        family=result.family,
        product=result.product,
        confidence=result.confidence,
        warnings=result.warnings,
    )


def evaluate_all(root: Path = CORPUS_ROOT) -> List[Case]:
    signatures = load_signatures(SIGNATURE_DIR)
    return [evaluate(p, root, signatures) for p in discover(root)]


def summarize(cases: Sequence[Case]) -> Dict[str, Dict[str, int]]:
    table: Dict[str, Dict[str, int]] = {}
    for c in cases:
        row = table.setdefault(
            c.label,
            {"total": 0, "family_ok": 0, "missed": 0, "confident_wrong": 0, "product_ok": 0},
        )
        row["total"] += 1
        row["family_ok"] += int(c.family_ok)
        row["missed"] += int(c.missed)
        row["confident_wrong"] += int(c.confident_wrong)
        row["product_ok"] += int(c.product_ok)
    return table


def format_report(cases: Sequence[Case]) -> str:
    table = summarize(cases)
    labels = sorted(set(table) | set(PLANNED_LABELS))
    header = (
        f"{'label':<20}{'files':>7}{'family ok':>11}"
        f"{'missed':>8}{'wrong':>7}{'product ok':>12}"
    )
    rule = "-" * len(header)
    lines = [header, rule]
    totals = {"total": 0, "family_ok": 0, "missed": 0, "confident_wrong": 0, "product_ok": 0}
    for label in labels:
        row = table.get(label)
        if row is None:
            lines.append(f"{label:<20}{0:>7}   no samples yet")
            continue
        for key in totals:
            totals[key] += row[key]
        lines.append(
            f"{label:<20}{row['total']:>7}{row['family_ok']:>11}"
            f"{row['missed']:>8}{row['confident_wrong']:>7}{row['product_ok']:>12}"
        )
    lines.append(rule)
    lines.append(
        f"{'total':<20}{totals['total']:>7}{totals['family_ok']:>11}"
        f"{totals['missed']:>8}{totals['confident_wrong']:>7}{totals['product_ok']:>12}"
    )
    return "\n".join(lines)