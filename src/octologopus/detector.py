"""Score signatures against sample windows and decide the log type."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from octologopus.checks import run_check
from octologopus.result import UNKNOWN, Result
from octologopus.signatures import Signature

DEFAULT_THRESHOLD = 0.7
DEFAULT_MIXED_THRESHOLD = 0.5
WINDOW_NAMES = ("start", "middle", "end", "full")
_TIE_EPSILON = 1e-9

Key = Tuple[str, str, str]


@dataclass
class SignatureScore:
    signature: Signature
    fraction: float
    resemblance: float = 0.0
    evidence: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)


def _windows_for(check: dict, windows: Dict[str, bytes], signature_id: str):
    """Return the (name, data) pairs a check may run on, honoring its 'window' key."""
    scope = check.get("window")
    if scope is None:
        return list(windows.items()), "no samples to test"
    if scope not in WINDOW_NAMES:
        raise ValueError(f"{signature_id}: unknown window {scope!r}")
    if scope in windows:
        return [(scope, windows[scope])], f"window {scope!r} not available"
    if "full" in windows:
        return [("full", windows["full"])], f"window {scope!r} not available"
    return [], f"window {scope!r} not available"


def score_signature(signature: Signature, windows: Dict[str, bytes]) -> SignatureScore:
    """Return the share of checks that match, and the resemblance used for mixed-format warnings.

    A check matches if any allowed window matches. Its resemblance is 1.0 when it
    matches, otherwise the best line ratio it reached in any window (0.0 if none).
    """
    evidence: List[str] = []
    missing: List[str] = []
    matched = 0
    resemblance_total = 0.0

    for check in signature.checks:
        scoped, empty_detail = _windows_for(check, windows, signature.id)
        hit: Optional[Tuple[str, str]] = None
        last_detail = empty_detail
        best_resemblance = 0.0
        for name, data in scoped:
            outcome = run_check(check, data)
            last_detail = outcome.detail
            if outcome.matched:
                best_resemblance = 1.0
                if hit is None:
                    hit = (name, outcome.detail)
            elif outcome.ratio is not None:
                best_resemblance = max(best_resemblance, outcome.ratio)
        resemblance_total += best_resemblance
        if hit is not None:
            matched += 1
            window_name, detail = hit
            evidence.append(f"{signature.id}: {detail} ({window_name} window)")
        else:
            missing.append(f"{signature.id}: {last_detail}")

    total = len(signature.checks)
    return SignatureScore(
        signature,
        matched / total,
        resemblance_total / total,
        evidence,
        missing,
    )


def _key(signature: Signature) -> Key:
    return (signature.family, signature.product, signature.record or UNKNOWN)


def _label(key: Key) -> str:
    return "/".join(key)


def _mixed_warnings(
    best_family: str,
    groups: Dict[Key, List[SignatureScore]],
    mixed_threshold: float,
) -> List[str]:
    """One warning per other family whose resemblance reaches the mixed threshold."""
    strongest: Dict[str, Tuple[float, Key]] = {}
    for key, items in groups.items():
        family = key[0]
        if family == best_family:
            continue
        level = max(item.resemblance for item in items)
        if level >= mixed_threshold:
            if family not in strongest or level > strongest[family][0]:
                strongest[family] = (level, key)
    return [
        f"mixed formats: also resembles {_label(key)} at {level:.2f}"
        for family, (level, key) in sorted(strongest.items())
    ]


def detect(
    signatures: Sequence[Signature],
    windows: Dict[str, bytes],
    threshold: float = DEFAULT_THRESHOLD,
    warnings: Optional[List[str]] = None,
    mixed_threshold: float = DEFAULT_MIXED_THRESHOLD,
) -> Result:
    if not 0.0 < threshold <= 1.0:
        raise ValueError(f"threshold must be in (0, 1], got {threshold}")
    if not 0.0 < mixed_threshold <= 1.0:
        raise ValueError(f"mixed_threshold must be in (0, 1], got {mixed_threshold}")

    notes = list(warnings or [])

    if not windows:
        return Result(warnings=notes + ["no samples to test"])
    if not signatures:
        return Result(warnings=notes + ["no signatures loaded"])

    groups: Dict[Key, List[SignatureScore]] = {}
    for signature in signatures:
        groups.setdefault(_key(signature), []).append(score_signature(signature, windows))

    confidences: Dict[Key, float] = {}
    for key, items in groups.items():
        total_weight = sum(item.signature.weight for item in items)
        weighted = sum(item.signature.weight * item.fraction for item in items)
        confidences[key] = weighted / total_weight

    ranked = sorted(confidences.items(), key=lambda kv: kv[1], reverse=True)
    best_key, best = ranked[0]
    result = Result(confidence=round(best, 4), warnings=notes)

    if best < threshold:
        result.warnings.append(
            f"best candidate {_label(best_key)} scored {best:.2f}, "
            f"below threshold {threshold:.2f}"
        )
        return result

    if len(ranked) > 1 and best - ranked[1][1] < _TIE_EPSILON:
        result.warnings.append(
            f"tie between {_label(best_key)} and {_label(ranked[1][0])}"
        )
        return result

    family, product, record = best_key
    items = groups[best_key]
    result.family = family
    result.product = product
    result.record = record
    result.evidence = [line for item in items for line in item.evidence]
    result.missing = [line for item in items for line in item.missing]
    result.warnings.extend(_mixed_warnings(family, groups, mixed_threshold))
    return result