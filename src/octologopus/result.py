"""Result model returned by the detector."""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List

UNKNOWN = "unknown"


@dataclass
class Result:
    family: str = UNKNOWN
    product: str = UNKNOWN
    record: str = UNKNOWN
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                f"confidence must be between 0 and 1, got {self.confidence}"
            )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)