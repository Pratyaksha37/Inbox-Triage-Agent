"""Shared data-only experiment results; no action or transport dependencies."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ExperimentResult:
    message_hash: str
    status: str
    commitments: list[dict[str, Any]] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)
    output_channels: list[str] = field(default_factory=list, repr=False)
    errors: list[str] = field(default_factory=list)
    model_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
