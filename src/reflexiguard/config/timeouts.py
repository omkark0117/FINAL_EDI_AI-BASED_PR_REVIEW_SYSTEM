"""Single source of truth for all ReflexiGuard V2 timeouts.

Values are calibrated from Phase 0 hardware measurements (ADR-001).
No other module may define hardcoded timeout literals.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, model_validator


class TimeoutProfile(BaseModel):
    """Unified monotonic timeout and deadline budget configuration (seconds)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    github_http_sec: float = Field(default=15.0, gt=0.0, le=120.0)
    scanner_default_sec: float = Field(default=30.0, gt=0.0, le=300.0)
    scanner_overrides_sec: dict[str, float] = Field(default_factory=dict)

    llm_connect_sec: float = Field(default=5.0, gt=0.0, le=60.0)
    llm_load_sec: float = Field(default=15.0, gt=0.0, le=180.0)
    llm_prompt_eval_sec: float = Field(default=120.0, gt=0.0, le=600.0)
    llm_ttft_max_sec: float = Field(default=135.0, gt=0.0, le=600.0)
    llm_stall_sec: float = Field(default=20.0, gt=0.0, le=120.0)
    llm_total_cap_sec: float = Field(default=210.0, gt=0.0, le=900.0)

    review_deadline_a1_sec: float = Field(default=60.0, gt=0.0, le=600.0)
    review_deadline_a2_sec: float = Field(default=180.0, gt=0.0, le=1200.0)
    review_deadline_a3_sec: float = Field(default=480.0, gt=0.0, le=3600.0)
    cancel_grace_sec: float = Field(default=3.0, gt=0.0, le=30.0)

    @model_validator(mode="after")
    def _validate_consistency(self) -> TimeoutProfile:
        if self.llm_ttft_max_sec < self.llm_load_sec:
            raise ValueError("llm_ttft_max_sec must be >= llm_load_sec.")
        if self.llm_total_cap_sec < self.llm_ttft_max_sec:
            raise ValueError("llm_total_cap_sec must be >= llm_ttft_max_sec.")
        if not (
            self.review_deadline_a1_sec
            <= self.review_deadline_a2_sec
            <= self.review_deadline_a3_sec
        ):
            raise ValueError("Review deadlines must satisfy A1 <= A2 <= A3.")
        for name, val in self.scanner_overrides_sec.items():
            if val <= 0.0:
                raise ValueError(f"Scanner timeout override for {name!r} must be > 0.")
        return self

    def scanner_timeout(self, scanner_name: str) -> float:
        """Return the configured timeout in seconds for a specific scanner."""
        return self.scanner_overrides_sec.get(scanner_name, self.scanner_default_sec)

    def review_deadline_for_arm(self, arm: str) -> float:
        """Return total review deadline (seconds) for an escalation arm."""
        normalized = arm.upper()
        if normalized in {"A0", "A1", "A4"}:
            return self.review_deadline_a1_sec
        if normalized == "A2":
            return self.review_deadline_a2_sec
        if normalized == "A3":
            return self.review_deadline_a3_sec
        raise ValueError(f"Unknown review arm: {arm!r}")
