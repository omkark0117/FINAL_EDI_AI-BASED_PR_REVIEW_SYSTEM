"""Frozen Pydantic v2 data contracts for ReflexiGuard V2.

All contracts are defined in Phase 1 prior to domain implementation (§6).
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from reflexiguard.config.settings import Settings


class Arm(StrEnum):
    """Finite set of review execution arms."""

    A0_REUSE = "A0"
    A1_STATIC = "A1"
    A2_LIGHT = "A2"
    A3_DEEP = "A3"
    A4_ESCALATE = "A4"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingSource(StrEnum):
    SCANNER = "scanner"
    LLM = "llm"
    MERGED = "merged"


class ReviewStatus(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class AdmissionDecision(StrEnum):
    ALLOW = "ALLOW"
    DEFER = "DEFER"
    DENY = "DENY"


class FileChangeStatus(StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"
    UNCHANGED = "unchanged"
    GENERATED = "generated"
    BINARY = "binary"


class ChangedFile(BaseModel):
    """Metadata and normalized patch summary for one file in a PR."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1)
    previous_path: str | None = None
    status: FileChangeStatus
    language: str = "unknown"
    rename_similarity: float | None = Field(default=None, ge=0.0, le=1.0)
    bytes_size: int = Field(default=0, ge=0)
    added_lines: tuple[int, ...] = ()
    deleted_lines: tuple[int, ...] = ()
    content_sha256: str | None = None
    skip_reason: str | None = None


class PRContext(BaseModel):
    """Immutable pull request context assembled at review start."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    owner: str = Field(min_length=1)
    repo: str = Field(min_length=1)
    pr_number: int = Field(ge=1)
    title: str = ""
    description: str = ""
    author: str = ""
    base_sha: str = Field(min_length=1)
    head_sha: str = Field(min_length=1)
    files: tuple[ChangedFile, ...] = ()
    diff_bytes: int = Field(default=0, ge=0)
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ChangedUnit(BaseModel):
    """Smallest incremental unit of review: (file, hunk-group or function)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    unit_id: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    language: str = "unknown"
    symbol_name: str | None = None
    symbol_kind: str | None = None
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    changed_lines: tuple[int, ...] = ()
    hunk_diff: str = ""
    ast_sha256: str | None = None
    content_sha256: str = ""

    @model_validator(mode="after")
    def _validate_lines(self) -> ChangedUnit:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start.")
        return self


class FindingTrace(BaseModel):
    """Provenance metadata attached to every validated or raw finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: str = Field(min_length=1)
    model: str | None = None
    prompt_version: str | None = None
    cache_hit: bool = False


class Finding(BaseModel):
    """Validated defect finding from static scanners, Reviewer-LLM, or merged."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    fingerprint: str = Field(min_length=16, max_length=128)
    source: FindingSource
    rule_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    file: str = Field(min_length=1)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    evidence: str = Field(max_length=200)
    message: str = Field(min_length=1, max_length=2000)
    suggested_fix: str = Field(default="", max_length=4000)
    cwe: str | None = None
    trace: FindingTrace

    @model_validator(mode="after")
    def _validate_span(self) -> Finding:
        if self.line_end < self.line_start:
            raise ValueError("Finding line_end must be >= line_start.")
        return self


class ScanResult(BaseModel):
    """Output produced by one deterministic scanner on a PR or unit."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scanner: str = Field(min_length=1)
    scanner_version: str = "unknown"
    ruleset_version: str = "v1"
    findings: tuple[Finding, ...] = ()
    duration_sec: float = Field(ge=0.0)
    timed_out: bool = False
    error: str | None = None


class DecisionRecord(BaseModel):
    """Explainability record persisted for every escalation policy decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    unit_id: str = Field(min_length=1)
    current_arm: Arm
    chosen_arm: Arm
    hard_rule_hits: tuple[str, ...] = ()
    features: dict[str, float] = Field(default_factory=dict)
    defect_probs: dict[str, float] = Field(default_factory=dict)
    expected_benefit: float = Field(ge=0.0)
    estimated_cost_sec: float = Field(ge=0.0)
    lambda_shadow_price: float = Field(ge=0.0)
    voi: float
    rationale: str = Field(min_length=1, max_length=500)
    reasons: tuple[str, ...] = ()
    policy_version: str = Field(min_length=1)
    propensity: float = Field(default=1.0, gt=0.0, le=1.0)


class LLMRequest(BaseModel):
    """Bounded request passed to an LLMProvider implementation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    unit_id: str = Field(min_length=1)
    arm: Arm
    model: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    system_prompt: str = Field(min_length=1)
    user_prompt: str = Field(min_length=1)
    json_schema: dict[str, Any]
    num_ctx: int = Field(ge=1024, le=32768)
    num_predict: int = Field(ge=32, le=2048)
    num_thread: int = Field(ge=1, le=32)
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    seed: int = Field(default=42, ge=0)
    keep_alive: str = "10m"
    estimated_prompt_tokens: int = Field(ge=1)

    @model_validator(mode="after")
    def _validate_budget(self) -> LLMRequest:
        if self.estimated_prompt_tokens >= self.num_ctx - self.num_predict:
            raise ValueError(
                "estimated_prompt_tokens must be < num_ctx - num_predict to avoid truncation."
            )
        return self


class LLMResult(BaseModel):
    """Structured response and Ollama performance telemetry for one LLM call."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    unit_id: str = Field(min_length=1)
    model: str = Field(min_length=1)
    raw_text: str = ""
    findings: tuple[Finding, ...] = ()
    total_duration_ns: int = Field(default=0, ge=0)
    load_duration_ns: int = Field(default=0, ge=0)
    prompt_eval_count: int = Field(default=0, ge=0)
    prompt_eval_duration_ns: int = Field(default=0, ge=0)
    eval_count: int = Field(default=0, ge=0)
    eval_duration_ns: int = Field(default=0, ge=0)
    done_reason: str | None = None
    wall_clock_sec: float = Field(default=0.0, ge=0.0)
    repaired_json: bool = False
    truncated: bool = False
    error: str | None = None


class StageResult(BaseModel):
    """Execution telemetry for one pipeline stage."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1)
    arm: Arm | None = None
    status: ReviewStatus
    duration_sec: float = Field(ge=0.0)
    timed_out: bool = False
    reason: str | None = None


class SkippedTask(BaseModel):
    """Explicit record of any skipped stage or unit."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    task: str = Field(min_length=1)
    reason: str = Field(min_length=1)


class ReviewResult(BaseModel):
    """Final immutable result emitted by ReviewOrchestrator."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str = Field(min_length=1)
    pr: PRContext
    status: ReviewStatus
    partial_reasons: tuple[str, ...] = ()
    stages: tuple[StageResult, ...] = ()
    findings: tuple[Finding, ...] = ()
    skipped: tuple[SkippedTask, ...] = ()
    dropped_findings: int = Field(default=0, ge=0)
    timings: dict[str, float] = Field(default_factory=dict)
    decisions: tuple[DecisionRecord, ...] = ()
    escalated_to_human: bool = False
    escalation_reasons: tuple[str, ...] = ()
    category_selection: dict[str, Any] | None = None


__all__ = [
    "AdmissionDecision",
    "Arm",
    "ChangedFile",
    "ChangedUnit",
    "DecisionRecord",
    "FileChangeStatus",
    "Finding",
    "FindingSource",
    "FindingTrace",
    "LLMRequest",
    "LLMResult",
    "PRContext",
    "ReviewResult",
    "ReviewStatus",
    "ScanResult",
    "Settings",
    "Severity",
    "SkippedTask",
    "StageResult",
]
