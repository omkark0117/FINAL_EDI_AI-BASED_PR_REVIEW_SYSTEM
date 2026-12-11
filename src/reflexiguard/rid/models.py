"""Strict immutable Pydantic contracts for Evidence-Verified Project Invariant Engine (EVPI)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class InvariantStatus(StrEnum):
    """Lifecycle states for a distilled project-specific invariant."""

    PENDING_APPROVAL = "pending_approval"
    ACTIVE = "active"
    REJECTED = "rejected"
    REVOKED = "revoked"
    EXPIRED = "expired"


class VerificationOutcome(StrEnum):
    """Explicit deterministic outcomes emitted by language evidence verifiers."""

    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"


class PredicateType(StrEnum):
    """Constrained, non-executable invariant predicate DSL supported by EVPI."""

    PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE = "python_subprocess_const_args_shell_false"
    PYTHON_PARAMETERIZED_SQL = "python_parameterized_sql"
    PYTHON_SCOPED_PATH_VALIDATION = "python_scoped_path_validation"
    C_CPP_ARRAY_BOUNDS_GUARDED = "c_cpp_array_bounds_guarded"
    CPP_RAII_OWNERSHIP = "c_cpp_raii_ownership"
    CPP_POLYMORPHIC_DESTRUCTION = "c_cpp_polymorphic_destruction"
    C_CPP_SAFE_COMMAND_EXECUTION = "c_cpp_safe_command_execution"
    JAVA_PREPARED_STATEMENT_SQL = "java_prepared_statement_sql"
    JAVA_XXE_HARDENED_PARSER = "java_xxe_hardened_parser"
    JAVA_SAFE_COMMAND_EXECUTION = "java_safe_command_execution"
    CONTEXT_IDENTIFIER_GUARD = "context_identifier_guard"
    UNSUPPORTED = "unsupported"


class EvidenceLocation(BaseModel):
    """Concrete source-line range inspected during deterministic verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    file_path: str = Field(min_length=1, max_length=512)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    symbol: str | None = Field(default=None, max_length=200)
    snippet: str = Field(default="", max_length=600)


class EvidenceVerificationResult(BaseModel):
    """Structured language-verifier output shared across Python, C, C++, and Java."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verification_status: VerificationOutcome
    invariant_id: str | None = Field(default=None, max_length=128)
    language: str = Field(default="unknown", max_length=32)
    rule_type: str = Field(default=PredicateType.UNSUPPORTED.value, max_length=128)
    repository: str = Field(default="", max_length=200)
    file_path: str = Field(default="", max_length=512)
    enclosing_symbol: str | None = Field(default=None, max_length=200)
    evidence_locations: tuple[EvidenceLocation, ...] = ()
    evidence_explanation: str = Field(default="", max_length=2000)
    verification_method: str = Field(default="deterministic", max_length=128)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    failure_reason: str | None = Field(default=None, max_length=1000)
    unsupported_reason: str | None = Field(default=None, max_length=1000)
    verification_timestamp: float = Field(default=0.0, ge=0.0)
    source_commit_sha: str | None = Field(default=None, max_length=128)
    code_fingerprint: str = Field(default="", max_length=128)
    verifier_version: str = Field(default="evpi-v1", max_length=64)


class InvariantScope(BaseModel):
    """Machine-checkable applicability predicate bounding invariant suppression."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repo: str = Field(min_length=3, max_length=200)
    rule_ids: tuple[str, ...] = Field(min_length=1)
    path_patterns: tuple[str, ...] = Field(min_length=1)
    categories: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    symbol_pattern: str | None = Field(default=None, max_length=200)
    related_symbol: str | None = Field(default=None, max_length=200)
    ast_guard: str | None = Field(default=None, max_length=120)
    predicate_type: str | None = Field(default=None, max_length=128)
    predicate_parameters: dict[str, Any] = Field(default_factory=dict)
    code_substring: str | None = Field(default=None, max_length=240)
    required_guard_pattern: str | None = Field(default=None, max_length=240)
    severity_ceiling: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"


class FaithfulnessVerification(BaseModel):
    """Verification outcome proving scope safety, evidence grounding, and faithfulness."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    passed: bool
    faithfulness_score: float = Field(ge=0.0, le=1.0)
    scope_safe: bool
    evidence_grounded: bool
    self_consistent: bool
    requires_human_approval: bool = True
    reasons: tuple[str, ...] = ()
    rejected_reason: str | None = None
    verification_status: VerificationOutcome | None = None
    evidence_verification: EvidenceVerificationResult | None = None

    @model_validator(mode="after")
    def _normalize_verification_status(self) -> FaithfulnessVerification:
        if self.verification_status is None:
            inferred = (
                self.evidence_verification.verification_status
                if self.evidence_verification is not None
                else (VerificationOutcome.VERIFIED if self.passed else VerificationOutcome.REJECTED)
            )
            object.__setattr__(self, "verification_status", inferred)
        elif not self.passed and self.verification_status == VerificationOutcome.VERIFIED:
            object.__setattr__(self, "verification_status", VerificationOutcome.REJECTED)
        return self


class DeveloperRebuttal(BaseModel):
    """Sanitized developer rebuttal captured from PR comments, dashboard, or CLI."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rebuttal_id: str = Field(min_length=4, max_length=128)
    repo: str = Field(min_length=3, max_length=200)
    pr_number: int = Field(ge=1)
    finding_fingerprint: str = Field(min_length=4, max_length=128)
    rule_id: str = Field(min_length=1, max_length=128)
    file_path: str = Field(min_length=1, max_length=512)
    line_start: int = Field(ge=1)
    author: str = Field(default="developer", min_length=1, max_length=128)
    rebuttal_text: str = Field(min_length=1, max_length=2000)
    source: Literal["github_reply", "dashboard", "cli"] = "dashboard"
    status: Literal["distilled", "rejected"] = "distilled"
    created_at: float = Field(ge=0.0)


class ProjectInvariant(BaseModel):
    """Persisted structured invariant extracted from a developer rebuttal."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invariant_id: str = Field(min_length=4, max_length=128)
    repo: str = Field(min_length=3, max_length=200)
    title: str = Field(min_length=4, max_length=200)
    rationale: str = Field(min_length=4, max_length=2000)
    extracted_rule: str = Field(min_length=8, max_length=1000)
    source_rebuttal_id: str = Field(min_length=4, max_length=128)
    source_finding_fingerprint: str = Field(min_length=4, max_length=128)
    source_finding_id: str | None = None
    source_pr_number: int = Field(ge=1)
    source_author: str = Field(min_length=1, max_length=128)
    language: str = Field(default="unknown", max_length=32)
    category: str = Field(default="security", max_length=64)
    scope: InvariantScope
    verification: FaithfulnessVerification
    evidence_locations: tuple[EvidenceLocation, ...] = ()
    evidence_fingerprint: str = Field(default="", max_length=128)
    source_commit_sha: str | None = Field(default=None, max_length=128)
    verifier_version: str = Field(default="evpi-v1", max_length=64)
    status: InvariantStatus
    approved_by: str | None = None
    approved_at: float | None = None
    expires_at: float | None = None
    last_validated_at: float | None = None
    revalidation_required: bool = False
    invalidation_reason: str | None = None
    suppression_count: int = Field(default=0, ge=0)
    created_at: float = Field(ge=0.0)
    updated_at: float = Field(ge=0.0)


class SuppressionRecord(BaseModel):
    """Audit trail entry recorded when an active invariant suppresses a matching finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invariant_id: str
    invariant_title: str
    finding_fingerprint: str
    rule_id: str
    file_path: str
    line_start: int = Field(ge=1)
    reason: str
    verification_status: VerificationOutcome = VerificationOutcome.VERIFIED
    code_fingerprint: str = ""
    source_commit_sha: str | None = None


class RevalidationFailureRecord(BaseModel):
    """Fail-open audit record when an active invariant fails revalidation on changed code."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invariant_id: str
    invariant_title: str
    finding_fingerprint: str
    rule_id: str
    file_path: str
    line_start: int = Field(ge=1)
    verification_status: VerificationOutcome
    reason: str
    code_fingerprint: str = ""
    source_commit_sha: str | None = None


class InvariantAuditEntry(BaseModel):
    """Structured audit log row across the full invariant lifecycle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invariant_id: str
    repo: str
    pr_number: int = 0
    event_type: str
    actor: str = "system"
    verification_status: str = ""
    code_fingerprint: str = ""
    commit_sha: str | None = None
    detail: str = ""
    recorded_at: float = Field(default=0.0, ge=0.0)


class DistillationResult(BaseModel):
    """Combined outcome of distilling and verifying a developer rebuttal."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    accepted: bool
    rebuttal: DeveloperRebuttal
    invariant: ProjectInvariant | None = None
    verification: FaithfulnessVerification
