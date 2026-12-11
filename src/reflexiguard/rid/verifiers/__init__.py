"""Shared multi-language deterministic evidence verifier contract for EVPI."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from reflexiguard.core.models import Finding
from reflexiguard.github.diff import infer_language
from reflexiguard.rid.models import (
    EvidenceLocation,
    EvidenceVerificationResult,
    InvariantScope,
    PredicateType,
    VerificationOutcome,
)


@dataclass(frozen=True, slots=True)
class VerificationRequest:
    """Normalized inputs passed to any language-specific deterministic verifier."""

    repo: str
    finding: Finding
    scope: InvariantScope
    file_lines: Sequence[str] | None = None
    invariant_id: str | None = None
    source_commit_sha: str | None = None
    now_ts: float | None = None


class LanguageEvidenceVerifier(Protocol):
    """Contract implemented by each language-specific EVPI evidence verifier."""

    language: str
    verifier_version: str
    supported_predicates: frozenset[str]

    def verify(self, request: VerificationRequest) -> EvidenceVerificationResult:
        """Deterministically verify source evidence for `request.scope`."""


def compute_code_fingerprint(file_lines: Sequence[str] | None, *, fallback: str = "") -> str:
    """Compute a stable SHA-256 fingerprint of inspected source lines."""
    if file_lines:
        joined = "\n".join(str(ln).rstrip() for ln in file_lines)
        return hashlib.sha256(joined.encode("utf-8", errors="replace")).hexdigest()[:24]
    return hashlib.sha256(fallback.encode("utf-8", errors="replace")).hexdigest()[:24]


def extract_snippet(
    file_lines: Sequence[str] | None,
    line_start: int,
    line_end: int | None = None,
    *,
    max_chars: int = 280,
) -> str:
    """Extract a clean bounded source snippet for 1-based line ranges."""
    if not file_lines:
        return ""
    lo = max(1, line_start)
    hi = min(len(file_lines), max(lo, line_end or lo))
    if lo > len(file_lines):
        return ""
    joined = "\n".join(str(file_lines[n - 1]).rstrip() for n in range(lo, hi + 1))
    return joined[:max_chars]


def build_verification_result(
    *,
    request: VerificationRequest,
    status: VerificationOutcome,
    language: str,
    rule_type: str,
    verification_method: str,
    verifier_version: str,
    enclosing_symbol: str | None = None,
    evidence_locations: Sequence[EvidenceLocation] = (),
    evidence_explanation: str = "",
    confidence: float | None = None,
    failure_reason: str | None = None,
    unsupported_reason: str | None = None,
) -> EvidenceVerificationResult:
    """Construct a structured, consistent EvidenceVerificationResult contract."""
    ts = request.now_ts if request.now_ts is not None else time.time()
    # Never fabricate confidence scores when outcome is INCONCLUSIVE or UNSUPPORTED
    out_conf = (
        round(min(1.0, max(0.0, confidence)), 3)
        if confidence is not None
        and status in {VerificationOutcome.VERIFIED, VerificationOutcome.REJECTED}
        else None
    )
    return EvidenceVerificationResult(
        verification_status=status,
        invariant_id=request.invariant_id,
        language=language,
        rule_type=rule_type,
        repository=request.repo,
        file_path=request.finding.file.replace("\\", "/").lstrip("./"),
        enclosing_symbol=enclosing_symbol,
        evidence_locations=tuple(evidence_locations),
        evidence_explanation=evidence_explanation[:2000],
        verification_method=verification_method,
        confidence=out_conf,
        failure_reason=failure_reason[:1000] if failure_reason else None,
        unsupported_reason=unsupported_reason[:1000] if unsupported_reason else None,
        verification_timestamp=ts,
        source_commit_sha=request.source_commit_sha,
        code_fingerprint=compute_code_fingerprint(
            request.file_lines,
            fallback=request.finding.evidence,
        ),
        verifier_version=verifier_version,
    )


def verify_with_language_verifier(request: VerificationRequest) -> EvidenceVerificationResult:
    """Route a VerificationRequest to the appropriate language-specific verifier."""
    from reflexiguard.rid.verifiers.ccpp_verifier import CCppEvidenceVerifier
    from reflexiguard.rid.verifiers.java_verifier import JavaEvidenceVerifier
    from reflexiguard.rid.verifiers.python_verifier import PythonEvidenceVerifier

    lang = infer_language(request.finding.file).lower()
    if request.scope.languages and lang not in {entry.lower() for entry in request.scope.languages}:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language=lang,
            rule_type=request.scope.predicate_type or PredicateType.UNSUPPORTED.value,
            verification_method="cross_language_scope_guard",
            verifier_version="evpi-router-v1",
            failure_reason=(
                f"Language `{lang}` does not match scoped invariant language(s) "
                f"{list(request.scope.languages)}."
            ),
            confidence=0.98,
        )

    predicate = request.scope.predicate_type or PredicateType.CONTEXT_IDENTIFIER_GUARD.value
    if predicate == PredicateType.UNSUPPORTED.value:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.UNSUPPORTED,
            language=lang,
            rule_type=predicate,
            verification_method="unsupported_predicate_guard",
            verifier_version="evpi-router-v1",
            unsupported_reason=(
                "Requested invariant condition does not map to a supported deterministic "
                "verification predicate."
            ),
        )

    verifiers: dict[str, LanguageEvidenceVerifier] = {
        "python": PythonEvidenceVerifier(),
        "c": CCppEvidenceVerifier(language="c"),
        "cpp": CCppEvidenceVerifier(language="cpp"),
        "java": JavaEvidenceVerifier(),
    }
    verifier = verifiers.get(lang)
    if verifier is None:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.UNSUPPORTED,
            language=lang,
            rule_type=predicate,
            verification_method="language_dispatch",
            verifier_version="evpi-router-v1",
            unsupported_reason=(
                f"No EVPI deterministic verifier is available for language `{lang}`."
            ),
        )
    return verifier.verify(request)


__all__ = [
    "LanguageEvidenceVerifier",
    "VerificationRequest",
    "build_verification_result",
    "compute_code_fingerprint",
    "extract_snippet",
    "verify_with_language_verifier",
]
