"""Faithfulness, evidence-grounding, and scope verifier for EVPI & RID invariants."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Sequence

from reflexiguard.core.models import Finding
from reflexiguard.github.diff import infer_language
from reflexiguard.rid.evidence import collect_evidence_context
from reflexiguard.rid.models import (
    EvidenceVerificationResult,
    FaithfulnessVerification,
    InvariantScope,
    PredicateType,
    VerificationOutcome,
)
from reflexiguard.rid.verifiers import VerificationRequest, verify_with_language_verifier

PYTHON_SUBPROCESS_AST_GUARD = "python_subprocess_const_args_shell_false"
_BROAD_PATH_PATTERNS = frozenset({"*", "**", "/*", "**/*", "*.*", "*.py", "*.c", "*.cpp", "*.java"})
_SECURITY_CATEGORIES = frozenset({"security", "secret_exposure", "dependency"})
_DISALLOWED_PARAM_KEYS = frozenset(
    {"regex", "script", "code", "eval", "exec", "lambda", "wildcard"}
)


def _is_broad_rule(rule_id: str) -> bool:
    cleaned = rule_id.strip()
    return not cleaned or cleaned in {"*", "ALL", "ANY"} or cleaned.endswith(":*")


def _is_broad_path(pattern: str) -> bool:
    norm = pattern.replace("\\", "/").strip().lstrip("./")
    if not norm or norm in _BROAD_PATH_PATTERNS:
        return True
    return norm in {"src/**", "src/*", "app/**", "app/*"}


def _context_window_text(
    *,
    file_lines: Sequence[str] | None,
    finding: Finding,
    window: int = 12,
) -> str:
    return collect_evidence_context(
        file_lines=file_lines,
        finding=finding,
        window=window,
    ).context_text


def _rejected(
    reason: str,
    *,
    score: float,
    scope_safe: bool,
    evidence_grounded: bool,
    reasons: tuple[str, ...] = (),
    verification_status: VerificationOutcome = VerificationOutcome.REJECTED,
    evidence_verification: EvidenceVerificationResult | None = None,
) -> FaithfulnessVerification:
    return FaithfulnessVerification(
        passed=False,
        faithfulness_score=score,
        scope_safe=scope_safe,
        evidence_grounded=evidence_grounded,
        self_consistent=False,
        requires_human_approval=True,
        reasons=reasons,
        rejected_reason=reason,
        verification_status=verification_status,
        evidence_verification=evidence_verification,
    )


def _check_scope_safety(
    *,
    scope: InvariantScope,
    finding: Finding,
    is_security: bool,
    has_guard: bool,
) -> str | None:
    if any(_is_broad_rule(r) for r in scope.rule_ids):
        return "Invariant rule scope cannot use wildcards or catch-all patterns."
    for key in scope.predicate_parameters:
        if str(key).strip().lower() in _DISALLOWED_PARAM_KEYS:
            return f"Predicate parameter `{key}` is disallowed by deterministic safety policy."
    if finding.category.strip().lower() == "secret_exposure" and (
        any(_is_broad_path(p) or "*" in p for p in scope.path_patterns) or not has_guard
    ):
        return (
            "Secret exposure rebuttals require an exact file path and concrete "
            "non-secret code anchor."
        )
    if is_security and any(_is_broad_path(p) for p in scope.path_patterns):
        return "Security invariants cannot target overly broad repo/source wildcards."
    if not has_guard and any("*" in p for p in scope.path_patterns):
        return "Directory/glob invariants must include a concrete code or guard predicate."
    return None


def _check_text_anchors(
    *,
    scope: InvariantScope,
    finding: Finding,
    file_lines: Sequence[str] | None,
    skip_guard_regex: bool,
) -> tuple[bool, list[str]]:
    ctx_text = _context_window_text(file_lines=file_lines, finding=finding)
    reasons: list[str] = []
    grounded = True
    if scope.code_substring and scope.code_substring.lower() not in ctx_text.lower():
        grounded = False
        reasons.append("code_substring_not_found_in_evidence_or_context")
    if not skip_guard_regex and scope.required_guard_pattern:
        try:
            guard_ok = bool(re.search(scope.required_guard_pattern, ctx_text, re.IGNORECASE))
        except re.error:
            guard_ok = scope.required_guard_pattern.lower() in ctx_text.lower()
        if not guard_ok:
            grounded = False
            reasons.append("required_guard_pattern_not_observed_near_finding")
    return grounded, reasons


def _resolve_effective_predicate(scope: InvariantScope, finding: Finding) -> str | None:
    if scope.predicate_type:
        return scope.predicate_type
    lang = infer_language(finding.file).lower()
    if scope.ast_guard == PYTHON_SUBPROCESS_AST_GUARD or (
        lang == "python" and scope.required_guard_pattern == r"shell\s*=\s*False"
    ):
        return PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value
    return None


_TYPED_SEMANTIC_PREDICATES = frozenset(
    {
        PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value,
        PredicateType.PYTHON_PARAMETERIZED_SQL.value,
        PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value,
        PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
        PredicateType.CPP_RAII_OWNERSHIP.value,
        PredicateType.CPP_POLYMORPHIC_DESTRUCTION.value,
        PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value,
        PredicateType.JAVA_PREPARED_STATEMENT_SQL.value,
        PredicateType.JAVA_XXE_HARDENED_PARSER.value,
        PredicateType.JAVA_SAFE_COMMAND_EXECUTION.value,
    }
)


def _run_typed_language_check(
    *,
    eff_predicate: str,
    scope: InvariantScope,
    finding: Finding,
    file_lines: Sequence[str] | None,
    invariant_id: str | None,
    source_commit_sha: str | None,
    now_ts: float | None,
) -> tuple[EvidenceVerificationResult, FaithfulnessVerification | None]:
    ev_result = verify_with_language_verifier(
        VerificationRequest(
            repo=scope.repo,
            finding=finding,
            scope=scope.model_copy(update={"predicate_type": eff_predicate}),
            file_lines=file_lines,
            invariant_id=invariant_id,
            source_commit_sha=source_commit_sha,
            now_ts=now_ts,
        )
    )
    if ev_result.verification_status == VerificationOutcome.VERIFIED:
        return ev_result, None
    detail = (
        ev_result.failure_reason
        or ev_result.unsupported_reason
        or "Deterministic language verifier could not prove the safety predicate."
    )
    prefix_map = {
        VerificationOutcome.UNSUPPORTED: "Requested invariant verification is unsupported.",
        VerificationOutcome.INCONCLUSIVE: "Proposed invariant could not be verified conclusively.",
    }
    prefix = prefix_map.get(
        ev_result.verification_status,
        "Proposed invariant condition is not supported by the source lines or evidence.",
    )
    score = 0.25 if ev_result.verification_status == VerificationOutcome.REJECTED else 0.35
    rejected = _rejected(
        f"{prefix} ({detail})",
        score=score,
        scope_safe=True,
        evidence_grounded=False,
        reasons=(eff_predicate, ev_result.verification_status.value.lower(), detail),
        verification_status=ev_result.verification_status,
        evidence_verification=ev_result,
    )
    return ev_result, rejected


def _compute_faithfulness_score(
    *,
    scope: InvariantScope,
    rebuttal_text: str,
    ev_result: EvidenceVerificationResult | None,
) -> float:
    score = 0.72 + (0.1 if scope.code_substring else 0.0)
    score += 0.12 if (scope.required_guard_pattern or ev_result is not None) else 0.0
    score += 0.04 if len(rebuttal_text.strip()) >= 32 else 0.0
    if ev_result and ev_result.confidence is not None:
        score = max(score, ev_result.confidence)
    return round(min(1.0, score), 3)


def verify_invariant_faithfulness(
    *,
    scope: InvariantScope,
    rebuttal_text: str,
    finding: Finding,
    file_lines: Sequence[str] | None = None,
    allow_auto_activate_low_risk: bool = False,
    invariant_id: str | None = None,
    source_commit_sha: str | None = None,
    now_ts: float | None = None,
) -> FaithfulnessVerification:
    """Verify scope safety, deterministic language-specific evidence, and consistency."""
    norm_path = finding.file.replace("\\", "/").lstrip("./")
    is_security = finding.category.strip().lower() in _SECURITY_CATEGORIES or (
        finding.severity.value.upper() in {"CRITICAL", "HIGH"}
    )
    has_guard = bool(
        (scope.code_substring and scope.code_substring.strip())
        or (scope.required_guard_pattern and scope.required_guard_pattern.strip())
        or (scope.predicate_type and scope.predicate_type != PredicateType.UNSUPPORTED.value)
    )
    scope_err = _check_scope_safety(
        scope=scope, finding=finding, is_security=is_security, has_guard=has_guard
    )
    if scope_err is not None:
        return _rejected(scope_err, score=0.1, scope_safe=False, evidence_grounded=False)

    rule_match = finding.rule_id in scope.rule_ids or any(
        r.endswith(":") and finding.rule_id.startswith(r) for r in scope.rule_ids
    )
    path_match = any(fnmatch.fnmatchcase(norm_path, p) for p in scope.path_patterns)
    if not rule_match or not path_match:
        return _rejected(
            "Distilled invariant scope does not match the rebutted finding.",
            score=0.2,
            scope_safe=False,
            evidence_grounded=False,
        )

    eff_predicate = _resolve_effective_predicate(scope, finding)
    ev_result: EvidenceVerificationResult | None = None
    reasons: list[str] = []
    if eff_predicate is not None:
        ev_result, err_res = _run_typed_language_check(
            eff_predicate=eff_predicate,
            scope=scope,
            finding=finding,
            file_lines=file_lines,
            invariant_id=invariant_id,
            source_commit_sha=source_commit_sha,
            now_ts=now_ts,
        )
        if err_res is not None:
            return err_res
        reasons.append(f"verified_via:{ev_result.verification_method}")

    text_ok, text_reasons = _check_text_anchors(
        scope=scope,
        finding=finding,
        file_lines=file_lines,
        skip_guard_regex=eff_predicate in _TYPED_SEMANTIC_PREDICATES,
    )
    reasons.extend(text_reasons)
    if not text_ok:
        return _rejected(
            "Proposed invariant condition is not supported by the source lines or evidence.",
            score=0.25,
            scope_safe=True,
            evidence_grounded=False,
            reasons=tuple(reasons),
            verification_status=VerificationOutcome.REJECTED,
            evidence_verification=ev_result,
        )

    score = _compute_faithfulness_score(
        scope=scope, rebuttal_text=rebuttal_text, ev_result=ev_result
    )
    is_exact_file = all("*" not in p and "?" not in p for p in scope.path_patterns)
    requires_approval = not (
        allow_auto_activate_low_risk
        and not is_security
        and is_exact_file
        and has_guard
        and score >= 0.85
    )
    reasons.append("scope_bounded_to_repo_rule_and_path")
    if has_guard:
        reasons.append("verified_guard_anchor_in_code")
    if requires_approval:
        reasons.append("explicit_developer_approval_required")

    return FaithfulnessVerification(
        passed=True,
        faithfulness_score=score,
        scope_safe=True,
        evidence_grounded=True,
        self_consistent=True,
        requires_human_approval=requires_approval,
        reasons=tuple(reasons),
        verification_status=VerificationOutcome.VERIFIED,
        evidence_verification=ev_result,
    )
