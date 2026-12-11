"""Deterministic cross-language enforcement & change-revalidation of EVPI invariants."""

from __future__ import annotations

import fnmatch
import re
import time
from collections.abc import Mapping, Sequence

from reflexiguard.core.models import ChangedUnit, Finding
from reflexiguard.github.diff import infer_language
from reflexiguard.rid.evidence import (
    collect_evidence_context,
    inspect_subprocess_safety,
    resolve_enclosing_symbol,
)
from reflexiguard.rid.models import (
    InvariantStatus,
    PredicateType,
    ProjectInvariant,
    RevalidationFailureRecord,
    SuppressionRecord,
    VerificationOutcome,
)
from reflexiguard.rid.verifier import PYTHON_SUBPROCESS_AST_GUARD
from reflexiguard.rid.verifiers import (
    VerificationRequest,
    compute_code_fingerprint,
    verify_with_language_verifier,
)

_SEVERITY_ORDER: dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _enclosing_symbol(units: Sequence[ChangedUnit] | None, line: int) -> str | None:
    if not units:
        return None
    matches = [u for u in units if u.symbol_name and u.line_start <= line <= u.line_end]
    if not matches:
        return None
    return min(matches, key=lambda u: (u.line_end - u.line_start, u.line_start)).symbol_name


def _finding_context_window(
    *,
    finding: Finding,
    file_lines: Sequence[str] | None,
    window: int = 12,
) -> str:
    return collect_evidence_context(
        file_lines=file_lines,
        finding=finding,
        window=window,
    ).context_text


def _matches_scope_metadata(
    *,
    finding: Finding,
    norm_path: str,
    invariant: ProjectInvariant,
    file_lines: Sequence[str] | None,
    units: Sequence[ChangedUnit] | None,
) -> bool:
    scope = invariant.scope
    if _SEVERITY_ORDER.get(finding.severity.value.upper(), 0) > _SEVERITY_ORDER.get(
        scope.severity_ceiling, 4
    ):
        return False
    if not any(
        finding.rule_id == r or (r.endswith(":") and finding.rule_id.startswith(r))
        for r in scope.rule_ids
    ):
        return False
    if not any(fnmatch.fnmatchcase(norm_path, p) for p in scope.path_patterns):
        return False
    if scope.categories and finding.category.strip().lower() not in {
        c.strip().lower() for c in scope.categories
    }:
        return False

    finding_lang = infer_language(norm_path).lower()
    allowed_langs = {entry.lower() for entry in scope.languages if entry.strip()}
    if not allowed_langs and invariant.language and invariant.language != "unknown":
        allowed_langs = {invariant.language.lower()}
    if allowed_langs and finding_lang not in allowed_langs:
        return False

    if scope.symbol_pattern:
        sym = (
            _enclosing_symbol(units, finding.line_start)
            or resolve_enclosing_symbol(file_lines, finding.line_start, file_path=norm_path)
            or ""
        )
        if not fnmatch.fnmatchcase(sym, scope.symbol_pattern):
            return False
    return True


def _validate_invariant_on_source(
    *,
    repo: str,
    finding: Finding,
    norm_path: str,
    invariant: ProjectInvariant,
    file_lines: Sequence[str] | None,
    source_commit_sha: str | None = None,
    now_ts: float | None = None,
) -> tuple[bool, VerificationOutcome, str | None]:
    """Revalidate guard predicates and language evidence on current PR source."""
    scope = invariant.scope
    ctx = _finding_context_window(finding=finding, file_lines=file_lines)
    if scope.code_substring and scope.code_substring.lower() not in ctx.lower():
        return (
            False,
            VerificationOutcome.REJECTED,
            "Required code anchor is no longer present in the changed source.",
        )

    finding_lang = infer_language(norm_path).lower()
    eff_predicate = scope.predicate_type
    if not eff_predicate and (
        scope.ast_guard == PYTHON_SUBPROCESS_AST_GUARD
        or (finding_lang == "python" and scope.required_guard_pattern == r"shell\s*=\s*False")
    ):
        eff_predicate = PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value

    if eff_predicate:
        if eff_predicate == PredicateType.UNSUPPORTED.value:
            return (
                False,
                VerificationOutcome.UNSUPPORTED,
                "Unsupported predicate cannot suppress findings.",
            )
        ev_res = verify_with_language_verifier(
            VerificationRequest(
                repo=repo,
                finding=finding,
                scope=scope.model_copy(update={"predicate_type": eff_predicate}),
                file_lines=file_lines,
                invariant_id=invariant.invariant_id,
                source_commit_sha=source_commit_sha,
                now_ts=now_ts,
            )
        )
        if ev_res.verification_status != VerificationOutcome.VERIFIED:
            reason = (
                ev_res.failure_reason
                or ev_res.unsupported_reason
                or f"Revalidation failed with `{ev_res.verification_status.value}`."
            )
            return False, ev_res.verification_status, reason

        if (
            eff_predicate == PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value
            and scope.related_symbol
            and file_lines
        ):
            sub_report = inspect_subprocess_safety(
                file_lines=file_lines,
                finding=finding,
                symbol_pattern=scope.symbol_pattern,
            )
            allowed_syms = {s.strip() for s in scope.related_symbol.split(",") if s.strip()}
            if allowed_syms and not set(sub_report.call_functions).issubset(allowed_syms):
                return (
                    False,
                    VerificationOutcome.REJECTED,
                    "Subprocess calls shifted outside approved call-site symbols.",
                )
        return True, VerificationOutcome.VERIFIED, None

    if scope.required_guard_pattern:
        try:
            guard_matched = bool(re.search(scope.required_guard_pattern, ctx, re.IGNORECASE))
        except re.error:
            guard_matched = scope.required_guard_pattern.lower() in ctx.lower()
        if not guard_matched:
            return (
                False,
                VerificationOutcome.REJECTED,
                "Required safety guard pattern was modified or removed.",
            )

    return True, VerificationOutcome.VERIFIED, None


def finding_matches_invariant(
    *,
    repo: str,
    finding: Finding,
    invariant: ProjectInvariant,
    file_lines: Sequence[str] | None = None,
    units: Sequence[ChangedUnit] | None = None,
    now_ts: float | None = None,
    source_commit_sha: str | None = None,
) -> bool:
    """Return True strictly when finding satisfies every active invariant predicate."""
    ts = now_ts if now_ts is not None else time.time()
    if invariant.status != InvariantStatus.ACTIVE:
        return False
    if not invariant.verification.passed:
        return False
    if invariant.expires_at is not None and invariant.expires_at <= ts:
        return False
    if invariant.repo.strip().lower() != repo.strip().lower():
        return False

    norm_path = finding.file.replace("\\", "/").lstrip("./")
    if not _matches_scope_metadata(
        finding=finding,
        norm_path=norm_path,
        invariant=invariant,
        file_lines=file_lines,
        units=units,
    ):
        return False

    ok, _, _ = _validate_invariant_on_source(
        repo=repo,
        finding=finding,
        norm_path=norm_path,
        invariant=invariant,
        file_lines=file_lines,
        source_commit_sha=source_commit_sha,
        now_ts=ts,
    )
    return ok


def enforce_with_revalidation(
    *,
    repo: str,
    findings: Sequence[Finding],
    invariants: Sequence[ProjectInvariant],
    file_lines_by_path: Mapping[str, Sequence[str]] | None = None,
    units_by_file: Mapping[str, Sequence[ChangedUnit]] | None = None,
    now_ts: float | None = None,
    source_commit_sha: str | None = None,
) -> tuple[list[Finding], list[SuppressionRecord], list[RevalidationFailureRecord]]:
    """Enforce verified active invariants and emit fail-open revalidation failure records."""
    ts = now_ts if now_ts is not None else time.time()
    active_list = [
        inv
        for inv in invariants
        if inv.status == InvariantStatus.ACTIVE
        and inv.verification.passed
        and (inv.expires_at is None or inv.expires_at > ts)
    ]
    if not active_list:
        return list(findings), [], []

    kept: list[Finding] = []
    suppressed: list[SuppressionRecord] = []
    failures: list[RevalidationFailureRecord] = []

    for finding in findings:
        norm_path = finding.file.replace("\\", "/").lstrip("./")
        lines = (file_lines_by_path or {}).get(norm_path) or (file_lines_by_path or {}).get(
            finding.file
        )
        units = (units_by_file or {}).get(norm_path) or (units_by_file or {}).get(finding.file)
        code_fp = compute_code_fingerprint(lines, fallback=finding.evidence)
        matched_inv: ProjectInvariant | None = None

        for inv in active_list:
            if inv.repo.strip().lower() != repo.strip().lower():
                continue
            if not _matches_scope_metadata(
                finding=finding,
                norm_path=norm_path,
                invariant=inv,
                file_lines=lines,
                units=units,
            ):
                continue

            ok, outcome, fail_reason = _validate_invariant_on_source(
                repo=repo,
                finding=finding,
                norm_path=norm_path,
                invariant=inv,
                file_lines=lines,
                source_commit_sha=source_commit_sha,
                now_ts=ts,
            )
            if ok:
                matched_inv = inv
                break
            failures.append(
                RevalidationFailureRecord(
                    invariant_id=inv.invariant_id,
                    invariant_title=inv.title,
                    finding_fingerprint=finding.fingerprint,
                    rule_id=finding.rule_id,
                    file_path=norm_path,
                    line_start=finding.line_start,
                    verification_status=outcome,
                    reason=fail_reason or "Invariant revalidation failed against updated source.",
                    code_fingerprint=code_fp,
                    source_commit_sha=source_commit_sha,
                )
            )

        if matched_inv is not None:
            suppressed.append(
                SuppressionRecord(
                    invariant_id=matched_inv.invariant_id,
                    invariant_title=matched_inv.title,
                    finding_fingerprint=finding.fingerprint,
                    rule_id=finding.rule_id,
                    file_path=norm_path,
                    line_start=finding.line_start,
                    reason=matched_inv.extracted_rule,
                    verification_status=VerificationOutcome.VERIFIED,
                    code_fingerprint=code_fp,
                    source_commit_sha=source_commit_sha,
                )
            )
        else:
            kept.append(finding)

    return kept, suppressed, failures


def apply_project_invariants(
    *,
    repo: str,
    findings: Sequence[Finding],
    invariants: Sequence[ProjectInvariant],
    file_lines_by_path: Mapping[str, Sequence[str]] | None = None,
    units_by_file: Mapping[str, Sequence[ChangedUnit]] | None = None,
    now_ts: float | None = None,
    source_commit_sha: str | None = None,
) -> tuple[list[Finding], list[SuppressionRecord]]:
    """Filter out findings matched by active verified invariants while logging suppressions."""
    kept, suppressed, _ = enforce_with_revalidation(
        repo=repo,
        findings=findings,
        invariants=invariants,
        file_lines_by_path=file_lines_by_path,
        units_by_file=units_by_file,
        now_ts=now_ts,
        source_commit_sha=source_commit_sha,
    )
    return kept, suppressed
