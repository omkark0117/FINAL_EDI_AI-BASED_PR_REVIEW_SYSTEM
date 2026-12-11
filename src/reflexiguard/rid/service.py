"""Shared persistence and orchestration service helpers for EVPI & RID workflows."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import Any

from reflexiguard.cache.store import SQLiteStore
from reflexiguard.core.models import (
    ChangedUnit,
    Finding,
    FindingSource,
    FindingTrace,
    Severity,
)
from reflexiguard.github.diff import infer_language
from reflexiguard.rid.distiller import (
    distill_invariant_sync,
    extract_candidate_proposal_with_llm,
)
from reflexiguard.rid.enforcer import enforce_with_revalidation
from reflexiguard.rid.evidence import collect_evidence_context
from reflexiguard.rid.models import (
    DistillationResult,
    InvariantScope,
    InvariantStatus,
    PredicateType,
    ProjectInvariant,
    RevalidationFailureRecord,
    SuppressionRecord,
    VerificationOutcome,
)
from reflexiguard.rid.verifiers import VerificationRequest, verify_with_language_verifier


def dict_to_finding(raw: dict[str, Any], *, stage: str = "rid_lookup") -> Finding | None:
    """Reconstruct a validated Finding contract from a stored findings_preview entry."""
    file_path = str(raw.get("file") or "").strip()
    if not file_path:
        return None
    line_start = max(1, int(raw.get("line_start") or 1))
    line_end = max(line_start, int(raw.get("line_end") or line_start))
    try:
        sev = Severity(str(raw.get("severity") or "LOW").upper())
    except ValueError:
        sev = Severity.LOW
    fallback_src = next(iter(FindingSource))
    try:
        src = FindingSource(str(raw.get("source") or "").lower())
    except ValueError:
        src = fallback_src
    raw_conf = raw.get("confidence")
    conf = min(1.0, max(0.0, float(raw_conf) if isinstance(raw_conf, (int, float)) else 0.7))
    rule_id = str(raw.get("rule_id") or "FINDING")
    return Finding(
        fingerprint=str(raw.get("fingerprint") or f"{rule_id}:{file_path}:{line_start}"),
        source=src,
        rule_id=rule_id,
        category=str(raw.get("category") or "code_quality"),
        severity=sev,
        confidence=conf,
        file=file_path,
        line_start=line_start,
        line_end=line_end,
        cwe=str(raw.get("cwe")) if raw.get("cwe") else None,
        evidence=str(raw.get("evidence") or f"{file_path}:{line_start}"),
        message=str(raw.get("message") or "Detected finding."),
        suggested_fix=str(raw.get("suggested_fix") or "Inspect affected lines."),
        trace=FindingTrace(stage=stage),
    )


def find_finding_in_run_history(
    store: SQLiteStore,
    *,
    repo: str,
    pr_number: int,
    fingerprint: str,
    run_id: str | None = None,
) -> Finding | None:
    """Locate a previously reviewed Finding by fingerprint from SQLite runs."""
    candidates: list[dict[str, Any]] = []
    if run_id:
        one = store.get_run(run_id)
        if one is not None:
            candidates.append(one)
    if not candidates:
        for r in store.list_runs(limit=100):
            if (
                str(r.get("repo") or "").lower() == repo.lower()
                and int(r.get("pr_number") or 0) == pr_number
            ):
                candidates.append(r)

    for run in candidates:
        summary = run.get("summary") or {}
        for item in summary.get("findings_preview") or ():
            if not isinstance(item, dict):
                continue
            item_fp = str(item.get("fingerprint") or "")
            fallback_id = f"{item.get('rule_id')}:{item.get('file')}:{item.get('line_start')}"
            if fingerprint in {item_fp, fallback_id}:
                parsed = dict_to_finding(item)
                if parsed is not None:
                    return parsed
    return None


def load_file_lines_from_run(
    store: SQLiteStore,
    *,
    repo: str,
    pr_number: int,
    file_path: str,
    run_id: str | None = None,
) -> list[str] | None:
    """Recover stored bounded file lines for a run finding from SQLite run history."""
    norm_target = file_path.replace("\\", "/").lstrip("./")
    candidates: list[dict[str, Any]] = []
    if run_id:
        one = store.get_run(run_id)
        if one is not None:
            candidates.append(one)
    if not candidates:
        for r in store.list_runs(limit=100):
            if (
                str(r.get("repo") or "").lower() == repo.lower()
                and int(r.get("pr_number") or 0) == pr_number
            ):
                candidates.append(r)

    for run in candidates:
        summary = run.get("summary") or {}
        sources = summary.get("file_sources_preview")
        if isinstance(sources, dict):
            raw_lines = sources.get(norm_target) or sources.get(file_path)
            if isinstance(raw_lines, list) and raw_lines:
                return [str(ln) for ln in raw_lines]

        sparse: dict[int, str] = {}
        for item in summary.get("findings_preview") or ():
            if not isinstance(item, dict):
                continue
            item_path = str(item.get("file") or "").replace("\\", "/").lstrip("./")
            if item_path != norm_target:
                continue
            for row in item.get("context_lines") or ():
                if isinstance(row, dict) and isinstance(row.get("line"), int) and row["line"] >= 1:
                    sparse[row["line"]] = str(row.get("code") or "")
        if sparse:
            max_line = max(sparse)
            return [sparse.get(n, "") for n in range(1, max_line + 1)]
    return None


def _row_to_invariant(row: dict[str, Any]) -> ProjectInvariant:
    return ProjectInvariant.model_validate(row)


def load_repo_invariants(
    store: SQLiteStore,
    *,
    repo: str,
    status: InvariantStatus | str | None = None,
) -> list[ProjectInvariant]:
    """Load persisted ProjectInvariant objects from SQLite for a repository."""
    status_val = status.value if isinstance(status, InvariantStatus) else status
    rows = store.list_project_invariants(repo=repo, status=status_val, limit=200)
    return [_row_to_invariant(r) for r in rows]


def _persist_distilled_result(
    store: SQLiteStore,
    *,
    distilled: DistillationResult,
) -> DistillationResult:
    store.save_rebuttal(distilled.rebuttal.model_dump(mode="json"))
    if distilled.accepted and distilled.invariant is not None:
        store.upsert_project_invariant(distilled.invariant.model_dump(mode="json"))
    else:
        ev = distilled.verification.evidence_verification
        if ev is not None:
            store.record_invariant_audit(
                invariant_id=ev.invariant_id or distilled.rebuttal.rebuttal_id,
                repo=distilled.rebuttal.repo,
                pr_number=distilled.rebuttal.pr_number,
                event_type=ev.verification_status.value.lower(),
                actor=distilled.rebuttal.author,
                verification_status=ev.verification_status.value,
                code_fingerprint=ev.code_fingerprint,
                commit_sha=ev.source_commit_sha,
                detail=distilled.verification.rejected_reason or ev.evidence_explanation,
            )
    return distilled


def process_and_store_rebuttal(
    store: SQLiteStore,
    *,
    repo: str,
    pr_number: int,
    finding: Finding,
    rebuttal_text: str,
    author: str = "developer",
    source: str = "dashboard",
    file_lines: Sequence[str] | None = None,
    allow_auto_activate_low_risk: bool = False,
    source_commit_sha: str | None = None,
    source_finding_id: str | None = None,
    proposed_predicate_type: str | None = None,
) -> DistillationResult:
    """Distill, verify, and persist a developer rebuttal and resulting invariant."""
    distilled = distill_invariant_sync(
        repo=repo,
        pr_number=pr_number,
        finding=finding,
        rebuttal_text=rebuttal_text,
        author=author,
        source=source,
        file_lines=file_lines,
        allow_auto_activate_low_risk=allow_auto_activate_low_risk,
        source_commit_sha=source_commit_sha,
        source_finding_id=source_finding_id,
        proposed_predicate_type=proposed_predicate_type,
    )
    return _persist_distilled_result(store, distilled=distilled)


async def process_and_store_rebuttal_async(
    store: SQLiteStore,
    *,
    repo: str,
    pr_number: int,
    finding: Finding,
    rebuttal_text: str,
    author: str = "developer",
    source: str = "dashboard",
    file_lines: Sequence[str] | None = None,
    allow_auto_activate_low_risk: bool = False,
    source_commit_sha: str | None = None,
    source_finding_id: str | None = None,
    llm_provider: Any = None,
) -> DistillationResult:
    """Optional async rebuttal processor where LLM proposes candidates but verifier decides."""
    proposed_pred: str | None = None
    if llm_provider is not None:
        ctx = collect_evidence_context(file_lines=file_lines, finding=finding)
        proposal = await extract_candidate_proposal_with_llm(
            llm_provider=llm_provider,
            rebuttal_text=rebuttal_text,
            finding=finding,
            context_snippet=ctx.context_text or finding.evidence,
        )
        proposed_pred = str(proposal.get("predicate_type") or "") or None
    return process_and_store_rebuttal(
        store,
        repo=repo,
        pr_number=pr_number,
        finding=finding,
        rebuttal_text=rebuttal_text,
        author=author,
        source=source,
        file_lines=file_lines,
        allow_auto_activate_low_risk=allow_auto_activate_low_risk,
        source_commit_sha=source_commit_sha,
        source_finding_id=source_finding_id,
        proposed_predicate_type=proposed_pred,
    )


def enforce_stored_invariants(
    store: SQLiteStore | None,
    *,
    run_id: str,
    repo: str,
    pr_number: int,
    findings: Sequence[Finding],
    inline_candidates: Sequence[Finding],
    file_lines_by_path: Mapping[str, Sequence[str]],
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    source_commit_sha: str | None = None,
    revalidation_failures_out: list[RevalidationFailureRecord] | None = None,
) -> tuple[list[Finding], list[Finding], list[SuppressionRecord]]:
    """Apply active repository invariants with live revalidation and fail-open auditing."""
    if store is None or not findings:
        return list(findings), list(inline_candidates), []

    active = load_repo_invariants(store, repo=repo, status=InvariantStatus.ACTIVE)
    if not active:
        return list(findings), list(inline_candidates), []

    now_ts = time.time()
    for inv in active:
        if inv.expires_at is not None and inv.expires_at <= now_ts:
            store.update_project_invariant_status(
                inv.invariant_id,
                status=InvariantStatus.EXPIRED.value,
                approved_by="evpi-enforcer",
                reason="Invariant expiration window elapsed before review.",
            )

    kept_findings, suppressed, failures = enforce_with_revalidation(
        repo=repo,
        findings=findings,
        invariants=active,
        file_lines_by_path=file_lines_by_path,
        units_by_file=units_by_file,
        now_ts=now_ts,
        source_commit_sha=source_commit_sha,
    )

    for fail in failures:
        store.mark_invariant_revalidation_failed(
            invariant_id=fail.invariant_id,
            repo=repo,
            pr_number=pr_number,
            verification_status=fail.verification_status.value,
            reason=fail.reason,
            code_fingerprint=fail.code_fingerprint,
            commit_sha=fail.source_commit_sha,
        )
    if revalidation_failures_out is not None:
        revalidation_failures_out.extend(failures)

    if not suppressed:
        return kept_findings, list(inline_candidates), []

    suppressed_fps = {s.finding_fingerprint for s in suppressed}
    kept_inline = [f for f in inline_candidates if f.fingerprint not in suppressed_fps]
    for rec in suppressed:
        store.record_invariant_suppression(
            run_id=run_id,
            repo=repo,
            pr_number=pr_number,
            invariant_id=rec.invariant_id,
            finding_fingerprint=rec.finding_fingerprint,
            rule_id=rec.rule_id,
            file_path=rec.file_path,
            line_start=rec.line_start,
            reason=rec.reason,
            verification_status=rec.verification_status.value,
            code_fingerprint=rec.code_fingerprint,
            source_commit_sha=rec.source_commit_sha,
        )
    return kept_findings, kept_inline, suppressed


def _resolve_reverify_predicate(scope: InvariantScope, lang: str) -> str | None:
    if scope.predicate_type:
        return scope.predicate_type
    is_py_sub = scope.ast_guard == PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value or (
        lang == "python" and scope.required_guard_pattern == r"shell\s*=\s*False"
    )
    return PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value if is_py_sub else None


def _build_reverify_finding(
    *,
    source_fp: str,
    scope: InvariantScope,
    file_path: str,
    first_line: str,
) -> Finding:
    raw_fp = source_fp or f"{scope.rule_ids[0]}:{file_path}:1"
    safe_fp = raw_fp if len(raw_fp) >= 16 else raw_fp.ljust(16, "0")
    return Finding(
        fingerprint=safe_fp,
        source=FindingSource.DETERMINISTIC,
        rule_id=scope.rule_ids[0] if scope.rule_ids else "FINDING",
        category=scope.categories[0] if scope.categories else "security",
        severity=Severity.LOW,
        confidence=0.8,
        file=file_path,
        line_start=1,
        line_end=1,
        evidence=scope.code_substring or first_line,
        message="Re-verifying persisted invariant source evidence.",
        suggested_fix="Maintain verified invariant safety guard.",
        trace=FindingTrace(stage="evpi_reverify"),
    )


def _resolve_run_commit_sha(
    store: SQLiteStore, *, repo: str, pr_number: int, existing_sha: Any
) -> str | None:
    if existing_sha:
        return str(existing_sha)
    repo_lc = repo.lower()
    for run in store.list_runs(limit=100):
        if (
            str(run.get("repo") or "").lower() == repo_lc
            and int(run.get("pr_number") or 0) == pr_number
            and run.get("head_sha")
        ):
            return str(run["head_sha"])
    return None


def reverify_persisted_invariant(
    store: SQLiteStore,
    *,
    invariant_id: str,
    actor: str = "evpi-verifier",
) -> dict[str, Any] | None:
    """Re-verify a persisted invariant against stored PR source code when available."""
    existing = store.get_project_invariant(invariant_id)
    if existing is None:
        return None

    repo = str(existing.get("repo") or "")
    pr_number = int(existing.get("source_pr_number") or 0)
    source_fp = str(existing.get("source_finding_fingerprint") or "")
    scope = InvariantScope.model_validate(
        existing.get("scope") or {"repo": repo, "rule_ids": ["RULE"], "path_patterns": ["*"]}
    )

    finding = find_finding_in_run_history(
        store, repo=repo, pr_number=pr_number, fingerprint=source_fp
    )
    concrete_paths = [p for p in scope.path_patterns if "*" not in p and "?" not in p]
    file_path = finding.file if finding else (concrete_paths[0] if concrete_paths else "")
    file_lines = (
        load_file_lines_from_run(store, repo=repo, pr_number=pr_number, file_path=file_path)
        if file_path
        else None
    )
    lang = infer_language(file_path).lower() if file_path else "unknown"
    eff_predicate = _resolve_reverify_predicate(scope, lang)
    if not file_lines or not eff_predicate:
        return existing

    target_finding = finding or _build_reverify_finding(
        source_fp=source_fp, scope=scope, file_path=file_path, first_line=file_lines[0]
    )
    commit_sha = _resolve_run_commit_sha(
        store, repo=repo, pr_number=pr_number, existing_sha=existing.get("source_commit_sha")
    )
    updated_scope = scope.model_copy(update={"predicate_type": eff_predicate})
    ev_res = verify_with_language_verifier(
        VerificationRequest(
            repo=repo,
            finding=target_finding,
            scope=updated_scope,
            file_lines=file_lines,
            invariant_id=invariant_id,
            source_commit_sha=commit_sha,
        )
    )
    ctx = collect_evidence_context(file_lines=file_lines, finding=target_finding, window=12)
    anchor_ok = (
        not updated_scope.code_substring
        or updated_scope.code_substring.lower() in ctx.context_text.lower()
    )
    verified_ok = ev_res.verification_status == VerificationOutcome.VERIFIED and anchor_ok
    out_status = (
        VerificationOutcome.VERIFIED
        if verified_ok
        else (ev_res.verification_status if anchor_ok else VerificationOutcome.REJECTED)
    )
    fail_reason = (
        None
        if verified_ok
        else (
            ev_res.failure_reason
            or ev_res.unsupported_reason
            or (
                "Required code anchor is no longer present in stored PR source."
                if not anchor_ok
                else f"Verification failed with `{out_status.value}`."
            )
        )
    )
    prev_ver = dict(existing.get("verification") or {})
    prev_ver.update(
        {
            "passed": verified_ok,
            "verification_status": out_status.value,
            "rejected_reason": fail_reason,
            "evidence_grounded": verified_ok,
            "evidence_verification": ev_res.model_dump(mode="json"),
        }
    )
    return store.update_project_invariant_verification(
        invariant_id,
        verification=prev_ver,
        scope=updated_scope.model_dump(mode="json"),
        language=ev_res.language or lang,
        evidence_locations=[loc.model_dump(mode="json") for loc in ev_res.evidence_locations],
        evidence_fingerprint=ev_res.code_fingerprint,
        source_commit_sha=commit_sha,
        verifier_version=ev_res.verifier_version,
        last_validated_at=ev_res.verification_timestamp,
        revalidation_required=not verified_ok,
        invalidation_reason=fail_reason,
        actor=actor,
        event_type="verified" if verified_ok else "revalidation_failed",
        detail=ev_res.evidence_explanation if verified_ok else str(fail_reason),
    )
