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
from reflexiguard.rid.distiller import (
    distill_invariant_sync,
    extract_candidate_proposal_with_llm,
)
from reflexiguard.rid.enforcer import enforce_with_revalidation
from reflexiguard.rid.evidence import collect_evidence_context
from reflexiguard.rid.models import (
    DistillationResult,
    InvariantStatus,
    ProjectInvariant,
    RevalidationFailureRecord,
    SuppressionRecord,
)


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
