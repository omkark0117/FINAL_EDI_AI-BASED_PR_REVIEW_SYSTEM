"""Deterministic-first finding deduplicator across overlapping locations and rules."""

from __future__ import annotations

from collections.abc import Sequence

from reflexiguard.core.models import Finding, FindingSource, Severity

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

_SOURCE_PRIORITY: dict[FindingSource, int] = {
    FindingSource.SCANNER: 3,
    FindingSource.MERGED: 2,
    FindingSource.LLM: 1,
}


def _semantic_match(a: Finding, b: Finding) -> bool:
    if a.cwe and b.cwe:
        return a.cwe.strip().upper() == b.cwe.strip().upper()
    return a.category.strip().lower() == b.category.strip().lower()


def _near_span(a: Finding, b: Finding, tolerance: int) -> bool:
    if a.file != b.file:
        return False
    if not _semantic_match(a, b):
        return False
    a_lo = a.line_start - tolerance
    a_hi = a.line_end + tolerance
    return not (b.line_end < a_lo or b.line_start > a_hi)


def _merge_pair(existing: Finding, incoming: Finding) -> Finding:
    existing_rank = (
        _SOURCE_PRIORITY[existing.source],
        _SEVERITY_RANK[existing.severity],
        existing.confidence,
    )
    incoming_rank = (
        _SOURCE_PRIORITY[incoming.source],
        _SEVERITY_RANK[incoming.severity],
        incoming.confidence,
    )
    winner, loser = (existing, incoming) if existing_rank >= incoming_rank else (incoming, existing)

    if loser.rule_id != winner.rule_id and loser.rule_id not in winner.message:
        note = f" [also reported by {loser.rule_id}]"
        if len(winner.message) + len(note) <= 2000:
            winner = winner.model_copy(update={"message": winner.message + note})

    if winner.cwe is None and loser.cwe is not None:
        winner = winner.model_copy(update={"cwe": loser.cwe})

    return winner


def deduplicate_findings(
    findings: Sequence[Finding],
    *,
    line_tolerance: int = 3,
) -> list[Finding]:
    """Deduplicate findings by exact fingerprint and near-location semantic match.

    Deterministic scanner findings take strict precedence over LLM findings
    within the same file (+/- line_tolerance) and matching category/CWE.
    """
    deduped: list[Finding] = []
    seen_fps: dict[str, int] = {}

    # Deterministic findings ordered first so they establish canonical anchors
    ordered = sorted(
        findings,
        key=lambda f: (
            -_SOURCE_PRIORITY[f.source],
            -_SEVERITY_RANK[f.severity],
            f.file,
            f.line_start,
            f.rule_id,
        ),
    )

    for item in ordered:
        if item.fingerprint in seen_fps:
            idx = seen_fps[item.fingerprint]
            deduped[idx] = _merge_pair(deduped[idx], item)
            continue

        matched_idx: int | None = None
        for idx, existing in enumerate(deduped):
            if _near_span(existing, item, line_tolerance):
                matched_idx = idx
                break

        if matched_idx is not None:
            deduped[matched_idx] = _merge_pair(deduped[matched_idx], item)
        else:
            seen_fps[item.fingerprint] = len(deduped)
            deduped.append(item)

    deduped.sort(
        key=lambda f: (
            -_SEVERITY_RANK[f.severity],
            f.file,
            f.line_start,
            f.rule_id,
        )
    )
    return deduped
