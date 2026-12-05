"""Deterministic-first finding deduplicator across overlapping locations and rules."""

from __future__ import annotations

import re
from collections.abc import Sequence

from reflexiguard.core.models import Finding, FindingSource, Severity

_RULE_CODE_RE = re.compile(r"([a-z]+\d+[a-z0-9]*)$")
_IDENT_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]{2,}")
_TRIVIAL_TOKENS = frozenset({"return", "def", "class", "self", "none", "true", "false", "import"})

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


def _extract_rule_code(rule_id: str) -> str | None:
    tail = rule_id.strip().lower().replace("_", "-")
    for sep in (":", "/"):
        if sep in tail:
            tail = tail.rsplit(sep, 1)[-1]
    m = _RULE_CODE_RE.search(tail)
    return m.group(1) if m else None


def _evidence_tokens(evidence: str) -> set[str]:
    return {t.lower() for t in _IDENT_RE.findall(evidence) if t.lower() not in _TRIVIAL_TOKENS}


def _span_gap(a: Finding, b: Finding) -> int:
    if a.line_end < b.line_start:
        return b.line_start - a.line_end
    if b.line_end < a.line_start:
        return a.line_start - b.line_end
    return 0


def _same_cwe(a: Finding, b: Finding) -> bool:
    return bool(a.cwe and b.cwe and a.cwe.strip().upper() == b.cwe.strip().upper())


def _semantic_match(a: Finding, b: Finding, *, gap: int) -> bool:
    code_a = _extract_rule_code(a.rule_id)
    code_b = _extract_rule_code(b.rule_id)
    if code_a is not None and code_b is not None and code_a != code_b:
        return False

    if a.cwe and b.cwe:
        return a.cwe.strip().upper() == b.cwe.strip().upper()

    if a.category.strip().lower() != b.category.strip().lower():
        return False

    if gap == 0:
        return True
    if code_a is not None and code_a == code_b:
        return True
    return bool(_evidence_tokens(a.evidence) & _evidence_tokens(b.evidence))


def _match_score(existing: Finding, incoming: Finding, tolerance: int) -> tuple[int, ...] | None:
    if existing.file != incoming.file:
        return None
    gap = _span_gap(existing, incoming)
    if gap > tolerance:
        return None
    if not _semantic_match(existing, incoming, gap=gap):
        return None

    code_e = _extract_rule_code(existing.rule_id)
    code_i = _extract_rule_code(incoming.rule_id)
    same_code = int(code_e is not None and code_e == code_i)
    same_cwe = int(_same_cwe(existing, incoming))
    shared_ev = len(_evidence_tokens(existing.evidence) & _evidence_tokens(incoming.evidence))
    return (
        same_code,
        same_cwe,
        shared_ev,
        -gap,
        _SOURCE_PRIORITY[existing.source],
        _SEVERITY_RANK[existing.severity],
    )


def _near_span(a: Finding, b: Finding, tolerance: int) -> bool:
    return _match_score(a, b, tolerance) is not None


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
        best_score: tuple[int, ...] | None = None
        for idx, existing in enumerate(deduped):
            score = _match_score(existing, item, line_tolerance)
            if score is not None and (best_score is None or score > best_score):
                best_score = score
                matched_idx = idx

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
