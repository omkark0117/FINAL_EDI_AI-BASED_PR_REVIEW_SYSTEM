"""Strict validation of candidate findings against real PR head files and lines."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from reflexiguard.core.models import ChangedFile, ChangedUnit, Finding
from reflexiguard.validation.fingerprint import (
    compute_finding_fingerprint,
    normalize_evidence,
)

_RAW_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
)


def contains_raw_secret_like(text: str) -> bool:
    """Return True if `text` appears to contain an unredacted credential token."""
    return any(pattern.search(text) for pattern in _RAW_SECRET_PATTERNS)


def redact_secret_text(text: str, *, replacement: str = "[REDACTED]") -> str:
    """Replace raw credential token patterns inside `text`."""
    cleaned = text
    for pattern in _RAW_SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_finding_secrets(finding: Finding) -> Finding:
    """Ensure raw credentials are never emitted in evidence, message, or suggested_fix."""
    updates: dict[str, str] = {}
    if (
        finding.category == "secret_exposure" or contains_raw_secret_like(finding.evidence)
    ) and not finding.evidence.startswith("[REDACTED"):
        updates["evidence"] = "[REDACTED SECRET]"
    if contains_raw_secret_like(finding.message):
        updates["message"] = redact_secret_text(finding.message)
    if contains_raw_secret_like(finding.suggested_fix):
        updates["suggested_fix"] = redact_secret_text(finding.suggested_fix)
    return finding.model_copy(update=updates) if updates else finding


@dataclass(frozen=True, slots=True)
class ValidatedFindingsResult:
    """Validated and split findings ready for deduplication and publishing."""

    findings: tuple[Finding, ...]
    inline_candidates: tuple[Finding, ...]
    summary_only: tuple[Finding, ...]
    dropped_count: int
    drop_reasons: tuple[str, ...]


def _enclosing_symbol(units: Sequence[ChangedUnit] | None, line: int) -> str | None:
    if not units:
        return None
    candidates = [u for u in units if u.symbol_name and u.line_start <= line <= u.line_end]
    if not candidates:
        return None
    return min(candidates, key=lambda u: (u.line_end - u.line_start, u.line_start)).symbol_name


def _build_rename_map(changed_files: Mapping[str, ChangedFile] | None) -> dict[str, str]:
    rename_map: dict[str, str] = {}
    if not changed_files:
        return rename_map
    for cf in changed_files.values():
        if cf.previous_path:
            rename_map[cf.path.replace("\\", "/")] = cf.previous_path.replace("\\", "/")
    return rename_map


def validate_findings(
    findings: Sequence[Finding],
    *,
    file_lines_by_path: Mapping[str, Sequence[str]],
    changed_files: Mapping[str, ChangedFile] | None = None,
    units_by_file: Mapping[str, Sequence[ChangedUnit]] | None = None,
    max_evidence_chars: int = 200,
) -> ValidatedFindingsResult:
    """Validate candidate findings against head file existence, spans, evidence, and secrets."""
    accepted: list[Finding] = []
    inline_candidates: list[Finding] = []
    summary_only: list[Finding] = []
    drop_reasons: list[str] = []
    rename_map = _build_rename_map(changed_files)

    for raw in findings:
        path = raw.file.replace("\\", "/").lstrip("./")
        lines = file_lines_by_path.get(path)
        if lines is None or len(lines) == 0:
            drop_reasons.append(f"{raw.rule_id}: missing head file {path}")
            continue

        total_lines = len(lines)
        if raw.line_start < 1 or raw.line_start > total_lines:
            drop_reasons.append(
                f"{raw.rule_id}: line_start {raw.line_start} out of 1..{total_lines} in {path}"
            )
            continue

        clamped_end = min(max(raw.line_start, raw.line_end), total_lines)
        span_text = " ".join(
            normalize_evidence(lines[i - 1], max_chars=max_evidence_chars * 4)
            for i in range(raw.line_start, clamped_end + 1)
        )
        span_norm = normalize_evidence(span_text, max_chars=max_evidence_chars * 4)

        redacted = redact_finding_secrets(raw)
        if redacted.category == "secret_exposure":
            evidence_out = normalize_evidence(redacted.evidence, max_chars=max_evidence_chars)
            if not evidence_out.startswith("[REDACTED"):
                evidence_out = "[REDACTED SECRET]"
        else:
            ev_norm = normalize_evidence(redacted.evidence, max_chars=max_evidence_chars)
            if ev_norm:
                if ev_norm not in span_norm:
                    drop_reasons.append(
                        f"{raw.rule_id}: ungrounded evidence in {path}:{raw.line_start}"
                    )
                    continue
                evidence_out = ev_norm
            else:
                # Allow empty evidence only when the underlying source line is genuinely blank
                if span_norm:
                    evidence_out = normalize_evidence(
                        lines[raw.line_start - 1],
                        max_chars=max_evidence_chars,
                    )
                else:
                    evidence_out = ""

        units = units_by_file.get(path) if units_by_file else None
        symbol_name = _enclosing_symbol(units, raw.line_start)
        canonical_fp = compute_finding_fingerprint(
            rule_id=redacted.rule_id,
            category=redacted.category,
            file_path=path,
            symbol_name=symbol_name,
            evidence=evidence_out,
            cwe=redacted.cwe,
            rename_map=rename_map,
        )

        validated = redacted.model_copy(
            update={
                "file": path,
                "line_end": clamped_end,
                "evidence": evidence_out,
                "fingerprint": canonical_fp,
            }
        )
        accepted.append(validated)

        cf = changed_files.get(path) if changed_files else None
        if cf is not None and cf.added_lines:
            changed_set = set(cf.added_lines)
            span_lines = range(validated.line_start, clamped_end + 1)
            if any(ln in changed_set for ln in span_lines):
                inline_candidates.append(validated)
            else:
                summary_only.append(validated)
        else:
            summary_only.append(validated)

    return ValidatedFindingsResult(
        findings=tuple(accepted),
        inline_candidates=tuple(inline_candidates),
        summary_only=tuple(summary_only),
        dropped_count=len(drop_reasons),
        drop_reasons=tuple(drop_reasons),
    )
