"""Versioned, deterministic, zero-execution PR and unit feature extraction."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from reflexiguard.analysis.incremental import (
    is_dependency_manifest,
    is_generated_or_vendor,
    is_probably_binary,
    is_security_sensitive_path,
)
from reflexiguard.core.models import ChangedUnit, Finding, Severity
from reflexiguard.validation.findings import redact_secret_text

FEATURE_SCHEMA_VERSION = "v1"

FEATURE_NAMES: tuple[str, ...] = (
    "changed_lines_count",
    "pr_changed_files_count",
    "is_python",
    "hunk_count",
    "unit_loc",
    "max_cyclomatic_complexity",
    "static_finding_count",
    "static_high_crit_count",
    "is_security_sensitive_path",
    "is_dependency_manifest",
    "has_auth_crypto_indicator",
    "has_sql_exec_deser_indicator",
    "historical_repo_findings",
    "cache_hit_static",
    "est_a2_cost_sec",
    "est_a3_cost_sec",
    "available_ram_gib",
    "deadline_remaining_sec",
    "is_binary_or_generated",
)

_AUTH_CRYPTO_RE = re.compile(
    r"(?i)\b(auth\w*|token|jwt|oauth\w*|password|passwd|hmac|bcrypt|argon2|"
    r"scrypt|crypto\w*|cipher|rbac|permission\w*|acl|verify_signature|session\w*)\b"
)
_SQL_EXEC_DESER_RE = re.compile(
    r"(?i)(\bselect\b.*\bfrom\b|\binsert\s+into\b|\bupdate\s+\w+\s+set\b|"
    r"\bdelete\s+from\b|\.executemany?\s*\(|subprocess\.\w+|shell\s*=\s*True|"
    r"\beval\s*\(|\bexec\s*\(|pickle\.loads?\s*\(|yaml\.load\s*\(|os\.system\s*\()"
)
_RADON_CC_RE = re.compile(r"complexity of [`'\w.]+ is (\d+)", re.IGNORECASE)
_BRANCH_KEYWORD_RE = re.compile(r"\b(if|elif|for|while|except|with)\b")


@dataclass(frozen=True, slots=True)
class ExtractedFeatures:
    """Validated numeric feature vector with explicit missing-value tracking."""

    values: dict[str, float]
    missing_fields: tuple[str, ...] = ()
    schema_version: str = FEATURE_SCHEMA_VERSION


def _safe_float(
    raw: Any,
    *,
    name: str,
    default: float,
    minimum: float = 0.0,
    maximum: float = 1_000_000.0,
    missing: list[str],
) -> float:
    if raw is None or isinstance(raw, bool):
        missing.append(name)
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        missing.append(name)
        return default
    if math.isnan(val) or math.isinf(val):
        missing.append(name)
        return default
    return min(maximum, max(minimum, val))


def _estimate_unit_complexity(
    unit: ChangedUnit,
    unit_findings: Sequence[Finding],
    code_lines: Sequence[str],
) -> float:
    max_cc = 1.0
    for f in unit_findings:
        if f.rule_id.startswith("RADON:"):
            m = _RADON_CC_RE.search(f.message)
            if m is not None:
                max_cc = max(max_cc, float(int(m.group(1))))
    if max_cc > 1.0:
        return max_cc
    branches = sum(len(_BRANCH_KEYWORD_RE.findall(ln)) for ln in code_lines)
    return float(max(1, min(60, 1 + branches)))


def _unit_code_lines(unit: ChangedUnit, head_lines: Sequence[str] | None) -> list[str]:
    if head_lines:
        lo = max(0, unit.line_start - 1)
        hi = min(len(head_lines), max(lo, unit.line_end))
        return [redact_secret_text(str(ln)) for ln in head_lines[lo:hi]]
    if unit.hunk_diff:
        return [
            redact_secret_text(ln[1:])
            for ln in unit.hunk_diff.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
    return []


def finding_intersects_unit(unit: ChangedUnit, finding: Finding) -> bool:
    """Return True if a static finding targets this unit (within +-2 lines)."""
    if finding.file != unit.file_path:
        return False
    return not (finding.line_end < unit.line_start - 2 or finding.line_start > unit.line_end + 2)


_finding_intersects_unit = finding_intersects_unit


def extract_unit_features(
    *,
    unit: ChangedUnit,
    pr_changed_files_count: int | None = None,
    patch_text: str | None = None,
    head_lines: Sequence[str] | None = None,
    static_findings: Sequence[Finding] = (),
    historical_repo_findings: int | None = None,
    cache_hit_static: bool = False,
    est_a2_cost_sec: float | None = None,
    est_a3_cost_sec: float | None = None,
    available_ram_gib: float | None = None,
    deadline_remaining_sec: float | None = None,
) -> ExtractedFeatures:
    """Extract deterministic, secret-free numeric features for one ChangedUnit."""
    missing: list[str] = []
    code_lines = _unit_code_lines(unit, head_lines)
    redacted_blob = redact_secret_text(
        "\n".join([unit.file_path, unit.symbol_name or "", *code_lines])
    )
    active_patch = patch_text if patch_text is not None else unit.hunk_diff
    hunk_hits = sum(1 for ln in active_patch.splitlines() if ln.startswith("@@"))
    if hunk_hits == 0 and unit.changed_lines:
        hunk_hits = 1

    unit_findings = [f for f in static_findings if _finding_intersects_unit(unit, f)]
    high_crit = sum(1 for f in unit_findings if f.severity in (Severity.HIGH, Severity.CRITICAL))

    changed_cnt = (
        float(len(unit.changed_lines))
        if unit.changed_lines
        else float(max(0, unit.line_end - unit.line_start + 1))
    )
    unit_loc = float(max(1, unit.line_end - unit.line_start + 1))
    complexity = _estimate_unit_complexity(unit, unit_findings, code_lines)
    is_bin_or_gen = float(
        is_probably_binary(unit.file_path) or is_generated_or_vendor(unit.file_path)
    )

    values: dict[str, float] = {
        "changed_lines_count": changed_cnt,
        "pr_changed_files_count": _safe_float(
            pr_changed_files_count,
            name="pr_changed_files_count",
            default=1.0,
            minimum=0.0,
            missing=missing,
        ),
        "is_python": 1.0 if unit.language.lower() == "python" else 0.0,
        "hunk_count": float(max(0, hunk_hits)),
        "unit_loc": unit_loc,
        "max_cyclomatic_complexity": complexity,
        "static_finding_count": float(len(unit_findings)),
        "static_high_crit_count": float(high_crit),
        "is_security_sensitive_path": float(is_security_sensitive_path(unit.file_path)),
        "is_dependency_manifest": float(is_dependency_manifest(unit.file_path)),
        "has_auth_crypto_indicator": float(bool(_AUTH_CRYPTO_RE.search(redacted_blob))),
        "has_sql_exec_deser_indicator": float(bool(_SQL_EXEC_DESER_RE.search(redacted_blob))),
        "historical_repo_findings": _safe_float(
            historical_repo_findings,
            name="historical_repo_findings",
            default=0.0,
            minimum=0.0,
            missing=missing,
        ),
        "cache_hit_static": 1.0 if cache_hit_static else 0.0,
        "est_a2_cost_sec": _safe_float(
            est_a2_cost_sec,
            name="est_a2_cost_sec",
            default=15.0,
            minimum=0.1,
            missing=missing,
        ),
        "est_a3_cost_sec": _safe_float(
            est_a3_cost_sec,
            name="est_a3_cost_sec",
            default=45.0,
            minimum=0.1,
            missing=missing,
        ),
        "available_ram_gib": _safe_float(
            available_ram_gib,
            name="available_ram_gib",
            default=4.0,
            minimum=0.0,
            maximum=256.0,
            missing=missing,
        ),
        "deadline_remaining_sec": _safe_float(
            deadline_remaining_sec,
            name="deadline_remaining_sec",
            default=180.0,
            minimum=0.0,
            missing=missing,
        ),
        "is_binary_or_generated": is_bin_or_gen,
    }
    return ExtractedFeatures(
        values=values,
        missing_fields=tuple(sorted(set(missing))),
        schema_version=FEATURE_SCHEMA_VERSION,
    )


def normalize_feature_dict(raw: Mapping[str, Any]) -> ExtractedFeatures:
    """Validate and coerce an arbitrary mapping into the canonical v1 feature vector."""
    missing: list[str] = []
    values: dict[str, float] = {}
    defaults: dict[str, float] = {
        "changed_lines_count": 0.0,
        "pr_changed_files_count": 1.0,
        "is_python": 0.0,
        "hunk_count": 1.0,
        "unit_loc": 1.0,
        "max_cyclomatic_complexity": 1.0,
        "static_finding_count": 0.0,
        "static_high_crit_count": 0.0,
        "is_security_sensitive_path": 0.0,
        "is_dependency_manifest": 0.0,
        "has_auth_crypto_indicator": 0.0,
        "has_sql_exec_deser_indicator": 0.0,
        "historical_repo_findings": 0.0,
        "cache_hit_static": 0.0,
        "est_a2_cost_sec": 15.0,
        "est_a3_cost_sec": 45.0,
        "available_ram_gib": 4.0,
        "deadline_remaining_sec": 180.0,
        "is_binary_or_generated": 0.0,
    }
    for key in FEATURE_NAMES:
        values[key] = _safe_float(
            raw.get(key),
            name=key,
            default=defaults[key],
            minimum=0.0,
            missing=missing,
        )
    return ExtractedFeatures(
        values=values,
        missing_fields=tuple(sorted(set(missing))),
        schema_version=FEATURE_SCHEMA_VERSION,
    )


__all__ = [
    "FEATURE_NAMES",
    "FEATURE_SCHEMA_VERSION",
    "ExtractedFeatures",
    "extract_unit_features",
    "finding_intersects_unit",
    "normalize_feature_dict",
]
