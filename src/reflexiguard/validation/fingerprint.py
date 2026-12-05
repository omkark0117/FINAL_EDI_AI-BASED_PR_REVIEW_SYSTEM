"""Stable finding fingerprint generation and GitHub comment marker helpers."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping

_FP_MARKER_RE = re.compile(r"<!--\s*reflexiguard:fp=([0-9a-f]{16,128})\s*-->")
_SUMMARY_MARKER_PREFIX = "<!-- reflexiguard:summary:pr="


def normalize_evidence(evidence: str, *, max_chars: int = 200) -> str:
    """Normalize whitespace, newlines, and leading UTF-8 BOM in bounded finding evidence."""
    normalized = evidence.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    collapsed = " ".join(normalized.strip().split())
    return collapsed[:max_chars]


def canonicalize_repo_path(
    file_path: str,
    rename_map: Mapping[str, str] | None = None,
) -> str:
    """Normalize path separators and map renamed paths to canonical pre-rename identity."""
    posix = file_path.replace("\\", "/").lstrip("./")
    if rename_map and posix in rename_map:
        return rename_map[posix].replace("\\", "/").lstrip("./")
    return posix


def compute_finding_fingerprint(
    *,
    rule_id: str,
    category: str,
    file_path: str,
    symbol_name: str | None = None,
    evidence: str = "",
    cwe: str | None = None,
    rename_map: Mapping[str, str] | None = None,
) -> str:
    """Compute a stable SHA-256 fingerprint invariant across line shifts and file renames.

    Line numbers are intentionally excluded so edits above the finding do not
    churn comment identity across PR force-pushes or incremental commits.
    """
    canonical_path = canonicalize_repo_path(file_path, rename_map)
    norm_evidence = normalize_evidence(evidence)
    semantic_key = (cwe or rule_id).strip().lower()
    symbol_part = (symbol_name or "").strip()
    parts = (
        canonical_path,
        symbol_part,
        category.strip().lower(),
        semantic_key,
        norm_evidence,
    )
    payload = "|".join(parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def format_fingerprint_marker(fingerprint: str) -> str:
    """Return the hidden HTML marker embedded in posted PR review comments."""
    return f"<!-- reflexiguard:fp={fingerprint} -->"


def extract_fingerprints_from_body(body: str) -> list[str]:
    """Extract all ReflexiGuard fingerprint markers from a GitHub comment body."""
    return _FP_MARKER_RE.findall(body or "")


def format_summary_marker(pr_number: int) -> str:
    """Return the hidden HTML marker identifying ReflexiGuard's PR summary comment."""
    return f"{_SUMMARY_MARKER_PREFIX}{pr_number} -->"


def is_summary_comment_body(body: str, pr_number: int) -> bool:
    """Return True if a GitHub issue comment belongs to ReflexiGuard's PR summary."""
    return format_summary_marker(pr_number) in (body or "")
