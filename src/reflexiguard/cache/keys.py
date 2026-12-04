"""Deterministic SHA-256 hashing and cache-key invalidation helpers."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass


def normalize_newlines(text: str) -> str:
    """Normalize CRLF and CR line endings to LF before hashing."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sha256_text(text: str) -> str:
    """Compute SHA-256 hex digest of newline-normalized UTF-8 text."""
    return hashlib.sha256(normalize_newlines(text).encode("utf-8")).hexdigest()


def canonical_model_params_hash(
    *,
    num_ctx: int,
    temperature: float,
    seed: int,
    quant: str = "Q4_K_M",
) -> str:
    """Hash canonical model inference parameters."""
    payload = json.dumps(
        {
            "num_ctx": num_ctx,
            "temperature": temperature,
            "seed": seed,
            "quant": quant,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CacheKeyComponents:
    """All 8 cache-key inputs required by §5.4."""

    content_hash: str
    dep_context_hash: str
    analyzer_name_version: str
    ruleset_version: str
    prompt_version: str
    model_id_digest: str
    model_params_hash: str
    repo_policy_hash: str


def build_cache_key(components: CacheKeyComponents) -> str:
    """Compute canonical SHA-256 cache key over all key components."""
    canonical = json.dumps(
        asdict(components),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def explain_invalidation(
    previous: CacheKeyComponents,
    current: CacheKeyComponents,
) -> tuple[str, ...]:
    """Return the ordered tuple of component names that invalidated a cached entry."""
    prev_map = asdict(previous)
    curr_map = asdict(current)
    return tuple(field for field in prev_map if prev_map[field] != curr_map[field])
