"""FTS5 repository standards/documentation indexing and bounded retrieval."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from reflexiguard.analysis.incremental import validate_relative_repo_path
from reflexiguard.cache.keys import sha256_text
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import StorageSettings
from reflexiguard.core.errors import ValidationFailureError
from reflexiguard.core.models import ChangedUnit
from reflexiguard.llm.estimator import estimate_tokens, truncate_to_token_budget
from reflexiguard.llm.prompts import RetrievalSnippet, sanitize_untrusted_text
from reflexiguard.retrieval.code_index import extract_candidate_identifiers

_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]{3,}")

_DEFAULT_DOC_FILES = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "AGENTS.md",
    "ARCHITECTURE.md",
)


def split_markdown_sections(markdown_text: str) -> list[tuple[str, str]]:
    """Split markdown text into `(heading, body)` sections safely."""
    sections: list[tuple[str, str]] = []
    cur_heading = "Overview"
    buf: list[str] = []

    for line in markdown_text.splitlines():
        match = _HEADING_RE.match(line)
        if match is not None:
            body = "\n".join(buf).strip()
            if body:
                sections.append((cur_heading, body))
            cur_heading = match.group(2).strip()[:160]
            buf = []
        else:
            buf.append(line)

    tail = "\n".join(buf).strip()
    if tail:
        sections.append((cur_heading, tail))
    return sections


def _safe_read_markdown(repo_root: Path, rel_path: str, *, max_bytes: int) -> str | None:
    try:
        safe_rel = validate_relative_repo_path(rel_path)
    except ValidationFailureError:
        return None
    root_resolved = repo_root.resolve()
    cursor = root_resolved
    for part in safe_rel.split("/"):
        cursor = cursor / part
        if cursor.is_symlink():
            return None
    if not cursor.is_file():
        return None
    resolved = cursor.resolve()
    if not resolved.is_relative_to(root_resolved):
        return None
    if resolved.stat().st_size > max_bytes:
        return None
    return resolved.read_text(encoding="utf-8", errors="replace")


def discover_repo_markdown_paths(repo_root: Path) -> list[str]:
    """Discover safe relative markdown paths (`README.md`, `docs/**/*.md`, etc.)."""
    root_resolved = repo_root.resolve()
    found: list[str] = []
    seen: set[str] = set()

    for name in _DEFAULT_DOC_FILES:
        cand = root_resolved / name
        if cand.is_file() and not cand.is_symlink():
            found.append(name)
            seen.add(name)

    docs_dir = root_resolved / "docs"
    if docs_dir.is_dir() and not docs_dir.is_symlink():
        for path in sorted(docs_dir.rglob("*.md")):
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root_resolved).as_posix()
            if rel not in seen:
                seen.add(rel)
                found.append(rel)
    return found


def index_markdown_files(
    *,
    repo: str,
    repo_root: Path,
    store: SQLiteStore,
    rel_paths: Sequence[str] | None = None,
    max_bytes: int = 200_000,
) -> int:
    """Index safe markdown documentation sections into SQLite FTS5."""
    paths = list(rel_paths) if rel_paths is not None else discover_repo_markdown_paths(repo_root)
    indexed = 0
    for rel_path in paths:
        raw = _safe_read_markdown(repo_root, rel_path, max_bytes=max_bytes)
        if raw is None:
            continue
        sections = split_markdown_sections(raw)
        for idx, (heading, body) in enumerate(sections):
            safe_body = sanitize_untrusted_text(body)
            safe_heading = sanitize_untrusted_text(heading)
            if not safe_body.strip():
                continue
            doc_id = sha256_text(f"{repo}|{rel_path}|{idx}|{safe_heading}")[:32]
            store.upsert_repo_doc(
                doc_id=doc_id,
                repo=repo,
                path=rel_path.replace("\\", "/"),
                heading=safe_heading,
                content=safe_body,
                content_sha256=sha256_text(safe_body),
            )
            indexed += 1
    return indexed


def build_fts_query(unit: ChangedUnit, *, unit_text: str = "") -> str:
    """Construct a safe space-separated keyword query from unit metadata and identifiers."""
    raw_parts = [
        unit.symbol_name or "",
        unit.file_path,
        *extract_candidate_identifiers(unit_text, limit=10),
    ]
    tokens: list[str] = []
    seen: set[str] = set()
    for part in raw_parts:
        for tok in _FTS_TOKEN_RE.findall(part):
            low = tok.lower()
            if low in {"src", "py", "test", "tests", "def", "class", "none", "and", "or", "not"}:
                continue
            if low not in seen:
                seen.add(low)
                tokens.append(low)
            if len(tokens) >= 6:
                break
        if len(tokens) >= 6:
            break
    return " ".join(tokens)


class RepoDocsRetriever:
    """Bounded FTS5 repository standards and architecture doc retriever."""

    def __init__(
        self,
        *,
        store: SQLiteStore | None,
        storage_settings: StorageSettings | None = None,
    ) -> None:
        self._store = store
        self._settings = storage_settings or StorageSettings()

    def retrieve_for_unit(
        self,
        *,
        repo: str,
        unit: ChangedUnit,
        unit_text: str = "",
        max_passages: int | None = None,
        max_tokens: int | None = None,
    ) -> tuple[tuple[RetrievalSnippet, ...], str]:
        """Search indexed repo docs via FTS5 and enforce strict passage/token caps."""
        if self._store is None:
            return (), sha256_text("")

        query = build_fts_query(unit, unit_text=unit_text)
        terms = [t for t in query.split() if t]
        if not terms:
            return (), sha256_text("")

        passage_cap = (
            max_passages if max_passages is not None else self._settings.retrieval_max_passages
        )
        token_cap = max_tokens if max_tokens is not None else self._settings.retrieval_max_tokens
        if passage_cap <= 0 or token_cap <= 0:
            return (), sha256_text("")

        rows: list[dict[str, Any]] = []
        candidates = [query, *terms] if len(terms) > 1 else terms
        for term in candidates:
            try:
                rows.extend(
                    self._store.search_repo_docs(repo=repo, query=term, limit=passage_cap * 2)
                )
            except sqlite3.OperationalError:
                continue
            if len(rows) >= passage_cap * 2:
                break

        snippets: list[RetrievalSnippet] = []
        seen_keys: set[tuple[str, str]] = set()
        used_tokens = 0
        for row in rows:
            if len(snippets) >= passage_cap or used_tokens >= token_cap:
                break
            path = str(row.get("path") or "")
            heading = str(row.get("heading") or "Section")
            key = (path, heading)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            raw_content = sanitize_untrusted_text(str(row.get("content") or ""))
            if not raw_content.strip():
                continue
            clipped = truncate_to_token_budget(raw_content, token_cap - used_tokens)
            if not clipped:
                continue
            used_tokens += estimate_tokens(clipped)
            snippets.append(RetrievalSnippet(label=f"{path}#{heading}", content=clipped))

        hash_input = "\n".join(f"{s.label}|{s.content}" for s in snippets)
        return tuple(snippets), sha256_text(hash_input)


__all__ = [
    "RepoDocsRetriever",
    "build_fts_query",
    "discover_repo_markdown_paths",
    "index_markdown_files",
    "split_markdown_sections",
]
