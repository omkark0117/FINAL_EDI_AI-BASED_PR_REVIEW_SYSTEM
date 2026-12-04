"""Tests for lightweight code-context retrieval and FTS5 repo-docs retrieval."""

from __future__ import annotations

import contextlib
from pathlib import Path

from reflexiguard.analysis.symbols import SymbolIndex
from reflexiguard.cache.keys import sha256_text
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import StorageSettings
from reflexiguard.core.models import ChangedFile, ChangedUnit, FileChangeStatus
from reflexiguard.llm.estimator import estimate_tokens
from reflexiguard.retrieval import (
    CodeContextRetriever,
    RepoDocsRetriever,
    discover_repo_markdown_paths,
    index_markdown_files,
)


def test_code_context_retriever_finds_callers_callees_and_tests_with_budget() -> None:
    synth_pat = "ghp_" + ("a1b2" * 9)
    lines_map = {
        "src/auth.py": [
            f'TOKEN_HINT = "{synth_pat}"',
            "def validate_token(raw: str) -> bool:",
            "    return sanitize_token(raw)",
        ],
        "src/sanitize.py": [
            "def sanitize_token(raw: str) -> bool:",
            "    return bool(raw.strip())",
        ],
        "src/routes.py": [
            "from src.auth import validate_token",
            "def handle_login(hdr: str) -> bool:",
            "    return validate_token(hdr)",
        ],
        "tests/test_auth.py": [
            "from src.auth import validate_token",
            "def test_validate_token_empty() -> None:",
            "    assert validate_token('') is False",
        ],
        "assets/logo.png": ["PNG\x00binarydata"],
        "node_modules/pkg/index.js": ["validate_token('x')"],
    }
    target_unit = ChangedUnit(
        unit_id="u-auth-1",
        file_path="src/auth.py",
        language="python",
        symbol_name="validate_token",
        symbol_kind="function",
        line_start=2,
        line_end=3,
        changed_lines=(2, 3),
        hunk_diff="+    return sanitize_token(raw)",
        content_sha256=sha256_text("validate_token"),
    )
    callee_unit = ChangedUnit(
        unit_id="u-san-1",
        file_path="src/sanitize.py",
        language="python",
        symbol_name="sanitize_token",
        symbol_kind="function",
        line_start=1,
        line_end=2,
        changed_lines=(),
        hunk_diff="",
        content_sha256=sha256_text("sanitize_token"),
    )
    idx = SymbolIndex()
    idx.upsert_units("src/auth.py", [target_unit])
    idx.upsert_units("src/sanitize.py", [callee_unit])

    retriever = CodeContextRetriever(
        file_lines_by_path=lines_map,
        symbol_index=idx,
        units_by_file={"src/auth.py": [target_unit], "src/sanitize.py": [callee_unit]},
        changed_files={
            "src/auth.py": ChangedFile(
                path="src/auth.py",
                status=FileChangeStatus.MODIFIED,
                added_lines=(2, 3),
            )
        },
    )
    bundle = retriever.retrieve_for_unit(
        target_unit,
        max_passages=3,
        max_tokens=300,
        include_tests=True,
        max_test_passages=2,
        max_test_tokens=200,
    )
    assert len(bundle.code_snippets) <= 3
    labels = " | ".join(s.label for s in bundle.code_snippets)
    assert "sanitize.py" in labels
    assert "routes.py" in labels
    assert "logo.png" not in labels
    assert "node_modules" not in labels
    assert len(bundle.test_snippets) == 1
    assert "test_auth.py" in bundle.test_snippets[0].label

    total_code_tokens = sum(estimate_tokens(s.content) for s in bundle.code_snippets)
    assert total_code_tokens <= 300
    for snippet in (*bundle.code_snippets, *bundle.test_snippets):
        assert synth_pat not in snippet.content


def test_repo_docs_fts5_indexing_retrieval_and_symlink_safety(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    (repo_root / "docs").mkdir(parents=True)
    synth_pat = "AKIA" + ("12Z" * 5) + "9"
    (repo_root / "SECURITY.md").write_text(
        "# Auth Standards\n\n"
        "Always call sanitize_token before validate_token on request headers.\n"
        f"Do not commit keys like {synth_pat}.\n",
        encoding="utf-8",
    )
    (repo_root / "docs" / "style.md").write_text(
        "## Error Handling\n\nRaise explicit ValueError instead of swallowing exceptions.\n",
        encoding="utf-8",
    )
    outside = tmp_path / "secret_outside.md"
    outside.write_text("# Outside\n\nSensitive host file", encoding="utf-8")
    link_path = repo_root / "docs" / "escape.md"
    with contextlib.suppress(OSError):
        # Symlink creation may require privilege on some Windows hosts; traversal still tested
        link_path.symlink_to(outside)

    discovered = discover_repo_markdown_paths(repo_root)
    assert "SECURITY.md" in discovered
    assert "docs/style.md" in discovered
    assert "docs/escape.md" not in discovered

    with SQLiteStore(tmp_path / "docs.db") as store:
        count = index_markdown_files(
            repo="octo/demo",
            repo_root=repo_root,
            store=store,
        )
        assert count >= 2

        unit = ChangedUnit(
            unit_id="u-auth-1",
            file_path="src/auth.py",
            language="python",
            symbol_name="validate_token",
            symbol_kind="function",
            line_start=1,
            line_end=3,
            changed_lines=(1, 2, 3),
            hunk_diff="",
            content_sha256=sha256_text("x"),
        )
        retriever = RepoDocsRetriever(
            store=store,
            storage_settings=StorageSettings(
                db_path=tmp_path / "docs.db",
                retrieval_max_passages=2,
                retrieval_max_tokens=150,
            ),
        )
        passages, docs_hash = retriever.retrieve_for_unit(
            repo="octo/demo",
            unit=unit,
            unit_text="def validate_token(raw): sanitize_token(raw)",
        )
        assert 1 <= len(passages) <= 2
        assert len(docs_hash) == 64
        combined = "\n".join(p.content for p in passages)
        assert "sanitize_token" in combined
        assert synth_pat not in combined
        assert "Sensitive host file" not in combined
        assert sum(estimate_tokens(p.content) for p in passages) <= 150
