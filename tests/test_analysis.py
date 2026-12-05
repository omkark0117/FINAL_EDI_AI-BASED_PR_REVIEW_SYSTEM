"""Tests for incremental classification, SafeWorkdir security, Tree-sitter, and SymbolIndex."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from reflexiguard.analysis.incremental import (
    SafeWorkdir,
    classify_changed_files,
    compute_content_sha256,
    validate_relative_repo_path,
)
from reflexiguard.analysis.parsing import enclosing_symbol_for_line, parse_source_units
from reflexiguard.analysis.symbols import SymbolIndex
from reflexiguard.config.settings import BudgetSettings
from reflexiguard.core.errors import ValidationFailureError
from reflexiguard.core.models import ChangedFile, FileChangeStatus


def test_validate_relative_repo_path_rejects_traversal_and_absolute() -> None:
    assert validate_relative_repo_path("src\\pkg\\mod.py") == "src/pkg/mod.py"
    for bad in (
        "",
        "../secret.txt",
        "src/../../etc/passwd",
        "/etc/passwd",
        "\\Windows\\System32",
        "C:\\Users\\test.py",
        "C:rel.py",
        "src/\x00bad.py",
        "src//file.py",
    ):
        with pytest.raises(ValidationFailureError):
            validate_relative_repo_path(bad)


def test_safe_workdir_writes_normalizes_crlf_and_rejects_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("top secret", encoding="utf-8")

    with SafeWorkdir() as wd:
        p = wd.write_file("src/app.py", b"x = 1\r\ny = 2\r\n")
        assert p.read_bytes() == b"x = 1\ny = 2\n"
        assert compute_content_sha256(b"x = 1\r\ny = 2\r\n") == compute_content_sha256(
            b"x = 1\ny = 2\n"
        )
        assert wd.resolve_existing("src/app.py") == p.resolve()

        # Also verify symlink guard deterministically via monkeypatch on Windows
        monkeypatch_target = wd.root / "subdir" / "file.py"
        monkeypatch_target.parent.mkdir(parents=True, exist_ok=True)
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self.name == "subdir":
                return True
            return orig_is_symlink(self)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(Path, "is_symlink", _fake_is_symlink)
            with pytest.raises(ValidationFailureError) as exc:
                wd.write_file("subdir/file.py", b"x = 1\n")
            assert exc.value.code == "UNSAFE_SYMLINK"

        # Attempt to create real OS symlink inside workdir if OS permits
        link_path = wd.root / "evil_link.py"
        try:
            os.symlink(outside, link_path)
        except OSError:
            return
        with pytest.raises(ValidationFailureError) as exc:
            wd.write_file("evil_link.py", b"override")
        assert exc.value.code == "UNSAFE_SYMLINK"


def test_classify_changed_files_prioritizes_security_deps_and_enforces_budgets() -> None:
    files = [
        ChangedFile(path="README.md", status=FileChangeStatus.MODIFIED, added_lines=(1,)),
        ChangedFile(path="src/auth/login.py", status=FileChangeStatus.MODIFIED, added_lines=(10,)),
        ChangedFile(path="requirements.txt", status=FileChangeStatus.MODIFIED, added_lines=(1,)),
        ChangedFile(path="assets/logo.png", status=FileChangeStatus.MODIFIED),
        ChangedFile(path="old.py", status=FileChangeStatus.DELETED),
        ChangedFile(path="dist/bundle.min.js", status=FileChangeStatus.ADDED),
        ChangedFile(path="huge.py", status=FileChangeStatus.MODIFIED, bytes_size=900_000),
    ]
    classified = classify_changed_files(
        files,
        budget=BudgetSettings(max_files_per_pr=5, max_bytes_per_file=500_000),
    )
    by_path = {c.file.path: c for c in classified}

    assert classified[0].file.path == "src/auth/login.py"
    assert by_path["src/auth/login.py"].is_security_sensitive is True
    assert by_path["requirements.txt"].is_dependency_manifest is True
    assert by_path["requirements.txt"].should_scan_deps is True
    assert by_path["assets/logo.png"].skip_reason == "binary_file"
    assert by_path["old.py"].skip_reason == "deleted_file"
    assert by_path["dist/bundle.min.js"].skip_reason == "generated_or_vendor"
    assert by_path["huge.py"].skip_reason == "file_too_large"


def test_tree_sitter_extracts_python_units_and_handles_syntax_errors(tmp_path: Path) -> None:
    source = (
        b"class AuthService:\n"
        b"    def verify(self, token: str) -> bool:\n"
        b"        return bool(token)\n\n"
        b"def helper(x: int) -> int:\n"
        b"    # comment ignored in ast hash\n"
        b"    return x + 1\n"
    )
    units = parse_source_units("src/auth.py", source, changed_lines=(3, 7))
    names = [u.symbol_name for u in units]
    assert "AuthService.verify" in names
    assert "helper" in names
    assert enclosing_symbol_for_line(units, 3) == "AuthService.verify"

    # AST hash invariance to comment/whitespace changes
    source_variant = (
        b"class AuthService:\n"
        b"    def verify(self, token: str) -> bool:\n"
        b"        return bool(token)\n\n"
        b"def helper(x: int) -> int:\n"
        b"    # different comment\n\n"
        b"    return x + 1\n"
    )
    units_var = parse_source_units("src/auth.py", source_variant, changed_lines=(3, 8))
    helper_1 = next(u for u in units if u.symbol_name == "helper")
    helper_2 = next(u for u in units_var if u.symbol_name == "helper")
    assert helper_1.ast_sha256 == helper_2.ast_sha256

    # Syntax errors should not crash
    broken = b"def broken(:\n    return 1\n"
    broken_units = parse_source_units("src/broken.py", broken, changed_lines=(2,))
    assert len(broken_units) >= 1

    # Unsupported language falls back cleanly to file_hunk
    js_units = parse_source_units("web/app.js", b"const a = 1;\nconst b = 2;\n", changed_lines=(2,))
    assert len(js_units) == 1
    assert js_units[0].symbol_kind == "file_hunk"

    # SymbolIndex SQLite persistence & enclosing lookup
    with SymbolIndex(tmp_path / "symbols.db") as idx:
        count = idx.upsert_units("src/auth.py", units)
        assert count >= 2
        enc = idx.find_enclosing("src/auth.py", 3)
        assert enc is not None
        assert enc.symbol_name == "AuthService.verify"
        assert idx.search_symbol("verify")


def test_bom_unicode_empty_crlf_and_renamed_file_handling() -> None:
    """BOM, Unicode identifiers/comments, CRLF/LF, empty files, and renames parse safely."""
    with SafeWorkdir() as wd:
        bom_crlf = "\ufeff# café comment\r\ndef greet_π() -> str:\r\n    return 'ok'\r\n".encode()
        lf_bytes = "# café comment\ndef greet_π() -> str:\n    return 'ok'\n".encode()
        written = wd.write_file("pkg/unicode_mod.py", bom_crlf)
        assert written.read_bytes() == lf_bytes

        empty_p = wd.write_file("pkg/empty.py", b"")
        assert empty_p.read_bytes() == b""

    units_unicode = parse_source_units("pkg/unicode_mod.py", bom_crlf, changed_lines=(2, 3))
    assert any(u.symbol_name == "greet_π" for u in units_unicode)

    units_empty = parse_source_units("pkg/empty.py", b"")
    assert units_empty == []

    classified = classify_changed_files(
        [
            ChangedFile(
                path="src/new_auth.py",
                previous_path="src/old_name.py",
                status=FileChangeStatus.RENAMED,
                added_lines=(1, 2),
            )
        ],
        budget=BudgetSettings(),
    )
    assert len(classified) == 1
    assert classified[0].file.previous_path == "src/old_name.py"
    assert classified[0].is_security_sensitive is True
    assert classified[0].skip_reason is None
