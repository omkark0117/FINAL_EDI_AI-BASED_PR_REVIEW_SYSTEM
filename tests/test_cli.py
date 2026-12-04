"""Tests for thin Typer CLI commands and dry-run self-review behavior."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from reflexiguard.adapters.cli import app
from reflexiguard.cache.store import SQLiteStore

runner = CliRunner()


def test_cli_config_validate_and_cache_inspect(tmp_path: Path) -> None:
    toml_file = tmp_path / "rg.toml"
    toml_file.write_text('[ship]\ntarget_branch = "v2/dev"\n', encoding="utf-8")
    res = runner.invoke(app, ["config", "validate", "--config", str(toml_file)])
    assert res.exit_code == 0
    assert "Configuration valid" in res.stdout

    db_path = tmp_path / "cache.db"
    missing = runner.invoke(app, ["cache", "inspect", "--db", str(db_path), "--json"])
    assert missing.exit_code == 0
    assert json.loads(missing.stdout)["exists"] is False

    with SQLiteStore(db_path) as store:
        store.upsert_file_hash(
            repo="o/r",
            head_sha="sha1",
            path="a.py",
            content_sha256="abc",
        )
    present = runner.invoke(app, ["cache", "inspect", "--db", str(db_path), "--json"])
    assert present.exit_code == 0
    data = json.loads(present.stdout)
    assert data["exists"] is True
    assert data["tables"]["file_hashes"] == 1


def test_cli_github_auth_pr_and_review_dry_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "tok_" + "cli_test_secret")
    cfg = tmp_path / "rg.toml"
    cfg.write_text(
        f'[storage]\ndb_path = "{(tmp_path / "rg.db").as_posix()}"\n',
        encoding="utf-8",
    )

    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/rate_limit").mock(
            return_value=httpx.Response(
                200,
                json={"resources": {"core": {"remaining": 4990, "limit": 5000}}},
            )
        )
        mock.get("/repos/octo/repo/pulls/3").mock(
            return_value=httpx.Response(
                200,
                json={
                    "number": 3,
                    "title": "Demo PR",
                    "base": {"sha": "base0"},
                    "head": {"sha": "head1"},
                    "user": {"login": "dev"},
                },
            )
        )
        code_bytes = b"def ok() -> int:\n    return 1\n"
        mock.get("/repos/octo/repo/pulls/3/files").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "filename": "ok.py",
                        "status": "added",
                        "changes": 2,
                        "patch": "@@ -0,0 +1,2 @@\n+def ok() -> int:\n+    return 1\n",
                    }
                ],
            )
        )
        mock.get("/repos/octo/repo/contents/ok.py").mock(
            return_value=httpx.Response(
                200,
                json={
                    "type": "file",
                    "size": len(code_bytes),
                    "encoding": "base64",
                    "content": base64.b64encode(code_bytes).decode("ascii"),
                },
            )
        )

        auth_res = runner.invoke(app, ["github", "auth-check", "--config", str(cfg)])
        assert auth_res.exit_code == 0
        assert "4990/5000" in auth_res.stdout
        assert "cli_test_secret" not in auth_res.stdout

        pr_res = runner.invoke(
            app,
            ["github", "pr", "octo", "repo", "3", "--config", str(cfg), "--json"],
        )
        assert pr_res.exit_code == 0
        assert json.loads(pr_res.stdout)["files"] == ["ok.py"]

        rev_res = runner.invoke(
            app,
            ["review", "octo", "repo", "3", "--arm", "A1", "--config", str(cfg), "--json"],
        )
        assert rev_res.exit_code == 0
        rev_data = json.loads(rev_res.stdout)
        assert rev_data["dry_run"] is True
        assert rev_data["status"] == "COMPLETE"

        bad_arm = runner.invoke(
            app,
            ["review", "octo", "repo", "3", "--arm", "A2", "--config", str(cfg)],
        )
        assert bad_arm.exit_code != 0


def test_cli_self_review_detects_and_fails_on_high_finding(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init"], cwd=repo_dir, capture_output=True, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=repo_dir,
        capture_output=True,
        check=True,
    )
    src_dir = repo_dir / "src"
    src_dir.mkdir()
    app_file = src_dir / "bad.py"
    app_file.write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_dir, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, capture_output=True, check=True)

    # Introduce unsafe shell=True and synthetic token -> triggers Bandit HIGH + secret CRITICAL
    synth_pat = "ghp_" + ("a1b2" * 9)
    app_file.write_text(
        "import subprocess\n"
        f'TOKEN = "{synth_pat}"\n'
        "def bad(v: str) -> None:\n    subprocess.run(v, shell=True, check=False)\n",
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        ["self-review", "--repo-root", str(repo_dir), "--arm", "A1", "--fail-on-high", "--json"],
    )
    assert res.exit_code == 1
    data = json.loads(res.stdout)
    assert any(f["severity"] in ("HIGH", "CRITICAL") for f in data["findings"])
