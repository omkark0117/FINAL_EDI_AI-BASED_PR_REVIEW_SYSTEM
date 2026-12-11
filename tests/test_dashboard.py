"""Phase 6D tests for read-only FastAPI dashboard, XSS escaping, DB failures, and CLI serve."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from reflexiguard.adapters.app import create_app
from reflexiguard.adapters.cli import app as cli_app
from reflexiguard.cache.migrations import SCHEMA_VERSION
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import (
    GitHubSettings,
    ResourceSettings,
    Settings,
    StorageSettings,
)
from reflexiguard.core.deadline import Deadline
from reflexiguard.llm.provider import InstalledModelInfo, LLMProvider, OllamaHealth
from reflexiguard.resources.manager import ResourceManager, SystemSample

runner = CliRunner()


class _HealthyRam(ResourceManager):
    def __init__(self) -> None:
        super().__init__(settings=ResourceSettings())

    def sample_once(self) -> SystemSample:
        s = SystemSample(
            ts=0.0,
            available_ram_gib=7.5,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=15.0,
            app_rss_mib=95.0,
            ollama_rss_mib=0.0,
        )
        self._last_sample = s
        return s


class _FakeLLMProvider(LLMProvider):
    def __init__(self, *, reachable: bool = True) -> None:
        self._reachable = reachable

    @property
    def provider_name(self) -> str:
        return "fake-ollama"

    async def health_check(
        self, *, model: str | None = None, deadline: Deadline | None = None
    ) -> OllamaHealth:
        return OllamaHealth(
            reachable=self._reachable,
            base_url="http://localhost:11434",
            configured_model=model or "qwen2.5-coder:3b",
            model_installed=self._reachable,
            resident_models=("qwen2.5-coder:3b",) if self._reachable else (),
            error=None if self._reachable else "connection refused",
        )

    async def list_models(self, *, deadline: Deadline | None = None) -> list[InstalledModelInfo]:
        return []

    async def generate(self, request: object, *, deadline: Deadline | None = None) -> object:
        raise NotImplementedError

    async def repair_json(
        self,
        request: object,
        *,
        malformed_text: str,
        error_hint: str,
        deadline: Deadline | None = None,
    ) -> object:
        raise NotImplementedError

    async def unload_model(self, model: str, *, deadline: Deadline | None = None) -> None:
        return None

    async def aclose(self) -> None:
        return None


@pytest.mark.unit
def test_dashboard_empty_state_read_only_and_health_views(tmp_path: Path) -> None:
    cfg_val = "".join(["unit-", "hmac-", "should-not-appear"])
    settings = Settings(
        storage=StorageSettings(db_path=tmp_path / "dash_empty.db"),
        github=GitHubSettings(webhook_secret=cfg_val),  # type: ignore[arg-type]
    )
    app = create_app(
        settings=settings,
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(reachable=True),
    )

    with TestClient(app) as client:
        for path in ("/", "/dashboard", "/dashboard/policy", "/dashboard/health"):
            res = client.get(path)
            assert res.status_code == 200
            assert cfg_val not in res.text

        assert "No review runs recorded yet." in client.get("/dashboard").text
        assert "COLD_START" in client.get("/dashboard/policy").text
        health_html = client.get("/dashboard/health").text
        assert "AVAILABLE" in health_html
        assert f"schema v{SCHEMA_VERSION}" in health_html

        missing = client.get("/dashboard/reviews/does-not-exist")
        assert missing.status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/docs").status_code == 404

        # Strictly read-only: reject POST/PUT/PATCH/DELETE on all dashboard endpoints
        for route in (
            "/dashboard",
            "/dashboard/policy",
            "/dashboard/health",
            "/dashboard/reviews/run_1",
        ):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                r = client.request(method, route)
                assert r.status_code == 405


@pytest.mark.unit
def test_dashboard_xss_escaping_secret_redaction_and_details(tmp_path: Path) -> None:
    db_path = tmp_path / "dash_xss.db"
    xss_payload = "<script>alert('xss')</script>"
    fake_tok = "ghp_" + "X" * 30
    with SQLiteStore(db_path) as store:
        store.record_run(
            run_id="run_xss_1",
            repo=f"octo/{xss_payload}",
            pr_number=55,
            head_sha="sha_xss_head_1",
            status="PARTIAL",
            summary_payload={
                "findings": 1,
                "arm": "auto",
                "arm_distribution": {"A2": 1},
                "escalated_to_human": True,
                "escalation_attempted": True,
                "escalation_succeeded": False,
                "escalation_reasons": [f"Escalated due to {xss_payload}"],
                "escalation_errors": [f"API error with token={fake_tok}"],
                "partial_reasons": [f"Warning {xss_payload}"],
                "findings_preview": [
                    {
                        "severity": "HIGH",
                        "rule_id": "BANDIT:B608",
                        "file": f"src/{xss_payload}.py",
                        "line_start": 10,
                        "message": f"SQL sink {xss_payload} tok={fake_tok}",
                    }
                ],
            },
            started_at=1700000000.0,
            finished_at=1700000005.0,
        )
        store.record_decision(
            run_id="run_xss_1",
            unit_id=f"u_{xss_payload}",
            decision_payload={
                "chosen_arm": "A2",
                "voi": 0.42,
                "estimated_cost_sec": 12.5,
                "hard_rule_hits": ["HR_SECURITY_SENSITIVE_FLOOR"],
                "rationale": f"Rationale {xss_payload}",
                "reasons": [f"reason={xss_payload}"],
            },
        )
        store.record_metric(run_id="run_xss_1", metric_name="total_review_sec", metric_value=5.0)

    settings = Settings(storage=StorageSettings(db_path=db_path))
    app = create_app(
        settings=settings,
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(reachable=False),
    )

    with TestClient(app) as client:
        for path in (
            "/dashboard",
            "/dashboard/reviews/run_xss_1",
            "/dashboard/policy",
            "/dashboard/health",
        ):
            html_body = client.get(path).text
            assert "<script>" not in html_body
            assert fake_tok not in html_body
            assert "alert(&#x27;xss&#x27;)" in html_body or path == "/dashboard/health"

        detail_html = client.get("/dashboard/reviews/run_xss_1").text
        assert "BANDIT:B608" in detail_html
        assert "HR_SECURITY_SENSITIVE_FLOOR" in detail_html
        assert "UNAVAILABLE" in client.get("/dashboard/health").text


@pytest.mark.unit
def test_dashboard_handles_database_failures_gracefully(tmp_path: Path) -> None:
    db_path = tmp_path / "dash_err.db"
    store = SQLiteStore(db_path)
    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=db_path)),
        store=store,
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(reachable=False),
    )

    def _boom(*_a: object, **_kw: object) -> object:
        raise sqlite3.OperationalError("simulated db outage")

    with TestClient(app) as client:
        store.list_runs = _boom  # type: ignore[method-assign]
        store.list_decisions = _boom  # type: ignore[method-assign]
        store.check_health = _boom  # type: ignore[method-assign]

        ov = client.get("/dashboard")
        pol = client.get("/dashboard/policy")
        hl = client.get("/dashboard/health")
        assert ov.status_code == 200
        assert pol.status_code == 200
        assert hl.status_code == 200
        assert "Database Error" in ov.text
        assert "Database Error" in pol.text
        assert "ERROR" in hl.text

    store.close()


@pytest.mark.unit
def test_cli_serve_help_compatible(tmp_path: Path) -> None:
    res = runner.invoke(cli_app, ["serve", "--help"])
    assert res.exit_code == 0
    assert "--host" in res.stdout
    assert "--port" in res.stdout


@pytest.mark.unit
def test_dashboard_json_api_overview_runs_findings_status_and_settings(tmp_path: Path) -> None:
    cfg_val = "".join(["unit-", "webhook-", "secret-never-shown"])
    fake_tok = "ghp_" + "Z" * 30
    db_path = tmp_path / "dash_api.db"
    with SQLiteStore(db_path) as store:
        store.record_run(
            run_id="run_api_1",
            repo="octo/secure-app",
            pr_number=7,
            head_sha="sha_api_head_001",
            status="PARTIAL",
            summary_payload={
                "findings": 2,
                "arm": "A2",
                "arm_distribution": {"A2": 1},
                "severity_counts": {"HIGH": 1, "LOW": 1},
                "partial_reasons": ["scanner:radon:PARTIAL (radon_file_parse_error)"],
                "files_reviewed": [
                    {"path": "app.py", "status": "added", "language": "python", "skip_reason": None}
                ],
                "findings_preview": [
                    {
                        "fingerprint": "1" * 32,
                        "source": "scanner",
                        "rule_id": "BANDIT:B602",
                        "category": "security",
                        "severity": "HIGH",
                        "confidence": 0.92,
                        "file": "app.py",
                        "line_start": 12,
                        "line_end": 12,
                        "cwe": "CWE-78",
                        "message": f"subprocess call with shell=True tok={fake_tok}",
                        "suggested_fix": "Use shell=False.",
                    },
                    {
                        "fingerprint": "2" * 32,
                        "source": "scanner",
                        "rule_id": "BANDIT:B603",
                        "category": "security",
                        "severity": "LOW",
                        "confidence": 0.92,
                        "file": "safe.py",
                        "line_start": 18,
                        "line_end": 18,
                        "cwe": "CWE-78",
                        "message": "subprocess call - check for execution of untrusted input.",
                    },
                ],
            },
            started_at=1700000100.0,
            finished_at=1700000112.0,
        )
        store.record_decision(
            run_id="run_api_1",
            unit_id="u1",
            decision_payload={
                "chosen_arm": "A2",
                "voi": 0.25,
                "estimated_cost_sec": 10.0,
                "hard_rule_hits": [],
                "rationale": "Standard review selected",
            },
        )

    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        github=GitHubSettings(webhook_secret=cfg_val),  # type: ignore[arg-type]
    )
    app = create_app(
        settings=settings,
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(reachable=True),
    )

    with TestClient(app) as client:
        ov = client.get("/api/dashboard/overview")
        assert ov.status_code == 200
        ov_data = ov.json()
        assert ov_data["db_available"] is True
        assert ov_data["stats"]["total_prs_reviewed"] == 1
        assert ov_data["stats"]["security_issues_detected"] == 2
        assert ov_data["stats"]["partial_reviews"] == 1
        assert len(ov_data["reviews_over_time"]) == 1

        runs_res = client.get("/api/dashboard/runs?status=partial&q=secure-app")
        assert runs_res.status_code == 200
        runs_items = runs_res.json()["items"]
        assert len(runs_items) == 1
        assert runs_items[0]["friendly_status"] == "Partial"
        assert "syntax errors" in runs_items[0]["limitations"][0].lower()

        detail_res = client.get("/api/dashboard/runs/run_api_1")
        assert detail_res.status_code == 200
        detail = detail_res.json()
        assert detail["review"]["headline"] == "Review completed with some analysis limitations"
        assert len(detail["files_reviewed"]) == 1
        assert detail["technical"]["decisions"][0]["chosen_arm"] == "A2"

        assert client.get("/api/dashboard/runs/missing").status_code == 404

        findings_res = client.get("/api/dashboard/findings?severity=HIGH")
        assert findings_res.status_code == 200
        f_items = findings_res.json()["items"]
        assert len(f_items) == 1
        assert f_items[0]["title"] == "Potential Command Injection"
        assert f_items[0]["technical"]["rule_id"] == "BANDIT:B602"
        assert fake_tok not in f_items[0]["technical"]["raw_message"]

        status_res = client.get("/api/dashboard/status")
        assert status_res.status_code == 200
        st = status_res.json()
        assert cfg_val not in status_res.text
        assert st["components"]["backend"]["status"] == "Operational"
        assert st["components"]["ollama"]["status"] == "Operational"
        assert st["components"]["database"]["status"] == "Operational"

        settings_res = client.get("/api/dashboard/settings")
        assert settings_res.status_code == 200
        assert settings_res.json()["preview_only_mode"] is False

        # Path traversal attempt in static asset serving returns 404
        assert client.get("/dashboard/assets/../../pyproject.toml").status_code == 404


_UI_HEADERS = {"Origin": "http://127.0.0.1:8080", "X-ReflexiGuard-UI": "1"}


@pytest.mark.unit
def test_dashboard_manual_review_submission_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64
    import time

    import httpx
    import respx

    from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
    from reflexiguard.github.auth import TokenAuth
    from reflexiguard.github.client import GitHubClient

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)

    # Without GitHub token configured -> returns friendly 400 JSON without stack trace
    app_no_auth = create_app(
        settings=Settings(storage=StorageSettings(db_path=tmp_path / "no_auth.db")),
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(reachable=False),
    )
    with TestClient(app_no_auth) as client:
        bad_slug = client.post(
            "/api/dashboard/reviews",
            json={"repo": "not-a-repo", "pr_number": 1, "depth": "A1"},
            headers=_UI_HEADERS,
        )
        assert bad_slug.status_code == 400
        assert "owner/repository" in bad_slug.json()["detail"]

        no_tok = client.post(
            "/api/dashboard/reviews",
            json={"repo": "octo/demo", "pr_number": 1, "depth": "A1"},
            headers=_UI_HEADERS,
        )
        assert no_tok.status_code == 400
        assert "GITHUB_TOKEN" in no_tok.json()["detail"]

    # With working client_factory -> submits via bounded worker queue and completes cleanly
    clean_src = b"def add(a: int, b: int) -> int:\n    return a + b\n"
    clean_patch = "@@ -0,0 +1,2 @@\n+def add(a: int, b: int) -> int:\n+    return a + b\n"
    with respx.mock(base_url="https://api.github.com") as gh_mock:
        gh_mock.get("/repos/octo/demo/pulls/5").mock(
            return_value=httpx.Response(
                200,
                json={
                    "number": 5,
                    "title": "Clean helper",
                    "body": "",
                    "user": {"login": "alice"},
                    "base": {"sha": "base1"},
                    "head": {"sha": "head5"},
                },
            )
        )
        gh_mock.get("/repos/octo/demo/pulls/5/files").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "filename": "math_utils.py",
                        "status": "added",
                        "changes": 2,
                        "patch": clean_patch,
                    }
                ],
            )
        )
        gh_mock.get("/repos/octo/demo/contents/math_utils.py").mock(
            return_value=httpx.Response(
                200,
                json={
                    "type": "file",
                    "size": len(clean_src),
                    "encoding": "base64",
                    "content": base64.b64encode(clean_src).decode("ascii"),
                },
            )
        )

        app_ok = create_app(
            settings=Settings(storage=StorageSettings(db_path=tmp_path / "manual_ok.db")),
            resources=_HealthyRam(),
            llm_provider=_FakeLLMProvider(reachable=False),
            scanners=[RuffScanner()],
            client_factory=lambda: GitHubClient(TokenAuth("tok_manual_test")),
        )
        with TestClient(app_ok) as client:
            sub = client.post(
                "/api/dashboard/reviews",
                json={"repo": "octo/demo", "pr_number": 5, "depth": "A1"},
                headers=_UI_HEADERS,
            )
            assert sub.status_code == 202
            job_id = sub.json()["job_id"]
            job_data = sub.json()
            for _ in range(40):
                poll = client.get(f"/api/dashboard/reviews/jobs/{job_id}")
                assert poll.status_code == 200
                job_data = poll.json()
                if job_data["status"] in ("completed", "partial", "failed"):
                    break
                time.sleep(0.05)

            assert job_data["status"] == "completed"
            assert job_data["run_id"]
            detail = client.get(f"/api/dashboard/runs/{job_data['run_id']}")
            assert detail.status_code == 200
            assert detail.json()["review"]["headline"] == "No major security issues detected"


@pytest.mark.unit
def test_dashboard_runtime_github_token_and_repo_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx
    import respx

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)

    good_pat = "ghp_" + "A1b2C3d4" * 4
    bad_pat = "ghp_" + "BadToken" * 3

    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=tmp_path / "tok_switch.db")),
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(reachable=False),
    )

    with respx.mock(base_url="https://api.github.com") as gh_mock, TestClient(app) as client:

        def _user_handler(request: httpx.Request) -> httpx.Response:
            auth_hdr = request.headers.get("Authorization", "")
            if good_pat in auth_hdr:
                return httpx.Response(200, json={"login": "second-account"})
            return httpx.Response(401, json={"message": "Bad credentials"})

        gh_mock.get("/user").mock(side_effect=_user_handler)
        gh_mock.get("/user/repos").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "full_name": "second-account/private-service",
                        "private": True,
                        "default_branch": "main",
                        "updated_at": "2026-12-05T12:00:00Z",
                    }
                ],
            )
        )
        gh_mock.get("/repos/second-account/private-service/pulls").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "number": 4,
                        "title": "Harden auth middleware",
                        "state": "open",
                        "head": {"ref": "feat/auth"},
                    }
                ],
            )
        )

        # Unauthenticated session cannot browse repositories
        unauth_repos = client.get("/api/dashboard/github/repos")
        assert unauth_repos.status_code == 401

        # Reject invalid token without echoing any token text
        bad_res = client.post(
            "/api/dashboard/github/token",
            json={"token": bad_pat},
            headers=_UI_HEADERS,
        )
        assert bad_res.status_code == 401
        assert bad_pat not in bad_res.text

        # Connect valid token -> unlocks private repos and sets HttpOnly Strict session cookie
        ok_res = client.post(
            "/api/dashboard/github/token",
            json={"token": good_pat},
            headers=_UI_HEADERS,
        )
        assert ok_res.status_code == 200
        ok_body = ok_res.json()
        assert ok_body["configured"] is True
        assert ok_body["source"] == "custom"
        assert ok_body["account_login"] == "second-account"
        assert ok_body["session_connected"] is True
        assert good_pat not in ok_res.text
        set_cookie = ok_res.headers.get("set-cookie", "").lower()
        assert "reflexiguard_gh_session=" in set_cookie
        assert "httponly" in set_cookie
        assert "samesite=strict" in set_cookie
        assert "path=/api/dashboard" in set_cookie

        settings_res = client.get("/api/dashboard/settings")
        assert settings_res.status_code == 200
        assert settings_res.json()["github_token_source"] == "custom"
        assert settings_res.json()["github_account_login"] == "second-account"
        assert settings_res.json()["github_session_connected"] is True
        assert good_pat not in settings_res.text

        repos_res = client.get("/api/dashboard/github/repos")
        assert repos_res.status_code == 200
        assert repos_res.json()["repos"][0]["full_name"] == "second-account/private-service"
        assert repos_res.json()["repos"][0]["private"] is True

        pulls_res = client.get("/api/dashboard/github/repos/second-account/private-service/pulls")
        assert pulls_res.status_code == 200
        assert pulls_res.json()["items"][0]["number"] == 4

        # Disconnect restores unconfigured state cleanly and invalidates session browsing
        del_res = client.delete("/api/dashboard/github/token", headers=_UI_HEADERS)
        assert del_res.status_code == 200
        assert del_res.json()["configured"] is False
        assert del_res.json()["source"] == "none"
        assert del_res.json()["session_connected"] is False
        assert client.get("/api/dashboard/github/repos").status_code == 401


@pytest.mark.unit
def test_friendly_review_status_consistent_completed_tone() -> None:
    from reflexiguard.adapters.dashboard_api import _user_status_summary

    clean = _user_status_summary("COMPLETE", 0, {})
    low_only = _user_status_summary("COMPLETE", 4, {"LOW": 3, "MEDIUM": 1})
    high_found = _user_status_summary("COMPLETE", 7, {"HIGH": 2, "LOW": 5})

    for info in (clean, low_only, high_found):
        assert info["label"] == "Completed"
        assert info["tone"] == "success"
    assert low_only["headline"] == "Potential issues require attention"
    assert high_found["headline"] == "Potential issues require attention"
    assert clean["headline"] == "No major security issues detected"
    assert _user_status_summary("PARTIAL", 2, {"HIGH": 1})["tone"] == "warning"
    assert _user_status_summary("FAILED", 0, {})["tone"] == "danger"
