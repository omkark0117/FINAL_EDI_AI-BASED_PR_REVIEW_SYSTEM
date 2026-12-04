"""Phase 6D tests for read-only FastAPI dashboard, XSS escaping, DB failures, and CLI serve."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from reflexiguard.adapters.app import create_app
from reflexiguard.adapters.cli import app as cli_app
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
        assert "schema v2" in health_html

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
