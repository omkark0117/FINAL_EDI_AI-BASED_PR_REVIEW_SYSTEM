"""Security regression tests for GitHub PAT redaction, session isolation, CSRF, and shutdown."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from reflexiguard.adapters.app import create_app
from reflexiguard.adapters.webhook import (
    SESSION_COOKIE_NAME,
    JobAuthContext,
    WebhookJob,
    WebhookReviewService,
    verify_github_signature,
)
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import GitHubSettings, ResourceSettings, Settings, StorageSettings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    ChangedFile,
    ChangedUnit,
    FileChangeStatus,
    Finding,
    FindingSource,
    FindingTrace,
    Severity,
)
from reflexiguard.llm.provider import InstalledModelInfo, LLMProvider, OllamaHealth
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.resources.manager import ResourceManager, SystemSample
from reflexiguard.resources.scheduler import PriorityTaskScheduler
from reflexiguard.validation.findings import (
    contains_raw_secret_like,
    redact_finding_secrets,
    redact_secret_text,
    validate_findings,
)

_UI_HEADERS = {"Origin": "http://127.0.0.1:8080", "X-ReflexiGuard-UI": "1"}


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
    @property
    def provider_name(self) -> str:
        return "fake-ollama"

    async def health_check(
        self, *, model: str | None = None, deadline: Deadline | None = None
    ) -> OllamaHealth:
        return OllamaHealth(
            reachable=False,
            base_url="http://localhost:11434",
            configured_model=model or "qwen2.5-coder:3b",
            model_installed=False,
            resident_models=(),
            error="offline",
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
def test_secret_redaction_covers_classic_and_fine_grained_github_tokens(tmp_path: Path) -> None:
    classic_tokens = [
        "ghp_" + "UnitClassic" * 3,
        "gho_" + "UnitOAuth00" * 3,
        "ghu_" + "UnitUserTok" * 3,
        "ghs_" + "UnitSrvTok0" * 3,
        "ghr_" + "UnitRefTok0" * 3,
    ]
    fine_pat = "github_pat_" + "UnitFine01" * 2 + "_" + "SyntheticPatSeg" * 3

    for tok in [*classic_tokens, fine_pat]:
        assert contains_raw_secret_like(f"header {tok} tail") is True
        masked = redact_secret_text(f"error with token={tok} here")
        assert tok not in masked
        assert "[REDACTED]" in masked

        finding = Finding(
            fingerprint="0" * 32,
            source=FindingSource.SCANNER,
            rule_id="SECRET:TEST",
            category="security",
            severity=Severity.CRITICAL,
            confidence=0.95,
            file="src/cfg.py",
            line_start=1,
            line_end=1,
            evidence=f"TOKEN = '{tok}'",
            message=f"Exposed token {tok}",
            suggested_fix=f"Remove {tok}",
            cwe="CWE-798",
            trace=FindingTrace(stage="test"),
        )
        redacted_finding = redact_finding_secrets(finding)
        assert tok not in redacted_finding.evidence
        assert tok not in redacted_finding.message
        assert tok not in redacted_finding.suggested_fix

    # Validate end-to-end validate_findings keeps normal text and redacts fine-grained PAT
    val_res = validate_findings(
        [
            Finding(
                fingerprint="0" * 32,
                source=FindingSource.SCANNER,
                rule_id="SECRET:FG",
                category="secret_exposure",
                severity=Severity.CRITICAL,
                confidence=1.0,
                file="src/cfg.py",
                line_start=1,
                line_end=1,
                evidence=fine_pat,
                message=f"Fine-grained secret {fine_pat}",
                suggested_fix=f"Revoke {fine_pat}",
                trace=FindingTrace(stage="test"),
            )
        ],
        file_lines_by_path={"src/cfg.py": [f"TOK = '{fine_pat}'"]},
        changed_files={
            "src/cfg.py": ChangedFile(
                path="src/cfg.py", status=FileChangeStatus.ADDED, added_lines=(1,)
            )
        },
        units_by_file={
            "src/cfg.py": [
                ChangedUnit(
                    unit_id="u1",
                    file_path="src/cfg.py",
                    language="python",
                    symbol_name="module",
                    symbol_kind="module",
                    line_start=1,
                    line_end=1,
                    changed_lines=(1,),
                    content_sha256="abc",
                )
            ]
        },
    )
    assert len(val_res.findings) == 1
    assert fine_pat not in val_res.findings[0].message
    assert fine_pat not in val_res.findings[0].evidence

    # Logger and JobAuthContext / WebhookJob representations never expose tokens or cookies
    logger = StructuredLogger(tmp_path / "sec.jsonl", run_id="r1")
    rec = logger.log(
        "ERROR",
        "gh_err",
        msg=f"Bearer {fine_pat}",
        cookie="reflexiguard_gh_session=secret_cookie_val_12345",
    )
    serialized = str(rec)
    assert fine_pat not in serialized
    assert "secret_cookie_val_12345" not in serialized

    ctx = JobAuthContext(
        source="session",
        token=SecretStr(fine_pat),
        session_id="sess_secret_id_xyz",
        account_login="alice",
    )
    job = WebhookJob(
        delivery_id="manual_1",
        event_type="manual_dashboard",
        action="manual",
        owner="alice",
        repo="priv",
        pr_number=1,
        head_sha="manual-latest",
        manual_job_id="job_1",
        auth_context=ctx,
    )
    assert fine_pat not in repr(ctx)
    assert fine_pat not in str(ctx)
    assert "sess_secret_id_xyz" not in repr(ctx)
    assert fine_pat not in repr(job)
    assert fine_pat not in str(job)
    assert "sess_secret_id_xyz" not in repr(job)


@pytest.mark.unit
def test_api_error_responses_redact_fine_grained_pat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    fine_pat = "github_pat_" + "ApiErrUnit" * 2 + "_" + "FakeSeg00" * 3

    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=tmp_path / "api_err.db")),
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(),
    )
    with respx.mock(base_url="https://api.github.com") as gh_mock, TestClient(app) as client:
        gh_mock.get("/user").mock(return_value=httpx.Response(200, json={"login": "alice"}))
        gh_mock.get("/user/repos").mock(
            return_value=httpx.Response(
                403,
                json={"message": f"Access denied for token {fine_pat}"},
            )
        )
        gh_mock.get("/repos/alice/r1/pulls").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "number": 11,
                        "title": f"Fix leaked {fine_pat}",
                        "state": "open",
                        "head": {"ref": "fix/tok"},
                    }
                ],
            )
        )
        conn = client.post(
            "/api/dashboard/github/token",
            json={"token": fine_pat},
            headers=_UI_HEADERS,
        )
        assert conn.status_code == 200
        assert fine_pat not in conn.text

        repos_res = client.get("/api/dashboard/github/repos")
        assert repos_res.status_code == 403
        assert repos_res.json()["error_code"] == "INSUFFICIENT_PERMISSIONS"
        assert fine_pat not in repos_res.text
        # Session must remain active when repo fetch fails with 403
        assert client.get("/api/dashboard/settings").json()["github_session_connected"] is True

        pulls_res = client.get("/api/dashboard/github/repos/alice/r1/pulls")
        assert pulls_res.status_code == 200
        assert fine_pat not in pulls_res.text
        assert "[REDACTED]" in pulls_res.text


@pytest.mark.unit
def test_two_browser_sessions_isolated_and_env_token_not_exposed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_pat = "ghp_" + "ServerEnvTok" * 3
    pat_a = "ghp_" + "AliceToken00" * 3
    pat_a_rotated = "github_pat_" + "AliceNew0" * 2 + "_" + "RotateSeg" * 3
    pat_b = "ghp_" + "BobToken0000" * 3
    monkeypatch.setenv("GITHUB_TOKEN", env_pat)

    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=tmp_path / "multi_sess.db")),
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(),
    )

    with respx.mock(base_url="https://api.github.com") as gh_mock:

        def _user(req: httpx.Request) -> httpx.Response:
            auth = req.headers.get("Authorization", "")
            if pat_a in auth or pat_a_rotated in auth:
                return httpx.Response(200, json={"login": "alice"})
            if pat_b in auth:
                return httpx.Response(200, json={"login": "bob"})
            if env_pat in auth:
                return httpx.Response(200, json={"login": "server-admin"})
            return httpx.Response(401, json={"message": "Bad credentials"})

        def _repos(req: httpx.Request) -> httpx.Response:
            auth = req.headers.get("Authorization", "")
            if pat_a in auth or pat_a_rotated in auth:
                return httpx.Response(
                    200,
                    json=[
                        {
                            "full_name": "alice/secret-alpha",
                            "private": True,
                            "default_branch": "main",
                            "updated_at": "2026-12-07T00:00:00Z",
                        }
                    ],
                )
            if pat_b in auth:
                return httpx.Response(
                    200,
                    json=[
                        {
                            "full_name": "bob/secret-beta",
                            "private": True,
                            "default_branch": "main",
                            "updated_at": "2026-12-07T00:00:00Z",
                        }
                    ],
                )
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "server-admin/admin-only",
                        "private": True,
                        "default_branch": "main",
                        "updated_at": "2026-12-07T00:00:00Z",
                    }
                ],
            )

        gh_mock.get("/user").mock(side_effect=_user)
        gh_mock.get("/user/repos").mock(side_effect=_repos)

        with TestClient(app) as client_a:
            client_b = TestClient(app)
            client_anon = TestClient(app)

            # Server env token must NEVER expose admin's login or private repos to browser sessions
            anon_settings = client_anon.get("/api/dashboard/settings").json()
            assert anon_settings["github_token_source"] == "environment"
            assert anon_settings["github_session_connected"] is False
            assert anon_settings["github_account_login"] is None
            assert anon_settings["server_auth_configured"] is True
            assert client_anon.get("/api/dashboard/github/repos").status_code == 401

            # Client A connects as @alice
            res_a = client_a.post(
                "/api/dashboard/github/token",
                json={"token": pat_a},
                headers=_UI_HEADERS,
            )
            assert res_a.status_code == 200
            assert res_a.json()["account_login"] == "alice"
            assert res_a.json()["session_connected"] is True
            cookie_a1 = client_a.cookies.get(SESSION_COOKIE_NAME)
            assert cookie_a1

            # Reconnecting Client A rotates session ID and invalidates previous cookie
            res_a2 = client_a.post(
                "/api/dashboard/github/token",
                json={"token": pat_a_rotated},
                headers=_UI_HEADERS,
            )
            assert res_a2.status_code == 200
            cookie_a2 = client_a.cookies.get(SESSION_COOKIE_NAME)
            assert cookie_a2 and cookie_a2 != cookie_a1
            stale_client = TestClient(app)
            stale_client.cookies.set(SESSION_COOKIE_NAME, cookie_a1)
            assert stale_client.get("/api/dashboard/github/repos").status_code == 401

            # Client B connects as @bob without affecting Client A
            res_b = client_b.post(
                "/api/dashboard/github/token",
                json={"token": pat_b},
                headers=_UI_HEADERS,
            )
            assert res_b.status_code == 200
            assert res_b.json()["account_login"] == "bob"

            # Each client sees ONLY its own account and repositories
            repos_a = client_a.get("/api/dashboard/github/repos").json()
            repos_b = client_b.get("/api/dashboard/github/repos").json()
            assert repos_a["account_login"] == "alice"
            assert [r["full_name"] for r in repos_a["repos"]] == ["alice/secret-alpha"]
            assert repos_b["account_login"] == "bob"
            assert [r["full_name"] for r in repos_b["repos"]] == ["bob/secret-beta"]

            assert client_a.get("/api/dashboard/settings").json()["github_account_login"] == "alice"
            assert client_b.get("/api/dashboard/settings").json()["github_account_login"] == "bob"

            # Disconnecting Client B does not affect Client A
            del_b = client_b.delete("/api/dashboard/github/token", headers=_UI_HEADERS)
            assert del_b.status_code == 200
            assert del_b.json()["session_connected"] is False
            assert del_b.json()["account_login"] is None
            assert del_b.json()["source"] == "environment"
            assert client_b.get("/api/dashboard/github/repos").status_code == 401

            # Client A remains authenticated and sees only Alice's repos
            repos_a_after = client_a.get("/api/dashboard/github/repos")
            assert repos_a_after.status_code == 200
            assert repos_a_after.json()["account_login"] == "alice"

        # HTTPS request sets Secure attribute on cookie
        app_https = create_app(
            settings=Settings(storage=StorageSettings(db_path=tmp_path / "multi_sess_https.db")),
            resources=_HealthyRam(),
            llm_provider=_FakeLLMProvider(),
        )
        with TestClient(app_https, base_url="https://127.0.0.1:8080") as https_client:
            https_res = https_client.post(
                "/api/dashboard/github/token",
                json={"token": pat_a},
                headers={"Origin": "https://127.0.0.1:8080", "X-ReflexiGuard-UI": "1"},
            )
            assert https_res.status_code == 200
            assert "secure" in https_res.headers.get("set-cookie", "").lower()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_session_expiration_and_queued_job_credential_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_pat = "ghp_" + "EnvWebhook00" * 3
    pat_a = "ghp_" + "AliceQueue00" * 3
    pat_b = "ghp_" + "BobQueue0000" * 3
    pat_b_temp = "ghp_" + "BobTempDrop0" * 3
    monkeypatch.setenv("GITHUB_TOKEN", env_pat)

    store = SQLiteStore(tmp_path / "job_iso.db")
    resources = _HealthyRam()
    scheduler = PriorityTaskScheduler(llm_slots=1, max_queue_size=8)
    settings = Settings(storage=StorageSettings(db_path=tmp_path / "job_iso.db"))
    service = WebhookReviewService(
        settings=settings,
        store=store,
        resources=resources,
        scheduler=scheduler,
        llm_provider=_FakeLLMProvider(),
        session_ttl_seconds=0.25,
    )

    # 1) Session expires automatically after inactivity TTL
    sid_tmp = service.set_session_github_auth(pat_b_temp, account_login="temp")
    assert service.has_session_github_auth(sid_tmp) is True
    # Advance monotonic clock past TTL via direct session timestamp backdate
    service._sessions[sid_tmp].last_seen_at -= 5.0
    assert service.has_session_github_auth(sid_tmp) is False
    assert service.active_session_count() == 0

    # 2) Queue two manual jobs from different sessions, one pending disconnect, and one webhook job
    sid_a = service.set_session_github_auth(pat_a, account_login="alice")
    sid_b = service.set_session_github_auth(pat_b, account_login="bob")
    sid_b2 = service.set_session_github_auth(pat_b_temp, account_login="bob-cancelled")

    c1, p1 = service.submit_manual_review(
        repo_slug="alice/r1", pr_number=1, depth="A1", session_id=sid_a
    )
    c2, p2 = service.submit_manual_review(
        repo_slug="bob/r2", pr_number=2, depth="A1", session_id=sid_b
    )
    c3, p3 = service.submit_manual_review(
        repo_slug="bob/r-cancelled", pr_number=9, depth="A1", session_id=sid_b2
    )
    assert c1 == 202 and c2 == 202 and c3 == 202

    # Disconnecting sid_b2 cancels ONLY sid_b2's pending queued job and leaves others untouched
    dropped = service.clear_session_github_auth(sid_b2)
    assert dropped == 1
    cancelled_job = service.get_manual_job(p3["job_id"])
    assert cancelled_job is not None
    assert cancelled_job["status"] == "failed"
    assert cancelled_job["error"] == "session_disconnected"

    # Webhook job must strictly use server env token (never browser PATs)
    wh_job = WebhookJob(
        delivery_id="deliv_srv_1",
        event_type="pull_request",
        action="opened",
        owner="srv",
        repo="r3",
        pr_number=3,
        head_sha="sha3333",
    )
    c_wh, _ = service.submit_job(wh_job)
    assert c_wh == 202

    # Even if Client A later disconnects AFTER submitting job 1 (not queued-cancelled? wait: test
    # simultaneous queued execution where sid_a and sid_b stay connected OR sid_a changes token)
    # Rotating sid_a BEFORE worker runs must NOT alter the token bound to p1!
    pat_a_rotated = "ghp_" + "AliceRotated" * 3
    _sid_a_new = service.set_session_github_auth(
        pat_a_rotated, account_login="alice", previous_session_id=sid_a
    )

    seen_auth_by_repo: dict[str, list[str]] = {"alice/r1": [], "bob/r2": [], "srv/r3": []}
    clean_src = b"def ok() -> int:\n    return 1\n"
    clean_patch = "@@ -0,0 +1,2 @@\n+def ok() -> int:\n+    return 1\n"

    def _make_pr_handler(repo_slug: str, pr_num: int, sha: str) -> Any:
        def _handler(req: httpx.Request) -> httpx.Response:
            seen_auth_by_repo[repo_slug].append(req.headers.get("Authorization", ""))
            return httpx.Response(
                200,
                json={
                    "number": pr_num,
                    "title": f"Clean {repo_slug}",
                    "body": "",
                    "user": {"login": "dev"},
                    "base": {"sha": "base0"},
                    "head": {"sha": sha},
                },
            )

        return _handler

    def _make_files_handler(repo_slug: str) -> Any:
        def _handler(req: httpx.Request) -> httpx.Response:
            seen_auth_by_repo[repo_slug].append(req.headers.get("Authorization", ""))
            return httpx.Response(
                200,
                json=[
                    {
                        "filename": "app.py",
                        "status": "added",
                        "changes": 2,
                        "patch": clean_patch,
                    }
                ],
            )

        return _handler

    def _make_content_handler(repo_slug: str) -> Any:
        def _handler(req: httpx.Request) -> httpx.Response:
            seen_auth_by_repo[repo_slug].append(req.headers.get("Authorization", ""))
            return httpx.Response(
                200,
                json={
                    "type": "file",
                    "size": len(clean_src),
                    "encoding": "base64",
                    "content": base64.b64encode(clean_src).decode("ascii"),
                },
            )

        return _handler

    with respx.mock(base_url="https://api.github.com") as gh_mock:
        for slug, num, sha in [
            ("alice/r1", 1, "head1"),
            ("bob/r2", 2, "head2"),
            ("srv/r3", 3, "sha3333"),
        ]:
            gh_mock.get(f"/repos/{slug}/pulls/{num}").mock(
                side_effect=_make_pr_handler(slug, num, sha)
            )
            gh_mock.get(f"/repos/{slug}/pulls/{num}/files").mock(
                side_effect=_make_files_handler(slug)
            )
            gh_mock.get(f"/repos/{slug}/contents/app.py").mock(
                side_effect=_make_content_handler(slug)
            )

        await service.start()
        try:
            await service.wait_until_idle()
        finally:
            await service.stop()

    assert seen_auth_by_repo["alice/r1"] and all(pat_a in h for h in seen_auth_by_repo["alice/r1"])
    assert seen_auth_by_repo["bob/r2"] and all(pat_b in h for h in seen_auth_by_repo["bob/r2"])
    assert seen_auth_by_repo["srv/r3"] and all(env_pat in h for h in seen_auth_by_repo["srv/r3"])
    assert service.active_session_count() == 0

    # No secret leaked into manual job metadata or SQLite database
    raw_db = (tmp_path / "job_iso.db").read_bytes()
    for secret in (pat_a, pat_b, pat_b_temp, pat_a_rotated, env_pat):
        assert secret.encode("utf-8") not in raw_db
        assert secret not in str(service.get_manual_job(p1["job_id"]))
        assert secret not in str(service.get_manual_job(p2["job_id"]))
    store.close()


@pytest.mark.unit
def test_dashboard_csrf_and_origin_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    fake_pat = "ghp_" + "CsrfUnitTest" * 3

    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=tmp_path / "csrf.db")),
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(),
    )

    with respx.mock(base_url="https://api.github.com") as gh_mock, TestClient(app) as client:
        gh_mock.get("/user").mock(return_value=httpx.Response(200, json={"login": "csrf-ok"}))

        # 1. Missing X-ReflexiGuard-UI header -> 403
        r_no_ui = client.post(
            "/api/dashboard/github/token",
            json={"token": fake_pat},
            headers={"Origin": "http://127.0.0.1:8080"},
        )
        assert r_no_ui.status_code == 403

        # 2. Malformed UI header -> 403
        r_bad_ui = client.delete(
            "/api/dashboard/github/token",
            headers={"Origin": "http://127.0.0.1:8080", "X-ReflexiGuard-UI": "0"},
        )
        assert r_bad_ui.status_code == 403

        # 3. Cross-site Sec-Fetch-Site -> 403
        r_cross = client.post(
            "/api/dashboard/github/token",
            json={"token": fake_pat},
            headers={**_UI_HEADERS, "Sec-Fetch-Site": "cross-site"},
        )
        assert r_cross.status_code == 403

        # 4. Same-site (different origin) Sec-Fetch-Site -> 403
        r_same_site = client.post(
            "/api/dashboard/reviews",
            json={"repo": "octo/demo", "pr_number": 1, "depth": "A1"},
            headers={**_UI_HEADERS, "Sec-Fetch-Site": "same-site"},
        )
        assert r_same_site.status_code == 403

        # 5. Untrusted Origin (external or wrong port or null or missing) -> 403
        for bad_origin in (
            "https://evil.example",
            "http://127.0.0.1:9999",
            "http://localhost:3000",
            "null",
            "http://127.0.0.1:8080/path",
        ):
            r_org = client.post(
                "/api/dashboard/github/token",
                json={"token": fake_pat},
                headers={"Origin": bad_origin, "X-ReflexiGuard-UI": "1"},
            )
            assert r_org.status_code == 403

        r_no_origin = client.post(
            "/api/dashboard/github/token",
            json={"token": fake_pat},
            headers={"X-ReflexiGuard-UI": "1"},
        )
        assert r_no_origin.status_code == 403

        # 6. Untrusted Host header -> 403
        r_bad_host = client.post(
            "/api/dashboard/github/token",
            json={"token": fake_pat},
            headers={**_UI_HEADERS, "Host": "evil.example"},
        )
        assert r_bad_host.status_code == 403

        # 7. Valid same-origin UI request succeeds
        r_ok = client.post(
            "/api/dashboard/github/token",
            json={"token": fake_pat},
            headers={**_UI_HEADERS, "Sec-Fetch-Site": "same-origin"},
        )
        assert r_ok.status_code == 200

        # 8. Read-only GET endpoints remain accessible without mutation headers
        assert client.get("/api/dashboard/overview").status_code == 200
        assert client.get("/api/dashboard/settings").status_code == 200
        assert client.get("/api/dashboard/status").status_code == 200

        # 9. DELETE also enforces CSRF and clears cookie when valid
        assert client.delete("/api/dashboard/github/token").status_code == 403
        r_del = client.delete("/api/dashboard/github/token", headers=_UI_HEADERS)
        assert r_del.status_code == 200


@pytest.mark.unit
@pytest.mark.asyncio
async def test_shutdown_clears_sessions_and_pending_jobs_and_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec_unit_test_secret")
    store = SQLiteStore(tmp_path / "shutdown.db")
    service = WebhookReviewService(
        settings=Settings(
            storage=StorageSettings(db_path=tmp_path / "shutdown.db"),
            github=GitHubSettings(webhook_secret=SecretStr("whsec_unit_test_secret")),
        ),
        store=store,
        resources=_HealthyRam(),
        scheduler=PriorityTaskScheduler(llm_slots=1, max_queue_size=8),
        llm_provider=_FakeLLMProvider(),
    )

    s1 = service.set_session_github_auth("ghp_" + "ShutdownOne1" * 2, account_login="u1")
    s2 = service.set_session_github_auth("github_pat_" + "ShutdownTwo_" * 2, account_login="u2")
    code, job_payload = service.submit_manual_review(
        repo_slug="u1/priv", pr_number=7, depth="A1", session_id=s1
    )
    assert code == 202
    assert service.active_session_count() == 2

    await service.stop()
    assert service.active_session_count() == 0
    assert service.has_session_github_auth(s1) is False
    assert service.has_session_github_auth(s2) is False
    assert service.github_auth_summary(s1)["session_connected"] is False

    job_after = service.get_manual_job(job_payload["job_id"])
    assert job_after is not None
    assert job_after["status"] == "failed"
    assert job_after["error"] == "server_shutdown"

    # Repeated shutdown must remain safe and clean
    await service.stop()
    assert service.active_session_count() == 0

    # Verify HMAC signature helper intact
    body = b'{"action":"opened"}'
    assert verify_github_signature("whsec_unit_test_secret", body, "sha256=bad") is False
    store.close()


@pytest.mark.unit
def test_github_connection_api_error_matrix_and_session_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    fine_pat = "github_pat_" + "ErrMatrix0" * 2 + "_" + "SegMatrix" * 3

    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=tmp_path / "err_matrix.db")),
        resources=_HealthyRam(),
        llm_provider=_FakeLLMProvider(),
    )

    with respx.mock(base_url="https://api.github.com") as gh_mock, TestClient(app) as client:
        # Token validation distinguishes 429 rate limit and transport error from 401 invalid token
        gh_mock.get("/user").mock(return_value=httpx.Response(429, headers={"Retry-After": "0"}))
        r_429_auth = client.post(
            "/api/dashboard/github/token",
            json={"token": fine_pat},
            headers=_UI_HEADERS,
        )
        assert r_429_auth.status_code == 429
        assert r_429_auth.json()["error_code"] == "GITHUB_RATE_LIMIT"

        gh_mock.get("/user").mock(side_effect=httpx.ConnectError("network down"))
        r_net_auth = client.post(
            "/api/dashboard/github/token",
            json={"token": fine_pat},
            headers=_UI_HEADERS,
        )
        assert r_net_auth.status_code == 502
        assert r_net_auth.json()["error_code"] == "NETWORK_UNAVAILABLE"

        # Successful connection -> Cache-Control: no-store & HttpOnly cookie without Secure on HTTP
        gh_mock.get("/user").mock(return_value=httpx.Response(200, json={"login": "matrix-dev"}))
        conn = client.post(
            "/api/dashboard/github/token",
            json={"token": fine_pat},
            headers=_UI_HEADERS,
        )
        assert conn.status_code == 200
        assert conn.headers.get("cache-control") == "no-store"
        cookie_hdr = conn.headers.get("set-cookie", "").lower()
        assert "httponly" in cookie_hdr
        assert "samesite=strict" in cookie_hdr
        assert "secure" not in cookie_hdr

        # 1) Empty repo list -> 200 with permission_notice, keeps session connected
        gh_mock.get("/user/repos").mock(return_value=httpx.Response(200, json=[]))
        empty_repos = client.get("/api/dashboard/github/repos")
        assert empty_repos.status_code == 200
        assert empty_repos.json()["repos"] == []
        assert empty_repos.json()["permission_notice"]
        assert client.get("/api/dashboard/settings").json()["github_session_connected"] is True

        # 2) Rich repository metadata & PR base/head metadata
        gh_mock.get("/user/repos").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "full_name": "matrix-dev/priv-app",
                        "name": "priv-app",
                        "owner": {"login": "matrix-dev"},
                        "private": True,
                        "default_branch": "main",
                        "description": "Private app",
                        "language": "Python",
                        "updated_at": "2026-12-07T00:00:00Z",
                    }
                ],
            )
        )
        gh_mock.get("/repos/matrix-dev/priv-app/pulls").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "number": 12,
                        "title": "Add session isolation",
                        "state": "open",
                        "draft": False,
                        "head": {"ref": "feat/sessions"},
                        "base": {"ref": "main"},
                        "updated_at": "2026-12-07T01:00:00Z",
                    }
                ],
            )
        )
        rich_repos = client.get("/api/dashboard/github/repos")
        assert rich_repos.status_code == 200
        repo_item = rich_repos.json()["repos"][0]
        assert repo_item["owner"] == "matrix-dev"
        assert repo_item["name"] == "priv-app"
        assert repo_item["language"] == "Python"
        assert repo_item["description"] == "Private app"

        rich_pulls = client.get("/api/dashboard/github/repos/matrix-dev/priv-app/pulls")
        assert rich_pulls.status_code == 200
        pr_item = rich_pulls.json()["items"][0]
        assert pr_item["branch"] == "feat/sessions"
        assert pr_item["base_branch"] == "main"

        # 3) Repo API 403 / 404 / 429 / Timeout / Transport preserve active session
        for gh_resp, exp_status, exp_code in [
            (httpx.Response(403, json={"message": "Forbidden"}), 403, "INSUFFICIENT_PERMISSIONS"),
            (httpx.Response(404, json={"message": "Not Found"}), 404, "NOT_FOUND"),
            (httpx.Response(429, headers={"Retry-After": "0"}), 429, "GITHUB_RATE_LIMIT"),
        ]:
            gh_mock.get("/user/repos").mock(return_value=gh_resp)
            res = client.get("/api/dashboard/github/repos")
            assert res.status_code == exp_status
            assert res.json()["error_code"] == exp_code
            assert client.get("/api/dashboard/settings").json()["github_session_connected"] is True

        gh_mock.get("/user/repos").mock(side_effect=httpx.ReadTimeout("timed out"))
        res_to = client.get("/api/dashboard/github/repos")
        assert res_to.status_code == 504
        assert res_to.json()["error_code"] == "GITHUB_TIMEOUT"
        assert client.get("/api/dashboard/settings").json()["github_session_connected"] is True

        gh_mock.get("/user/repos").mock(side_effect=httpx.ConnectError("offline"))
        res_net = client.get("/api/dashboard/github/repos")
        assert res_net.status_code == 502
        assert res_net.json()["error_code"] == "NETWORK_UNAVAILABLE"
        assert client.get("/api/dashboard/settings").json()["github_session_connected"] is True

        # 4) Downstream 401 invalidates/reports INVALID_TOKEN explicitly
        gh_mock.get("/user/repos").mock(
            return_value=httpx.Response(401, json={"message": "Bad credentials"})
        )
        res_401 = client.get("/api/dashboard/github/repos")
        assert res_401.status_code == 401
        assert res_401.json()["error_code"] == "INVALID_TOKEN"
