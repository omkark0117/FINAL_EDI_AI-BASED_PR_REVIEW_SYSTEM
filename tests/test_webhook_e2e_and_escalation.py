"""Phase 6A & 6C integration tests: webhook -> orchestrator -> publish -> escalation."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from pathlib import Path

import httpx
import pytest
import respx

from reflexiguard.adapters.app import create_app
from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import (
    GitHubSettings,
    LLMSettings,
    PolicySettings,
    ResourceSettings,
    ServerSettings,
    Settings,
    StorageSettings,
)
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.resources.manager import ResourceManager, SystemSample

_E2E_HMAC_KEY = "".join(["e2e-", "hmac-", "val"])


def _sig(raw: bytes) -> str:
    return "sha256=" + hmac.new(_E2E_HMAC_KEY.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def _wh_body(*, pr_number: int, head_sha: str, action: str = "opened") -> bytes:
    return json.dumps(
        {
            "action": action,
            "repository": {"full_name": "octo/demo"},
            "pull_request": {
                "number": pr_number,
                "state": "open",
                "draft": False,
                "head": {"sha": head_sha},
            },
        }
    ).encode("utf-8")


class _HealthyRam(ResourceManager):
    def __init__(self) -> None:
        super().__init__(settings=ResourceSettings())

    def sample_once(self) -> SystemSample:
        s = SystemSample(
            ts=0.0,
            available_ram_gib=8.0,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=12.0,
            app_rss_mib=100.0,
            ollama_rss_mib=1800.0,
        )
        self._last_sample = s
        return s


def _register_pr_routes(
    gh_mock: respx.MockRouter,
    *,
    pr_number: int,
    head_sha: str,
    code: bytes,
    path: str = "src/auth/login.py",
) -> None:
    gh_mock.get(f"/repos/octo/demo/pulls/{pr_number}").mock(
        return_value=httpx.Response(
            200,
            json={
                "number": pr_number,
                "title": "Harden login handler",
                "body": "Phase 6 E2E test",
                "user": {"login": "alice"},
                "base": {"sha": "base0001"},
                "head": {"sha": head_sha},
            },
        )
    )
    patch = "@@ -0,0 +1,2 @@\n+def check(tok: str) -> bool:\n+    return tok == 'x'\n"
    gh_mock.get(f"/repos/octo/demo/pulls/{pr_number}/files").mock(
        return_value=httpx.Response(
            200,
            json=[{"filename": path, "status": "added", "changes": 2, "patch": patch}],
        )
    )
    gh_mock.get(f"/repos/octo/demo/contents/{path}").mock(
        return_value=httpx.Response(
            200,
            json={
                "type": "file",
                "size": len(code),
                "encoding": "base64",
                "content": base64.b64encode(code).decode("ascii"),
            },
        )
    )
    gh_mock.get(f"/repos/octo/demo/pulls/{pr_number}/comments").mock(
        return_value=httpx.Response(200, json=[])
    )
    gh_mock.get(f"/repos/octo/demo/issues/{pr_number}/comments").mock(
        return_value=httpx.Response(200, json=[])
    )
    gh_mock.post(f"/repos/octo/demo/issues/{pr_number}/comments").mock(
        return_value=httpx.Response(201, json={"id": 801})
    )


@pytest.mark.asyncio
async def test_e2e_webhook_policy_publish_escalation_and_dedupe(tmp_path: Path) -> None:
    db_path = tmp_path / "e2e.db"
    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        llm=LLMSettings(model="qwen2.5-coder:3b"),
        policy=PolicySettings(mode="auto"),
        github=GitHubSettings(
            escalation_label="needs-human-review",
            codeowners_fallback=("@alice", "sec-reviewer", "sec-reviewer"),
            webhook_secret=_E2E_HMAC_KEY,  # type: ignore[arg-type]
        ),
        server=ServerSettings(webhook_dry_run=False, review_queue_maxsize=4),
    )

    auth_code = b"def verify_token(token: str) -> bool:\n    return token == 'hardcoded'\n"
    with (
        respx.mock(base_url="https://api.github.com") as gh_mock,
        respx.mock(base_url="http://localhost:11434") as ollama_mock,
        SQLiteStore(db_path) as store,
    ):
        _register_pr_routes(gh_mock, pr_number=15, head_sha="sha15a", code=auth_code)
        lbl_route = gh_mock.post("/repos/octo/demo/issues/15/labels").mock(
            return_value=httpx.Response(200, json=[{"name": "needs-human-review"}])
        )
        rev_route = gh_mock.post("/repos/octo/demo/pulls/15/requested_reviewers").mock(
            return_value=httpx.Response(201, json={"id": 802})
        )
        # Ollama down -> security-sensitive unit triggers A4 human escalation cleanly
        ollama_mock.get("/api/tags").mock(side_effect=httpx.ConnectError("down"))

        res_mgr = _HealthyRam()
        provider = OllamaProvider(
            settings=settings.llm, timeouts=settings.timeouts, resources=res_mgr
        )
        app = create_app(
            settings=settings,
            store=store,
            resources=res_mgr,
            client_factory=lambda: GitHubClient(
                TokenAuth("tok_" + "e2e_gh_token"),
                timeouts=settings.timeouts,
            ),
            llm_provider=provider,
            scanners=[RuffScanner()],
        )

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                raw = _wh_body(pr_number=15, head_sha="sha15a")
                r1 = await client.post(
                    "/webhooks/github",
                    content=raw,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "deliv-15a",
                        "X-Hub-Signature-256": _sig(raw),
                    },
                )
                assert r1.status_code == 202
                await app.state.webhook_service.wait_until_idle()

                # Repeated identical delivery_id -> duplicate, no 2nd review or escalation
                r2 = await client.post(
                    "/webhooks/github",
                    content=raw,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "deliv-15a",
                        "X-Hub-Signature-256": _sig(raw),
                    },
                )
                assert r2.status_code == 200
                assert r2.json()["status"] == "duplicate"

                # Different delivery for synchronize same PR -> reviewers/labels must NOT re-POST
                raw_sync = _wh_body(pr_number=15, head_sha="sha15b", action="synchronize")
                _register_pr_routes(gh_mock, pr_number=15, head_sha="sha15b", code=auth_code)
                r3 = await client.post(
                    "/webhooks/github",
                    content=raw_sync,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "deliv-15b",
                        "X-Hub-Signature-256": _sig(raw_sync),
                    },
                )
                assert r3.status_code == 202
                await app.state.webhook_service.wait_until_idle()

        await provider.aclose()

        assert lbl_route.call_count == 1
        assert rev_route.call_count == 1
        req_reviewers = json.loads(rev_route.calls[0].request.content.decode("utf-8"))["reviewers"]
        assert req_reviewers == ["sec-reviewer"]

        runs = store.list_runs()
        assert len(runs) == 2
        first_run = store.get_run(store.get_webhook_delivery("deliv-15a")["run_id"])  # type: ignore[index,arg-type]
        assert first_run is not None
        assert first_run["summary"]["escalation_attempted"] is True
        assert first_run["summary"]["escalation_succeeded"] is True
        assert store.get_webhook_delivery("deliv-15a")["status"] in ("completed", "partial")  # type: ignore[index]


@pytest.mark.asyncio
async def test_e2e_escalation_github_api_failure_preserves_review_and_reports_failed(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "e2e_fail.db"
    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        github=GitHubSettings(
            escalation_label="needs-human-review",
            codeowners_fallback=("sec-lead",),
            webhook_secret=_E2E_HMAC_KEY,  # type: ignore[arg-type]
        ),
        server=ServerSettings(webhook_dry_run=False),
    )
    auth_code = b"def check_auth(pw: str) -> bool:\n    return len(pw) > 0\n"
    with (
        respx.mock(base_url="https://api.github.com") as gh_mock,
        respx.mock(base_url="http://localhost:11434") as ollama_mock,
        SQLiteStore(db_path) as store,
    ):
        _register_pr_routes(gh_mock, pr_number=20, head_sha="sha20", code=auth_code)
        gh_mock.post("/repos/octo/demo/issues/20/labels").mock(
            return_value=httpx.Response(500, json={"message": "server error"})
        )
        gh_mock.post("/repos/octo/demo/pulls/20/requested_reviewers").mock(
            return_value=httpx.Response(201, json={"id": 902})
        )
        ollama_mock.get("/api/tags").mock(side_effect=httpx.ConnectError("down"))

        res_mgr = _HealthyRam()
        provider = OllamaProvider(
            settings=settings.llm, timeouts=settings.timeouts, resources=res_mgr
        )
        app = create_app(
            settings=settings,
            store=store,
            resources=res_mgr,
            client_factory=lambda: GitHubClient(
                TokenAuth("tok_" + "fail_gh"),
                max_retries=0,
                timeouts=settings.timeouts,
            ),
            llm_provider=provider,
            scanners=[RuffScanner()],
        )

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                raw = _wh_body(pr_number=20, head_sha="sha20")
                res = await client.post(
                    "/webhooks/github",
                    content=raw,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "deliv-20-fail",
                        "X-Hub-Signature-256": _sig(raw),
                    },
                )
                assert res.status_code == 202
                await app.state.webhook_service.wait_until_idle()

        await provider.aclose()

        delivery = store.get_webhook_delivery("deliv-20-fail")
        assert delivery is not None and delivery["run_id"] is not None
        run = store.get_run(str(delivery["run_id"]))
        assert run is not None
        assert run["status"] == "PARTIAL"
        assert run["summary"]["escalation_attempted"] is True
        assert run["summary"]["escalation_succeeded"] is False
        assert any("label_failed" in e for e in run["summary"]["escalation_errors"])


@pytest.mark.asyncio
async def test_e2e_stale_head_sha_cancelled_and_never_published(tmp_path: Path) -> None:
    db_path = tmp_path / "stale.db"
    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        github=GitHubSettings(webhook_secret=_E2E_HMAC_KEY),  # type: ignore[arg-type]
        server=ServerSettings(webhook_dry_run=False, review_concurrency=1),
    )

    published_commits: list[str] = []
    sha1_entered = asyncio.Event()

    async def _slow_files(_req: httpx.Request) -> httpx.Response:
        sha1_entered.set()
        await asyncio.sleep(0.25)
        return httpx.Response(200, json=[])

    def _capture_comment(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")).get("body", "")
        published_commits.append(body)
        return httpx.Response(201, json={"id": 777})

    with (
        respx.mock(base_url="https://api.github.com") as gh_mock,
        respx.mock(base_url="http://localhost:11434") as ollama_mock,
        SQLiteStore(db_path) as store,
    ):
        ollama_mock.get("/api/tags").mock(side_effect=httpx.ConnectError("offline"))
        gh_mock.get("/repos/octo/demo/pulls/33").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "number": 33,
                        "title": "PR 33",
                        "user": {"login": "bob"},
                        "base": {"sha": "b0"},
                        "head": {"sha": "sha_old"},
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "number": 33,
                        "title": "PR 33",
                        "user": {"login": "bob"},
                        "base": {"sha": "b0"},
                        "head": {"sha": "sha_new"},
                    },
                ),
            ]
        )
        gh_mock.get("/repos/octo/demo/pulls/33/files").mock(
            side_effect=[
                _slow_files,
                httpx.Response(200, json=[]),
            ]
        )
        gh_mock.get("/repos/octo/demo/pulls/33/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        gh_mock.get("/repos/octo/demo/issues/33/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        gh_mock.post("/repos/octo/demo/issues/33/comments").mock(side_effect=_capture_comment)

        app = create_app(
            settings=settings,
            store=store,
            resources=_HealthyRam(),
            client_factory=lambda: GitHubClient(
                TokenAuth("tok_" + "stale"), timeouts=settings.timeouts
            ),
            scanners=[],
        )
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                raw1 = _wh_body(pr_number=33, head_sha="sha_old", action="opened")
                r1 = await client.post(
                    "/webhooks/github",
                    content=raw1,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "d-old",
                        "X-Hub-Signature-256": _sig(raw1),
                    },
                )
                assert r1.status_code == 202
                await asyncio.wait_for(sha1_entered.wait(), timeout=5.0)

                raw2 = _wh_body(pr_number=33, head_sha="sha_new", action="synchronize")
                r2 = await client.post(
                    "/webhooks/github",
                    content=raw2,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "d-new",
                        "X-Hub-Signature-256": _sig(raw2),
                    },
                )
                assert r2.status_code == 202
                await app.state.webhook_service.wait_until_idle()

        d_old = store.get_webhook_delivery("d-old")
        d_new = store.get_webhook_delivery("d-new")
        assert d_old is not None and d_old["status"] == "superseded", d_old
        assert d_new is not None and d_new["status"] == "completed", d_new
        assert len(published_commits) == 1
        assert "sha_new" in published_commits[0]
        assert "sha_old" not in published_commits[0]


@pytest.mark.asyncio
async def test_webhook_deadline_failure_is_recorded_and_worker_recovers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reflexiguard.core.errors import DeadlineExceededError

    db_path = tmp_path / "dl.db"
    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        github=GitHubSettings(webhook_secret=_E2E_HMAC_KEY),  # type: ignore[arg-type]
        server=ServerSettings(webhook_dry_run=True),
    )

    calls = 0

    async def _deadline_once(self: object, **_kw: object) -> object:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise DeadlineExceededError("review deadline exhausted")
        from reflexiguard.core.models import PRContext, ReviewResult, ReviewStatus

        return ReviewResult(
            run_id="run_ok_after_dl",
            pr=PRContext(
                owner="octo",
                repo="demo",
                pr_number=2,
                title="OK",
                base_sha="b",
                head_sha="h2",
                files=(),
            ),
            status=ReviewStatus.COMPLETE,
        )

    monkeypatch.setattr(
        "reflexiguard.core.orchestrator.ReviewOrchestrator.review_pull_request",
        _deadline_once,
    )

    with SQLiteStore(db_path) as store:
        app = create_app(
            settings=settings,
            store=store,
            resources=_HealthyRam(),
            client_factory=lambda: GitHubClient(TokenAuth("tok_" + "dl_test")),
        )
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                b1 = _wh_body(pr_number=1, head_sha="sha_dl1")
                r1 = await client.post(
                    "/webhooks/github",
                    content=b1,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "d-dl-1",
                        "X-Hub-Signature-256": _sig(b1),
                    },
                )
                assert r1.status_code == 202
                b2 = _wh_body(pr_number=2, head_sha="sha_dl2")
                r2 = await client.post(
                    "/webhooks/github",
                    content=b2,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "d-dl-2",
                        "X-Hub-Signature-256": _sig(b2),
                    },
                )
                assert r2.status_code == 202
                await app.state.webhook_service.wait_until_idle()

        d1 = store.get_webhook_delivery("d-dl-1")
        d2 = store.get_webhook_delivery("d-dl-2")
        assert d1 is not None and d1["status"] == "failed"
        assert "DeadlineExceededError" in str(d1["error_summary"])
        assert d2 is not None and d2["status"] == "completed"
