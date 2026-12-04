"""Phase 6B tests for GitHub webhook signature, validation, deduplication, and backpressure."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from reflexiguard.adapters.app import create_app
from reflexiguard.adapters.webhook import SUPPORTED_PR_ACTIONS, verify_github_signature
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import (
    GitHubSettings,
    ResourceSettings,
    ServerSettings,
    Settings,
    StorageSettings,
)
from reflexiguard.core.errors import ConfigError
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.resources.manager import ResourceManager, SystemSample

_TEST_HMAC_VAL = "".join(["unit-", "hmac-", "fixture"])


def _sign(body: bytes, hmac_val: str = _TEST_HMAC_VAL) -> str:
    mac = hmac.new(hmac_val.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def _pr_payload(
    *,
    action: str = "opened",
    owner: str = "octo",
    repo: str = "demo",
    pr_number: int = 12,
    head_sha: str = "sha_head_0001",
    state: str = "open",
    draft: bool = False,
) -> bytes:
    obj = {
        "action": action,
        "repository": {"full_name": f"{owner}/{repo}"},
        "pull_request": {
            "number": pr_number,
            "state": state,
            "draft": draft,
            "head": {"sha": head_sha},
        },
    }
    return json.dumps(obj).encode("utf-8")


class _StubResourceManager(ResourceManager):
    def __init__(self, *, avail_ram_gib: float = 8.0) -> None:
        super().__init__(settings=ResourceSettings())
        self._avail = avail_ram_gib

    def sample_once(self) -> SystemSample:
        sample = SystemSample(
            ts=0.0,
            available_ram_gib=self._avail,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=10.0,
            app_rss_mib=100.0,
            ollama_rss_mib=0.0,
        )
        self._last_sample = sample
        return sample


def _make_settings(
    tmp_path: Path,
    *,
    secret: str | None = _TEST_HMAC_VAL,
    queue_max: int = 8,
    max_bytes: int = 1_048_576,
    skip_draft_prs: bool = True,
) -> Settings:
    return Settings(
        storage=StorageSettings(db_path=tmp_path / "wh.db"),
        github=GitHubSettings(webhook_secret=secret),  # type: ignore[arg-type]
        server=ServerSettings(
            review_queue_maxsize=queue_max,
            max_webhook_bytes=max_bytes,
            skip_draft_prs=skip_draft_prs,
            webhook_dry_run=True,
        ),
    )


def _noop_client_factory() -> GitHubClient:
    transport = httpx.MockTransport(lambda _req: httpx.Response(404, json={"message": "stub"}))
    return GitHubClient(
        TokenAuth("tok_" + "stub_client"),
        transport=transport,
    )


@pytest.mark.unit
def test_webhook_signature_helper() -> None:
    body = b'{"hello":"world"}'
    sig = _sign(body)
    assert verify_github_signature(_TEST_HMAC_VAL, body, sig) is True
    assert verify_github_signature(_TEST_HMAC_VAL, body, sig.upper()) is True
    assert verify_github_signature(_TEST_HMAC_VAL, body, "sha256=" + "0" * 64) is False
    assert verify_github_signature(_TEST_HMAC_VAL, body, "md5=abc") is False
    assert verify_github_signature(_TEST_HMAC_VAL, body, None) is False
    assert verify_github_signature("", body, sig) is False


@pytest.mark.unit
def test_webhook_auth_size_and_validation_rejections(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_bytes=2048)
    app = create_app(
        settings=settings,
        resources=_StubResourceManager(),
        client_factory=_noop_client_factory,
    )
    body = _pr_payload()
    with TestClient(app) as client:
        # Missing signature -> 401
        r_missing = client.post(
            "/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "d-1"},
        )
        assert r_missing.status_code == 401

        # Invalid signature -> 401
        r_bad_sig = client.post(
            "/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "d-2",
                "X-Hub-Signature-256": "sha256=" + "f" * 64,
            },
        )
        assert r_bad_sig.status_code == 401

        # Missing delivery/event -> 400
        r_hdr = client.post(
            "/webhooks/github",
            content=body,
            headers={"X-Hub-Signature-256": _sign(body)},
        )
        assert r_hdr.status_code == 400

        # Malformed JSON -> 400
        bad_json = b"{not-valid-json"
        r_json = client.post(
            "/webhooks/github",
            content=bad_json,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "d-3",
                "X-Hub-Signature-256": _sign(bad_json),
            },
        )
        assert r_json.status_code == 400

        # Oversized body (> 2048 bytes) -> 413
        big_body = _pr_payload(head_sha="a" * 50) + (b" " * 2500)
        r_big = client.post(
            "/webhooks/github",
            content=big_body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "d-4",
                "X-Hub-Signature-256": _sign(big_body),
            },
        )
        assert r_big.status_code == 413

    # Unconfigured webhook secret fails closed with 503 and never leaks anything
    no_secret_app = create_app(
        settings=_make_settings(tmp_path / "nosec", secret=None),
        resources=_StubResourceManager(),
    )
    with TestClient(no_secret_app) as client:
        r_503 = client.post(
            "/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "d-5"},
        )
        assert r_503.status_code == 503


@pytest.mark.unit
def test_webhook_events_actions_and_draft_filtering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_jobs: list[tuple[str, str]] = []

    async def _fake_review(self: Any, *, owner: str, repo: str, pr_number: int, **_kw: Any) -> Any:
        raise ConfigError("stubbed_fast_exit")

    monkeypatch.setattr(
        "reflexiguard.core.orchestrator.ReviewOrchestrator.review_pull_request", _fake_review
    )

    settings = _make_settings(tmp_path)
    app = create_app(
        settings=settings,
        resources=_StubResourceManager(),
        client_factory=_noop_client_factory,
    )
    with TestClient(app) as client:
        # Unsupported event
        ping_body = b'{"zen":"keep it logically awesome"}'
        r_ping = client.post(
            "/webhooks/github",
            content=ping_body,
            headers={
                "X-GitHub-Event": "ping",
                "X-GitHub-Delivery": "d-ping",
                "X-Hub-Signature-256": _sign(ping_body),
            },
        )
        assert r_ping.status_code == 200
        assert r_ping.json()["status"] == "ignored"

        # Unsupported action ("closed") and closed state
        for label, payload in [
            ("closed-action", _pr_payload(action="closed")),
            ("closed-state", _pr_payload(action="opened", state="closed")),
            ("draft-pr", _pr_payload(action="opened", draft=True)),
        ]:
            res = client.post(
                "/webhooks/github",
                content=payload,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": f"d-{label}",
                    "X-Hub-Signature-256": _sign(payload),
                },
            )
            assert res.status_code == 200
            assert res.json()["status"] == "ignored"

        # All 4 supported actions accepted with 202
        assert {"opened", "synchronize", "reopened", "ready_for_review"} == SUPPORTED_PR_ACTIONS
        for idx, action in enumerate(sorted(SUPPORTED_PR_ACTIONS)):
            payload = _pr_payload(action=action, pr_number=50 + idx, head_sha=f"sha000{idx}")
            res = client.post(
                "/webhooks/github",
                content=payload,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": f"d-acc-{idx}",
                    "X-Hub-Signature-256": _sign(payload),
                },
            )
            assert res.status_code == 202
            data = res.json()
            assert data["status"] == "accepted"
            seen_jobs.append((action, data["delivery_id"]))

    assert len(seen_jobs) == 4


@pytest.mark.asyncio
async def test_webhook_concurrent_duplicates_retry_after_interruption_saturation_and_ram(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    review_calls = 0

    async def _slow_review(self: Any, *, expected_head_sha: str | None = None, **_kw: Any) -> Any:
        nonlocal review_calls
        review_calls += 1
        await asyncio.sleep(0.05)
        raise ConfigError("completed_stub")

    monkeypatch.setattr(
        "reflexiguard.core.orchestrator.ReviewOrchestrator.review_pull_request",
        _slow_review,
    )

    db_path = tmp_path / "dedupe.db"
    # Pre-seed an interrupted delivery from a "prior crashed process"
    with SQLiteStore(db_path) as pre_store:
        pre_store.claim_webhook_delivery(
            delivery_id="d-interrupted",
            event_type="pull_request",
            action="opened",
            repo="octo/demo",
            pr_number=9,
            head_sha="sha999",
            initial_status="running",
        )

    store = SQLiteStore(db_path)
    settings = _make_settings(tmp_path, queue_max=2)
    app = create_app(
        settings=settings,
        store=store,
        resources=_StubResourceManager(avail_ram_gib=8.0),
        client_factory=_noop_client_factory,
    )

    try:
        async with app.router.lifespan_context(app):
            # Interrupted delivery should have been transitioned to failed on startup -> retriable!
            prior_row = store.get_webhook_delivery("d-interrupted")
            assert prior_row is not None and prior_row["status"] == "failed"

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                retry_body = _pr_payload(pr_number=9, head_sha="sha999")
                r_retry = await client.post(
                    "/webhooks/github",
                    content=retry_body,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "d-interrupted",
                        "X-Hub-Signature-256": _sign(retry_body),
                    },
                )
                assert r_retry.status_code == 202

                # 8 concurrent identical deliveries -> strictly ONE 202 and seven 200 duplicates
                dup_body = _pr_payload(pr_number=10, head_sha="sha1010")
                headers = {
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "d-concurrent-dup",
                    "X-Hub-Signature-256": _sign(dup_body),
                }
                responses = await asyncio.gather(
                    *(
                        client.post("/webhooks/github", content=dup_body, headers=headers)
                        for _ in range(8)
                    )
                )
                codes = sorted(r.status_code for r in responses)
                assert codes.count(202) == 1
                assert codes.count(200) == 7

                await app.state.webhook_service.wait_until_idle()
    finally:
        store.close()

    # Queue saturation test (stop workers before flooding queue_max=1)
    sat_store = SQLiteStore(tmp_path / "sat.db")
    sat_app = create_app(
        settings=_make_settings(tmp_path / "sat", queue_max=1),
        store=sat_store,
        resources=_StubResourceManager(avail_ram_gib=8.0),
        client_factory=_noop_client_factory,
    )
    try:
        transport = httpx.ASGITransport(app=sat_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            b1 = _pr_payload(pr_number=1, head_sha="aaa111")
            b2 = _pr_payload(pr_number=2, head_sha="bbb222")
            r1 = await client.post(
                "/webhooks/github",
                content=b1,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "sat-1",
                    "X-Hub-Signature-256": _sign(b1),
                },
            )
            r2 = await client.post(
                "/webhooks/github",
                content=b2,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "sat-2",
                    "X-Hub-Signature-256": _sign(b2),
                },
            )
            assert r1.status_code == 202
            assert r2.status_code == 503
            assert r2.json()["reason"] == "queue_saturated"
            assert sat_store.get_webhook_delivery("sat-2")["status"] == "rejected_saturated"  # type: ignore[index]
    finally:
        sat_store.close()

    # Resource denial test (< 0.5 * ram_critical_gib)
    ram_store = SQLiteStore(tmp_path / "ram.db")
    ram_app = create_app(
        settings=_make_settings(tmp_path / "ram", queue_max=4),
        store=ram_store,
        resources=_StubResourceManager(avail_ram_gib=0.2),
        client_factory=_noop_client_factory,
    )
    try:
        async with ram_app.router.lifespan_context(ram_app):
            transport = httpx.ASGITransport(app=ram_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                rb = _pr_payload(pr_number=3, head_sha="ccc333")
                rr = await client.post(
                    "/webhooks/github",
                    content=rb,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "ram-1",
                        "X-Hub-Signature-256": _sign(rb),
                    },
                )
                assert rr.status_code == 503
                assert rr.json()["reason"] == "resource_denied"
                assert ram_store.get_webhook_delivery("ram-1")["status"] == "rejected_resource"  # type: ignore[index]
    finally:
        ram_store.close()


@pytest.mark.asyncio
async def test_webhook_streaming_limit_without_content_length_and_shutdown_drain(
    tmp_path: Path,
) -> None:
    store = SQLiteStore(tmp_path / "stream.db")
    app = create_app(
        settings=_make_settings(tmp_path / "stream", max_bytes=1024, queue_max=4),
        store=store,
        resources=_StubResourceManager(avail_ram_gib=8.0),
        client_factory=_noop_client_factory,
    )
    try:
        # Enqueue a job before workers start, then verify stop() drains it to 'failed'
        b_ok = _pr_payload(pr_number=8, head_sha="sha_drain_1")
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_queued = await client.post(
                "/webhooks/github",
                content=b_ok,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "drain-1",
                    "X-Hub-Signature-256": _sign(b_ok),
                },
            )
            assert r_queued.status_code == 202

            # Streaming request without Content-Length exceeding 1024 bytes -> 413
            async def _gen():
                for _ in range(10):
                    yield b"x" * 256

            r_stream = await client.post(
                "/webhooks/github",
                content=_gen(),
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "stream-big",
                    "X-Hub-Signature-256": "sha256=" + "0" * 64,
                },
            )
            assert r_stream.status_code == 413

        await app.state.webhook_service.stop()
        row = store.get_webhook_delivery("drain-1")
        assert row is not None and row["status"] == "failed"
        assert row["error_summary"] == "server_shutdown"
    finally:
        store.close()
