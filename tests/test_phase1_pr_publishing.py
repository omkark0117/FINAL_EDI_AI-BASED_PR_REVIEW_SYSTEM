"""Phase 1 tests: inline PR diff comments, review status decisions, and publish API."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from reflexiguard.adapters.app import create_app
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import ResourceSettings, Settings, StorageSettings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    ChangedFile,
    FileChangeStatus,
    Finding,
    FindingSource,
    FindingTrace,
    PRContext,
    ReviewResult,
    ReviewStatus,
    Severity,
)
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.github.diff import ParsedFileDiff, summarize_file_patch
from reflexiguard.github.publisher import (
    ReviewEvent,
    ReviewPostingPolicy,
    ReviewPublisher,
    map_findings_to_comments,
    resolve_review_event,
)
from reflexiguard.llm.provider import InstalledModelInfo, LLMProvider, OllamaHealth
from reflexiguard.resources.manager import ResourceManager, SystemSample

_UI_HEADERS = {"Origin": "http://127.0.0.1:8080", "X-ReflexiGuard-UI": "1"}


class _HealthyRam(ResourceManager):
    def __init__(self) -> None:
        super().__init__(settings=ResourceSettings())

    def sample_once(self) -> SystemSample:
        sample = SystemSample(
            ts=0.0,
            available_ram_gib=8.0,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=10.0,
            app_rss_mib=90.0,
            ollama_rss_mib=0.0,
        )
        self._last_sample = sample
        return sample


class _StubLLMProvider(LLMProvider):
    @property
    def provider_name(self) -> str:
        return "stub-ollama"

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


def _make_finding(
    *,
    fp: str,
    rule_id: str = "PY:SQLI",
    category: str = "injection",
    severity: Severity = Severity.HIGH,
    file: str = "app/db.py",
    line_start: int = 12,
    line_end: int = 12,
    message: str = "Dynamic SQL query uses string formatting.",
    evidence: str = "cur.execute(f'SELECT * FROM users WHERE id={uid}')",
    suggested_fix: str = "Pass bind parameters to cur.execute.",
    cwe: str | None = "CWE-89",
) -> Finding:
    return Finding(
        fingerprint=fp,
        source=FindingSource.SCANNER,
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=0.9,
        file=file,
        line_start=line_start,
        line_end=line_end,
        cwe=cwe,
        evidence=evidence,
        message=message,
        suggested_fix=suggested_fix,
        trace=FindingTrace(stage="test"),
    )


def _sample_patch_diff(path: str = "app/db.py") -> ParsedFileDiff:
    patch = (
        "@@ -10,4 +10,7 @@ def get_user(cur, uid):\n"
        "     stmt = None\n"
        "+    cur.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        "+    row = cur.fetchone()\n"
        "+    return row\n"
        " \n"
    )
    ps = summarize_file_patch(patch)
    return ParsedFileDiff(
        path=path,
        status=FileChangeStatus.MODIFIED,
        hunks=ps.hunks,
        added_lines=ps.added_lines,
        deleted_lines=ps.deleted_lines,
        patch_text=patch,
    )


@pytest.mark.unit
def test_diff_line_mapping_single_multiline_and_summary_fallback() -> None:
    diff_app = _sample_patch_diff("app/db.py")
    pr_files = (
        ChangedFile(
            path="app/db.py", status=FileChangeStatus.MODIFIED, added_lines=diff_app.added_lines
        ),
        ChangedFile(path="old/legacy.py", status=FileChangeStatus.DELETED),
        ChangedFile(path="assets/logo.png", status=FileChangeStatus.BINARY),
    )

    f_single = _make_finding(fp="a" * 32, line_start=11, line_end=11)
    f_multi = _make_finding(
        fp="b" * 32,
        rule_id="PY:PERF_LOOP",
        category="performance",
        severity=Severity.MEDIUM,
        line_start=12,
        line_end=13,
        cwe=None,
    )
    f_out_of_hunk = _make_finding(fp="c" * 32, line_start=95, line_end=95)
    f_deleted = _make_finding(fp="d" * 32, file="old/legacy.py", line_start=4, line_end=4)
    f_binary = _make_finding(fp="e" * 32, file="assets/logo.png", line_start=1, line_end=1)

    mapped, summary_only = map_findings_to_comments(
        [f_single, f_multi, f_out_of_hunk, f_deleted, f_binary],
        pr_files=pr_files,
        diff_files=[diff_app],
        format_body=ReviewPublisher.format_inline_comment,
    )

    assert len(mapped) == 2
    assert mapped[0].is_multiline is False
    assert mapped[0].payload["path"] == "app/db.py"
    assert mapped[0].payload["line"] == 11
    assert mapped[0].payload["side"] == "RIGHT"
    assert "start_line" not in mapped[0].payload

    assert mapped[1].is_multiline is True
    assert mapped[1].payload["start_line"] == 12
    assert mapped[1].payload["start_side"] == "RIGHT"
    assert mapped[1].payload["line"] == 13
    assert mapped[1].payload["side"] == "RIGHT"

    assert [f.fingerprint for f in summary_only] == ["c" * 32, "d" * 32, "e" * 32]


@pytest.mark.unit
def test_format_inline_and_summary_cover_required_sections_and_redact_secrets() -> None:
    fake_tok = "ghp_" + "SyntheticSecret" * 2
    sec_finding = _make_finding(
        fp="1" * 32,
        severity=Severity.CRITICAL,
        category="secret_exposure",
        rule_id="SECRET:GITHUB_TOKEN",
        evidence=f"TOKEN = '{fake_tok}'",
        message=f"Hardcoded token {fake_tok}",
        suggested_fix=f"Rotate {fake_tok} immediately.",
        cwe="CWE-798",
    )
    qual_finding = _make_finding(
        fp="2" * 32,
        severity=Severity.MEDIUM,
        category="code_quality",
        rule_id="PY:BROAD_EXCEPT",
        file="app/service.py",
        line_start=44,
        line_end=44,
        cwe=None,
    )

    inline_body = ReviewPublisher.format_inline_comment(sec_finding)
    assert fake_tok not in inline_body
    assert "[REDACTED]" in inline_body
    assert "CRITICAL" in inline_body
    assert "CWE-798" in inline_body
    assert "**Why this is problematic:**" in inline_body
    assert "**Potential impact:**" in inline_body
    assert "**Recommended fix:**" in inline_body
    assert f"reflexiguard:fp={sec_finding.fingerprint}" in inline_body

    pr = PRContext(
        owner="acme",
        repo="web",
        pr_number=42,
        head_sha="sha_head_001",
        base_sha="sha_base_000",
        title="Update auth helper",
        author="dev1",
        files=(ChangedFile(path="app/db.py", status=FileChangeStatus.MODIFIED, added_lines=(11,)),),
    )
    result = ReviewResult(
        run_id="run-fmt-1",
        pr=pr,
        status=ReviewStatus.COMPLETE,
        findings=(sec_finding, qual_finding),
    )
    summary_body = ReviewPublisher.format_summary_comment(
        result,
        inline_count=1,
        review_event=ReviewEvent.REQUEST_CHANGES,
        summary_only_findings=[qual_finding],
    )
    assert fake_tok not in summary_body
    assert "`REQUEST_CHANGES`" in summary_body
    assert "Security=1" in summary_body
    assert "General Code Quality=1" in summary_body
    assert "Most Important Problems" in summary_body
    assert "Findings Placed in Summary" in summary_body
    assert "branch-protection" in summary_body


@pytest.mark.unit
def test_review_event_safeguards_default_never_auto_approves() -> None:
    pr = PRContext(
        owner="acme",
        repo="web",
        pr_number=9,
        head_sha="abc1234",
        base_sha="def5678",
        title="Clean PR",
        author="dev1",
        files=(),
    )
    clean_result = ReviewResult(run_id="r-clean", pr=pr, status=ReviewStatus.COMPLETE, findings=())
    crit_result = ReviewResult(
        run_id="r-crit",
        pr=pr,
        status=ReviewStatus.COMPLETE,
        findings=(_make_finding(fp="f" * 32, severity=Severity.CRITICAL),),
    )

    ev_clean, _ = resolve_review_event(clean_result, policy=ReviewPostingPolicy())
    assert ev_clean == ReviewEvent.COMMENT

    ev_crit_default, _ = resolve_review_event(crit_result, policy=ReviewPostingPolicy())
    assert ev_crit_default == ReviewEvent.COMMENT

    # Cannot auto-approve with policy_auto when allow_auto_approve is False
    ev_no_auto_app, _ = resolve_review_event(
        clean_result,
        policy=ReviewPostingPolicy(mode="policy_auto", allow_auto_approve=False),
    )
    assert ev_no_auto_app == ReviewEvent.COMMENT

    # Explicit UI/user authorization permits APPROVE, REQUEST_CHANGES, and COMMENT
    ev_exp_app, _ = resolve_review_event(
        clean_result,
        requested_event=ReviewEvent.APPROVE,
        explicit_authorization=True,
    )
    assert ev_exp_app == ReviewEvent.APPROVE

    ev_policy_block, _ = resolve_review_event(
        crit_result,
        policy=ReviewPostingPolicy(mode="policy_auto", block_on_severities=("CRITICAL", "HIGH")),
    )
    assert ev_policy_block == ReviewEvent.REQUEST_CHANGES


@pytest.mark.asyncio
async def test_publisher_events_idempotency_stale_and_422_fallback(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "pub.db")

    diff_app = _sample_patch_diff("app/db.py")
    finding_inline = _make_finding(fp="a1" * 16, line_start=11, line_end=11, severity=Severity.HIGH)
    finding_unmapped = _make_finding(
        fp="b2" * 16, line_start=200, line_end=200, severity=Severity.LOW
    )

    pr = PRContext(
        owner="acme",
        repo="api",
        pr_number=7,
        head_sha="commit_sha_v1",
        base_sha="base_sha_0",
        title="Harden query",
        author="dev1",
        files=(
            ChangedFile(
                path="app/db.py",
                status=FileChangeStatus.MODIFIED,
                added_lines=diff_app.added_lines,
            ),
        ),
    )
    result = ReviewResult(
        run_id="run-pub-1",
        pr=pr,
        status=ReviewStatus.COMPLETE,
        findings=(finding_inline, finding_unmapped),
    )

    synthetic_tok = "ghp_" + "PubTestTok00" * 2
    policy = ReviewPostingPolicy(mode="policy_auto", allow_auto_approve=True)

    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/repos/acme/api/pulls/7/comments").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"id": 10, "body": f"Old comment <!-- reflexiguard:fp={'9' * 32} -->"},
                ],
            )
        )
        mock.get("/repos/acme/api/issues/7/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        review_post = mock.post("/repos/acme/api/pulls/7/reviews").mock(
            side_effect=[
                httpx.Response(422, json={"message": "Unprocessable line coordinate"}),
                httpx.Response(
                    200,
                    json={
                        "id": 8801,
                        "html_url": "https://github.com/acme/api/pull/7#pullrequestreview-8801",
                    },
                ),
            ]
        )

        async with GitHubClient(TokenAuth(synthetic_tok)) as client:
            pub = ReviewPublisher(client=client, store=store, dry_run=False, posting_policy=policy)
            summary = await pub.publish(
                result,
                diff_files=[diff_app],
                review_event=ReviewEvent.REQUEST_CHANGES,
                posting_policy=policy,
                explicit_publish=True,
            )

            assert summary.review_event == "REQUEST_CHANGES"
            assert summary.review_action == "submitted"
            assert summary.review_id == 8801
            assert summary.stale_existing == 1
            # 422 triggered inline -> summary fallback retry with comments=[]
            assert summary.published_inline == 0
            assert summary.failed_inline == 1
            assert summary.summary_only_count == 2
            assert review_post.call_count == 2
            first_req_json = review_post.calls[0].request.content.decode()
            second_req_json = review_post.calls[1].request.content.decode()
            assert '"commit_id":"commit_sha_v1"' in first_req_json.replace(" ", "")
            assert '"comments":[{' in first_req_json.replace(" ", "")
            assert '"comments"' not in second_req_json

            # Repeat publish on same commit_sha + event -> skipped idempotently when no new inline
            summary_again = await pub.publish(
                ReviewResult(run_id="run-pub-1", pr=pr, status=ReviewStatus.COMPLETE, findings=()),
                diff_files=[diff_app],
                review_event=ReviewEvent.REQUEST_CHANGES,
                posting_policy=policy,
                explicit_publish=True,
            )
            assert summary_again.review_action == "already_published"
            assert review_post.call_count == 2

    store.close()


def _seed_sample_run(
    db_path: Path, *, run_id: str = "run_dash_1", head_sha: str = "sha_v1_123"
) -> None:
    store = SQLiteStore(db_path)
    store.record_run(
        run_id=run_id,
        repo="alice/service",
        pr_number=15,
        head_sha=head_sha,
        status="COMPLETE",
        summary_payload={
            "findings": 1,
            "arm": "A2",
            "severity_counts": {"HIGH": 1},
            "findings_preview": [
                {
                    "fingerprint": "fp_" + "1" * 29,
                    "source": "scanner",
                    "rule_id": "PY:SQLI",
                    "category": "injection",
                    "severity": "HIGH",
                    "confidence": 0.92,
                    "file": "app/db.py",
                    "line_start": 11,
                    "line_end": 11,
                    "cwe": "CWE-89",
                    "evidence": "cur.execute(f'SELECT * FROM t WHERE id={uid}')",
                    "message": "Unsanitized SQL query interpolation.",
                    "suggested_fix": "Use parameterized SQL queries.",
                }
            ],
            "files_reviewed": [
                {
                    "path": "app/db.py",
                    "status": "modified",
                    "language": "python",
                    "skip_reason": None,
                }
            ],
            "escalated_to_human": False,
            "escalation_reasons": [],
            "partial_reasons": [],
            "timings": {"total_review_sec": 0.4},
        },
        started_at=1000.0,
        finished_at=1001.0,
    )
    store.close()


@pytest.mark.unit
def test_dashboard_publish_endpoint_auth_stale_sha_errors_and_session_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "dash_pub.db"
    _seed_sample_run(db_path)

    env_pat = "ghp_" + "EnvServerTok" * 2
    user_pat = "ghp_" + "SessionATok0" * 2
    monkeypatch.setenv("GITHUB_TOKEN", env_pat)

    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=db_path)),
        resources=_HealthyRam(),
        llm_provider=_StubLLMProvider(),
    )

    patch_txt = "@@ -10,2 +10,4 @@\n context\n+bad_sql\n"

    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/user").mock(return_value=httpx.Response(200, json={"login": "alice"}))
        mock.get("/repos/alice/service/pulls/15").mock(
            side_effect=[
                # 1) Stale head SHA check -> 409
                httpx.Response(
                    200,
                    json={
                        "number": 15,
                        "title": "Fix DB",
                        "head": {"sha": "sha_newer_999"},
                        "base": {"sha": "base0"},
                        "user": {"login": "bob"},
                    },
                ),
                # 2) Valid matching head SHA -> 403 insufficient write scope
                httpx.Response(
                    200,
                    json={
                        "number": 15,
                        "title": "Fix DB",
                        "head": {"sha": "sha_v1_123"},
                        "base": {"sha": "base0"},
                        "user": {"login": "bob"},
                    },
                ),
                # 3) Valid matching head SHA -> successful APPROVE review publish
                httpx.Response(
                    200,
                    json={
                        "number": 15,
                        "title": "Fix DB",
                        "head": {"sha": "sha_v1_123"},
                        "base": {"sha": "base0"},
                        "user": {"login": "bob"},
                    },
                ),
            ]
        )
        mock.get("/repos/alice/service/pulls/15/files").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "filename": "app/db.py",
                        "status": "modified",
                        "additions": 1,
                        "deletions": 0,
                        "patch": patch_txt,
                    }
                ],
            )
        )
        mock.get("/repos/alice/service/pulls/15/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        mock.get("/repos/alice/service/issues/15/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        review_route = mock.post("/repos/alice/service/pulls/15/reviews").mock(
            side_effect=[
                httpx.Response(
                    403, json={"message": "Resource not accessible by personal access token"}
                ),
                httpx.Response(
                    200,
                    json={
                        "id": 5001,
                        "html_url": "https://github.com/alice/service/pull/15#pullrequestreview-5001",
                    },
                ),
            ]
        )

        client_a = TestClient(app)
        client_b = TestClient(app)

        # Missing CSRF header rejected
        csrf_fail = client_a.post(
            "/api/dashboard/reviews/run_dash_1/publish",
            json={"event": "COMMENT"},
            headers={"Origin": "http://127.0.0.1:8080"},
        )
        assert csrf_fail.status_code == 403

        # Unauthenticated session must fail with 401 (never falls back to GITHUB_TOKEN env var)
        unauth = client_a.post(
            "/api/dashboard/reviews/run_dash_1/publish",
            json={"event": "COMMENT", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert unauth.status_code == 401
        assert unauth.json()["error_code"] == "SESSION_EXPIRED"

        # Dry-run preview works safely without touching GitHub
        preview = client_a.post(
            "/api/dashboard/reviews/run_dash_1/publish",
            json={"event": "COMMENT", "dry_run": True},
            headers=_UI_HEADERS,
        )
        assert preview.status_code == 200
        assert preview.json()["dry_run"] is True
        assert "ReflexiGuard" in preview.json()["summary_body"]

        # Connect session A
        conn = client_a.post(
            "/api/dashboard/github/token",
            json={"token": user_pat},
            headers=_UI_HEADERS,
        )
        assert conn.status_code == 200

        # Session B still cannot publish (session isolation)
        unauth_b = client_b.post(
            "/api/dashboard/reviews/run_dash_1/publish",
            json={"event": "COMMENT", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert unauth_b.status_code == 401

        # 1) Stale PR commit -> 409 Conflict
        stale_resp = client_a.post(
            "/api/dashboard/reviews/run_dash_1/publish",
            json={"event": "COMMENT", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert stale_resp.status_code == 409
        assert stale_resp.json()["error_code"] == "STALE_PR_COMMIT"

        # 2) Insufficient permissions -> 403
        perm_resp = client_a.post(
            "/api/dashboard/reviews/run_dash_1/publish",
            json={"event": "REQUEST_CHANGES", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert perm_resp.status_code == 403
        assert perm_resp.json()["error_code"] == "INSUFFICIENT_PERMISSIONS"
        assert user_pat not in perm_resp.text

        # 3) Successful APPROVE publish with inline comment mapped onto changed line 11
        ok_resp = client_a.post(
            "/api/dashboard/reviews/run_dash_1/publish",
            json={"event": "APPROVE", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert ok_resp.status_code == 200
        body = ok_resp.json()
        assert body["review_event"] == "APPROVE"
        assert body["review_action"] == "submitted"
        assert body["review_id"] == 5001
        assert body["published_inline"] == 1
        assert user_pat not in ok_resp.text
        assert env_pat not in ok_resp.text
        assert review_route.call_count == 2

        # Stored run details now include publish_status
        detail = client_a.get("/api/dashboard/runs/run_dash_1").json()
        pub_status = detail["publish_status"]
        assert pub_status["review_id"] == 5001
        assert pub_status["review_event"] == "APPROVE"
        assert "APPROVE" in pub_status["published_review_events"]


@pytest.mark.unit
def test_dashboard_publish_maps_404_422_429_and_timeout_cleanly(tmp_path: Path) -> None:
    db_path = tmp_path / "dash_errs.db"
    _seed_sample_run(db_path, run_id="run_err_1", head_sha="sha_v1_123")
    user_pat = "ghp_" + "ErrCaseTok00" * 2

    app = create_app(
        settings=Settings(storage=StorageSettings(db_path=db_path)),
        resources=_HealthyRam(),
        llm_provider=_StubLLMProvider(),
    )

    patch_txt = "@@ -10,2 +10,4 @@\n context\n+bad_sql\n"
    phase: dict[str, Any] = {"step": "404"}

    def _pr_handler(req: httpx.Request) -> httpx.Response:
        if phase["step"] == "404":
            return httpx.Response(404, json={"message": "Not Found"})
        if phase["step"] == "timeout":
            raise httpx.TimeoutException("Request timed out", request=req)
        return httpx.Response(
            200,
            json={
                "number": 15,
                "title": "Fix DB",
                "head": {"sha": "sha_v1_123"},
                "base": {"sha": "base0"},
                "user": {"login": "bob"},
            },
        )

    def _review_handler(_req: httpx.Request) -> httpx.Response:
        if phase["step"] == "422":
            return httpx.Response(422, json={"message": "Can not approve your own pull request"})
        return httpx.Response(
            429,
            json={"message": "API rate limit exceeded"},
            headers={"Retry-After": "0"},
        )

    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/user").mock(return_value=httpx.Response(200, json={"login": "alice"}))
        mock.get("/repos/alice/service/pulls/15").mock(side_effect=_pr_handler)
        mock.get("/repos/alice/service/pulls/15/files").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "filename": "app/db.py",
                        "status": "modified",
                        "additions": 1,
                        "deletions": 0,
                        "patch": patch_txt,
                    }
                ],
            )
        )
        mock.get("/repos/alice/service/pulls/15/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        mock.get("/repos/alice/service/issues/15/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        mock.post("/repos/alice/service/pulls/15/reviews").mock(side_effect=_review_handler)

        client = TestClient(app)
        assert (
            client.post(
                "/api/dashboard/github/token", json={"token": user_pat}, headers=_UI_HEADERS
            ).status_code
            == 200
        )

        # Missing run -> 404 RUN_NOT_FOUND
        missing_run = client.post(
            "/api/dashboard/reviews/does_not_exist/publish",
            json={"event": "COMMENT", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert missing_run.status_code == 404
        assert missing_run.json()["error_code"] == "RUN_NOT_FOUND"

        # GitHub 404 -> NOT_FOUND
        phase["step"] = "404"
        r404 = client.post(
            "/api/dashboard/reviews/run_err_1/publish",
            json={"event": "COMMENT", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert r404.status_code == 404
        assert r404.json()["error_code"] == "NOT_FOUND"

        # GitHub 422 -> UNPROCESSABLE_REVIEW
        phase["step"] = "422"
        r422 = client.post(
            "/api/dashboard/reviews/run_err_1/publish",
            json={"event": "APPROVE", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert r422.status_code == 422
        assert r422.json()["error_code"] == "UNPROCESSABLE_REVIEW"

        # GitHub 429 -> GITHUB_RATE_LIMIT
        phase["step"] = "429"
        r429 = client.post(
            "/api/dashboard/reviews/run_err_1/publish",
            json={"event": "COMMENT", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert r429.status_code == 429
        assert r429.json()["error_code"] == "GITHUB_RATE_LIMIT"

        # Network timeout -> 504 GITHUB_TIMEOUT
        phase["step"] = "timeout"
        r_timeout = client.post(
            "/api/dashboard/reviews/run_err_1/publish",
            json={"event": "COMMENT", "dry_run": False},
            headers=_UI_HEADERS,
        )
        assert r_timeout.status_code in {502, 504}
        assert user_pat not in r404.text and user_pat not in r422.text and user_pat not in r429.text
