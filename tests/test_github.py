"""Tests for GitHub auth, async client (respx), and unified diff parser."""

from __future__ import annotations

import base64
from pathlib import Path

import httpx
import pytest
import respx

from reflexiguard.config.settings import GitHubSettings, TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import (
    ConfigError,
    DeadlineExceededError,
    GitHubAPIError,
    GitHubRateLimitError,
)
from reflexiguard.core.models import FileChangeStatus
from reflexiguard.github.auth import GitHubAppAuth, TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.github.diff import parse_unified_diff, summarize_file_patch
from reflexiguard.obs.logging import StructuredLogger


def test_token_auth_masks_secret_and_validates_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RG_TEST_GH_TOKEN", raising=False)
    with pytest.raises(ConfigError):
        TokenAuth(env_var="RG_TEST_GH_TOKEN")

    sample_tok = "tok_" + ("x9" * 8)
    auth = TokenAuth(sample_tok)
    assert sample_tok not in repr(auth)
    assert sample_tok not in str(auth)


@pytest.mark.asyncio
async def test_token_auth_headers_and_app_stub() -> None:
    sample_tok = "tok_" + ("y8" * 6)
    auth = TokenAuth(sample_tok)
    headers = await auth.get_headers()
    assert headers == {"Authorization": f"Bearer {sample_tok}"}

    app_auth = GitHubAppAuth(app_id="12", installation_id="34", private_key_pem="dummy")
    assert "dummy" not in repr(app_auth)
    with pytest.raises(ConfigError):
        await app_auth.get_headers()


@pytest.mark.asyncio
async def test_github_client_etag_pagination_and_no_secret_logs(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl"
    sample_val = "tok_" + ("s9" * 6)
    logger = StructuredLogger(log_path, run_id="run-gh-1")
    auth = TokenAuth(sample_val)

    with respx.mock(base_url="https://api.github.com") as mock:
        route_files = mock.get("/repos/octo/repo/pulls/7/files").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json=[{"filename": "a.py", "status": "modified"}],
                    headers={
                        "Link": (
                            "<https://api.github.com/repos/octo/repo/pulls/7/files?page=2>; "
                            'rel="next"'
                        ),
                        "X-RateLimit-Remaining": "4999",
                    },
                ),
                httpx.Response(
                    200,
                    json=[{"filename": "b.py", "status": "added"}],
                    headers={"X-RateLimit-Remaining": "4998"},
                ),
            ]
        )
        pr_route = mock.get("/repos/octo/repo/pulls/7").mock(
            side_effect=[
                httpx.Response(200, json={"number": 7, "title": "Fix"}, headers={"ETag": '"v1"'}),
                httpx.Response(304, headers={"ETag": '"v1"'}),
            ]
        )
        raw_code = b"def ok():\n    return 1\n"
        mock.get("/repos/octo/repo/contents/src/a.py").mock(
            return_value=httpx.Response(
                200,
                json={
                    "type": "file",
                    "size": len(raw_code),
                    "encoding": "base64",
                    "content": base64.b64encode(raw_code).decode("ascii"),
                },
            )
        )

        async with GitHubClient(auth, logger=logger) as client:
            pr1 = await client.get_pull_request("octo", "repo", 7)
            pr2 = await client.get_pull_request("octo", "repo", 7)
            assert pr1 == pr2 == {"number": 7, "title": "Fix"}
            assert client.etag_hits == 1
            assert pr_route.call_count == 2

            files = await client.list_pull_request_files("octo", "repo", 7)
            assert [f["filename"] for f in files] == ["a.py", "b.py"]
            assert route_files.call_count == 2
            assert client.rate_limit.remaining == 4998

            content = await client.get_file_content("octo", "repo", "src/a.py", "deadbeef")
            assert content == raw_code

    assert sample_val not in log_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_github_client_fails_fast_on_401_and_non_ratelimit_403() -> None:
    auth = TokenAuth("tok_" + "failfast")
    with respx.mock(base_url="https://api.github.com") as mock:
        r401 = mock.get("/rate_limit").mock(
            return_value=httpx.Response(401, json={"message": "Bad"})
        )
        async with GitHubClient(auth, max_retries=3) as client:
            with pytest.raises(GitHubAPIError) as exc_info:
                await client.check_auth()
            assert exc_info.value.code == "GITHUB_HTTP_401"
            assert r401.call_count == 1

    with respx.mock(base_url="https://api.github.com") as mock:
        r403 = mock.get("/repos/octo/repo/pulls/1").mock(
            return_value=httpx.Response(403, json={"message": "Resource not accessible"})
        )
        async with GitHubClient(auth, max_retries=3) as client:
            with pytest.raises(GitHubAPIError) as exc_info:
                await client.get_pull_request("octo", "repo", 1)
            assert exc_info.value.code == "GITHUB_FORBIDDEN"
            assert r403.call_count == 1


@pytest.mark.asyncio
async def test_github_client_retries_5xx_and_respects_rate_limit_and_deadline() -> None:
    auth = TokenAuth("tok_" + "retry")
    with respx.mock(base_url="https://api.github.com") as mock:
        route = mock.get("/repos/octo/repo/pulls/2").mock(
            side_effect=[
                httpx.Response(503, json={"message": "Unavailable"}),
                httpx.Response(200, json={"number": 2}),
            ]
        )
        async with GitHubClient(auth, base_backoff_sec=0.01, max_backoff_sec=0.05) as client:
            pr = await client.get_pull_request("octo", "repo", 2, deadline=Deadline.start(5.0))
            assert pr["number"] == 2
            assert route.call_count == 2

    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/repos/octo/repo/pulls/3").mock(
            return_value=httpx.Response(
                429,
                headers={"Retry-After": "60", "X-RateLimit-Remaining": "0"},
                json={"message": "Rate limit exceeded"},
            )
        )
        async with GitHubClient(
            auth,
            timeouts=TimeoutProfile(github_http_sec=0.2),
            base_backoff_sec=0.5,
            max_backoff_sec=5.0,
        ) as client:
            with pytest.raises(GitHubRateLimitError):
                await client.get_pull_request("octo", "repo", 3, deadline=Deadline.start(0.1))


@pytest.mark.asyncio
async def test_github_client_budget_and_timeout() -> None:
    auth = TokenAuth("tok_" + "budget")
    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/rate_limit").mock(return_value=httpx.Response(200, json={}))
        async with GitHubClient(
            auth,
            settings=GitHubSettings(per_run_api_budget=5),
        ) as client:
            for _ in range(5):
                await client.check_auth()
            with pytest.raises(GitHubAPIError) as exc:
                await client.check_auth()
            assert exc.value.code == "GITHUB_API_BUDGET_EXCEEDED"

    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/rate_limit").mock(side_effect=httpx.ReadTimeout("slow"))
        async with GitHubClient(auth, max_retries=0) as client:
            with pytest.raises(GitHubAPIError):
                await client.check_auth(deadline=Deadline.start(2.0))

    async with GitHubClient(auth) as client:
        with pytest.raises(DeadlineExceededError):
            await client.check_auth(deadline=Deadline.start(0.0))


def test_parse_unified_diff_renames_unicode_crlf_binary_and_malformed() -> None:
    diff = (
        "diff --git a/old_name.py b/new_name.py\r\n"
        "similarity index 92%\r\n"
        "rename from old_name.py\r\n"
        "rename to new_name.py\r\n"
        "--- a/old_name.py\r\n"
        "+++ b/new_name.py\r\n"
        "@@ -1,3 +1,4 @@ def foo():\r\n"
        " def foo():\r\n"
        "-    return 1\r\n"
        "+    x = 2\r\n"
        "+    return x\r\n"
        " \r\n"
        'diff --git "a/caf\\303\\251/app.py" "b/caf\\303\\251/app.py"\r\n'
        "new file mode 100644\r\n"
        "--- /dev/null\r\n"
        '+++ "b/caf\\303\\251/app.py"\r\n'
        "@@ -0,0 +1,2 @@\r\n"
        "+print('hello')\r\n"
        "+print('world')\r\n"
        "diff --git a/logo.png b/logo.png\r\n"
        "Binary files a/logo.png and b/logo.png differ\r\n"
    )
    parsed = parse_unified_diff(diff)
    assert len(parsed.files) == 3

    renamed = parsed.files[0]
    assert renamed.status == FileChangeStatus.RENAMED
    assert renamed.previous_path == "old_name.py"
    assert renamed.path == "new_name.py"
    assert renamed.rename_similarity == 0.92
    assert renamed.added_lines == (2, 3)
    assert renamed.deleted_lines == (2,)
    changed_renamed = renamed.to_changed_file()
    assert changed_renamed.language == "python"
    assert changed_renamed.rename_similarity == 0.92

    added = parsed.files[1]
    assert added.status == FileChangeStatus.ADDED
    assert added.path == "café/app.py"
    assert added.added_lines == (1, 2)

    binary = parsed.files[2]
    assert binary.status == FileChangeStatus.BINARY
    assert binary.is_binary is True

    empty = parse_unified_diff("")
    assert empty.files == ()

    malformed = parse_unified_diff("not a diff")
    assert malformed.files == ()
    assert malformed.warnings

    patch = summarize_file_patch("@@ -10,2 +10,3 @@\n ctx\n-old\n+new1\n+new2\n")
    assert patch.added_lines == (11, 12)
    assert patch.deleted_lines == (11,)


@pytest.mark.asyncio
async def test_github_client_secondary_ratelimit_403_and_blocks_off_origin_link() -> None:
    auth = TokenAuth("tok_" + ("q7" * 6))
    with respx.mock(base_url="https://api.github.com") as mock:
        route = mock.get("/repos/octo/repo/pulls/9").mock(
            side_effect=[
                httpx.Response(
                    403,
                    headers={"Retry-After": "0.01"},
                    json={"message": "You have exceeded a secondary rate limit"},
                ),
                httpx.Response(200, json={"number": 9}),
            ]
        )
        async with GitHubClient(auth, base_backoff_sec=0.01, max_backoff_sec=0.05) as client:
            pr = await client.get_pull_request("octo", "repo", 9, deadline=Deadline.start(5.0))
            assert pr["number"] == 9
            assert route.call_count == 2

    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/repos/octo/repo/pulls/9/files").mock(
            return_value=httpx.Response(
                200,
                json=[{"filename": "a.py"}],
                headers={"Link": '<https://evil.example/steal?page=2>; rel="next"'},
            )
        )
        async with GitHubClient(auth) as client:
            with pytest.raises(GitHubAPIError) as exc:
                await client.list_pull_request_files("octo", "repo", 9)
            assert exc.value.code == "GITHUB_UNTRUSTED_PAGINATION_URL"
