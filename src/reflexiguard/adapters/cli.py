"""Thin Typer CLI adapter for ReflexiGuard V2 static PR review (Phase 3)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Annotated, Any

import typer

from reflexiguard.analysis.incremental import is_probably_binary, validate_relative_repo_path
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.errors import ReflexiGuardError, ValidationFailureError
from reflexiguard.core.models import Arm, ReviewResult, ReviewStatus, Severity
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.auth import resolve_github_auth
from reflexiguard.github.client import GitHubClient

app = typer.Typer(
    name="reflexiguard",
    help="ReflexiGuard V2 deterministic static PR reviewer CLI.",
    no_args_is_help=True,
)
config_app = typer.Typer(help="Configuration inspection and validation.", no_args_is_help=True)
github_app = typer.Typer(help="GitHub authentication and PR inspection.", no_args_is_help=True)
cache_app = typer.Typer(help="SQLite cache inspection.", no_args_is_help=True)

app.add_typer(config_app, name="config")
app.add_typer(github_app, name="github")
app.add_typer(cache_app, name="cache")

_ALLOWED_SELF_REVIEW_ROOTS = ("src/", "tests/", "scripts/", "benchmarks/")


def _load_effective_settings(config_path: Path | None) -> Settings:
    if config_path is not None:
        return Settings.from_toml(config_path)
    default_toml = Path("reflexiguard.toml")
    if default_toml.is_file():
        return Settings.from_toml(default_toml)
    return Settings()


def _parse_static_arm(raw_arm: str) -> Arm:
    upper = raw_arm.strip().upper()
    if upper == "A0":
        return Arm.A0_REUSE
    if upper == "A1":
        return Arm.A1_STATIC
    raise typer.BadParameter(
        f"Unsupported Phase 3 arm {raw_arm!r}; only static arms A0 and A1 are enabled."
    )


def _git_output(repo_root: Path, args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    return proc.returncode, proc.stdout


def _collect_local_diff(repo_root: Path, base_ref: str, max_bytes: int) -> str:
    """Build combined unified diff from tracked changes and untracked project source files."""
    code, diff_out = _git_output(repo_root, ["diff", base_ref])
    if code != 0:
        _, diff_out = _git_output(repo_root, ["diff"])

    chunks: list[str] = [diff_out] if diff_out.strip() else []
    u_code, untracked_raw = _git_output(
        repo_root,
        ["ls-files", "--others", "--exclude-standard"],
    )
    if u_code == 0 and untracked_raw.strip():
        root_resolved = repo_root.resolve()
        for raw_rel in untracked_raw.splitlines():
            rel = raw_rel.strip().replace("\\", "/")
            if not rel or not rel.startswith(_ALLOWED_SELF_REVIEW_ROOTS):
                continue
            try:
                safe_rel = validate_relative_repo_path(rel)
            except ValidationFailureError:
                continue
            target = (root_resolved / safe_rel).resolve()
            if (
                not target.is_relative_to(root_resolved)
                or not target.is_file()
                or target.is_symlink()
            ):
                continue
            raw_bytes = target.read_bytes()
            if len(raw_bytes) > max_bytes or is_probably_binary(safe_rel, raw_bytes):
                continue
            lines = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").splitlines()
            if not lines:
                continue
            chunks.append(
                "\n".join(
                    [
                        f"diff --git a/{safe_rel} b/{safe_rel}",
                        "new file mode 100644",
                        "--- /dev/null",
                        f"+++ b/{safe_rel}",
                        f"@@ -0,0 +1,{len(lines)} @@",
                        *(f"+{ln}" for ln in lines),
                    ]
                )
            )
    return "\n".join(chunks)


def _format_review_summary(result: ReviewResult, *, dry_run: bool) -> dict[str, Any]:
    return {
        "run_id": result.run_id,
        "pr": f"{result.pr.owner}/{result.pr.repo}#{result.pr.pr_number}",
        "status": result.status.value,
        "dry_run": dry_run,
        "findings_count": len(result.findings),
        "dropped_findings": result.dropped_findings,
        "partial_reasons": list(result.partial_reasons),
        "timings": dict(result.timings),
        "findings": [f.model_dump(mode="json") for f in result.findings],
    }


@config_app.command("validate")
def config_validate(
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
) -> None:
    """Validate ReflexiGuard configuration from TOML and environment variables."""
    try:
        settings = _load_effective_settings(config)
    except Exception as exc:
        typer.echo(f"Configuration invalid: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(
        f"Configuration valid (branch={settings.ship.target_branch}, "
        f"a1_deadline={settings.timeouts.review_deadline_a1_sec}s, "
        f"db={settings.storage.db_path})"
    )


@github_app.command("auth-check")
def github_auth_check(
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option("--token", help="Explicit GitHub token override."),
    ] = None,
) -> None:
    """Check GitHub API authentication and rate-limit status without exposing secrets."""
    settings = _load_effective_settings(config)
    try:
        auth = resolve_github_auth(settings.github, token=token)
    except ReflexiGuardError as exc:
        typer.echo(f"Auth configuration error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    async def _run() -> dict[str, Any]:
        async with GitHubClient(
            auth,
            settings=settings.github,
            timeouts=settings.timeouts,
            max_concurrency=settings.resources.github_max_concurrency,
        ) as client:
            return await client.check_auth()

    try:
        payload = asyncio.run(_run())
    except ReflexiGuardError as exc:
        typer.echo(f"GitHub auth check failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    core_limits = (payload.get("resources") or {}).get("core") or {}
    remaining = core_limits.get("remaining", "unknown")
    limit = core_limits.get("limit", "unknown")
    typer.echo(f"GitHub auth OK ({auth}): core rate_limit={remaining}/{limit}")


@github_app.command("pr")
def github_pr_inspect(
    owner: Annotated[str, typer.Argument(help="Repository owner.")],
    repo: Annotated[str, typer.Argument(help="Repository name.")],
    pr_number: Annotated[int, typer.Argument(min=1, help="Pull request number.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Fetch PR metadata and changed file list (read-only)."""
    settings = _load_effective_settings(config)
    try:
        auth = resolve_github_auth(settings.github)
    except ReflexiGuardError as exc:
        typer.echo(f"Auth error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    async def _run() -> tuple[dict[str, Any], list[dict[str, Any]]]:
        async with GitHubClient(
            auth,
            settings=settings.github,
            timeouts=settings.timeouts,
            max_concurrency=settings.resources.github_max_concurrency,
        ) as client:
            pr_meta = await client.get_pull_request(owner, repo, pr_number)
            files = await client.list_pull_request_files(owner, repo, pr_number)
            return pr_meta, files

    try:
        pr_meta, files = asyncio.run(_run())
    except ReflexiGuardError as exc:
        typer.echo(f"Failed to fetch PR {owner}/{repo}#{pr_number}: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(
            json.dumps(
                {
                    "number": pr_meta.get("number", pr_number),
                    "title": pr_meta.get("title", ""),
                    "head_sha": (pr_meta.get("head") or {}).get("sha", ""),
                    "files": [f.get("filename") for f in files],
                },
                indent=2,
            )
        )
    else:
        title = pr_meta.get("title", "")
        typer.echo(f"PR {owner}/{repo}#{pr_number}: {title} ({len(files)} files)")


@app.command("review")
def review_pr(
    owner: Annotated[str, typer.Argument(help="Repository owner.")],
    repo: Annotated[str, typer.Argument(help="Repository name.")],
    pr_number: Annotated[int, typer.Argument(min=1, help="Pull request number.")],
    arm: Annotated[str, typer.Option("--arm", help="Static review arm (A0 or A1).")] = "A1",
    publish: Annotated[
        bool,
        typer.Option(
            "--publish/--dry-run",
            help="Post review comments to GitHub (defaults to --dry-run).",
        ),
    ] = False,
    fail_on_high: Annotated[
        bool,
        typer.Option(
            "--fail-on-high/--no-fail-on-high",
            help="Exit with code 1 when validated HIGH or CRITICAL findings remain.",
        ),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Run deterministic A0/A1 review on a GitHub Pull Request (dry-run by default)."""
    parsed_arm = _parse_static_arm(arm)
    settings = _load_effective_settings(config)
    dry_run = not publish

    try:
        auth = resolve_github_auth(settings.github)
    except ReflexiGuardError as exc:
        typer.echo(f"Auth error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    async def _run() -> ReviewResult:
        with SQLiteStore(settings.storage.db_path) as store:
            orch = ReviewOrchestrator(settings=settings, store=store)
            async with GitHubClient(
                auth,
                settings=settings.github,
                timeouts=settings.timeouts,
                max_concurrency=settings.resources.github_max_concurrency,
            ) as client:
                return await orch.review_pull_request(
                    client=client,
                    owner=owner,
                    repo=repo,
                    pr_number=pr_number,
                    arm=parsed_arm,
                    dry_run=dry_run,
                )

    try:
        result = asyncio.run(_run())
    except ReflexiGuardError as exc:
        typer.echo(f"Review error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    payload = _format_review_summary(result, dry_run=dry_run)
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.echo(
            f"[{result.status.value}] {owner}/{repo}#{pr_number} "
            f"findings={len(result.findings)} dropped={result.dropped_findings} dry_run={dry_run}"
        )
        for finding in result.findings:
            typer.echo(
                f"  - [{finding.severity.value.upper()}] {finding.file}:{finding.line_start} "
                f"{finding.rule_id}: {finding.message}"
            )

    if result.status == ReviewStatus.FAILED:
        raise typer.Exit(code=1)
    if fail_on_high and any(
        f.severity in (Severity.HIGH, Severity.CRITICAL) for f in result.findings
    ):
        raise typer.Exit(code=1)


@cache_app.command("inspect")
def cache_inspect(
    db: Annotated[Path | None, typer.Option("--db", help="Path to SQLite store.")] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON counts.")] = False,
) -> None:
    """Inspect ReflexiGuard SQLite cache schema and row counts."""
    settings = _load_effective_settings(config)
    db_path = db or settings.storage.db_path
    if not db_path.exists():
        summary = {"exists": False, "db_path": str(db_path), "tables": {}}
        if json_output:
            typer.echo(json.dumps(summary, indent=2))
        else:
            typer.echo(f"Cache database not found at {db_path}")
        return

    with SQLiteStore(db_path) as store:
        schema_version = store.schema_version

    counts: dict[str, int] = {}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        table_rows = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "AND name NOT LIKE '%_fts%' ORDER BY name"
        ).fetchall()
        for (table_name,) in table_rows:
            if not str(table_name).replace("_", "").isalnum():
                continue
            row = conn.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
            counts[str(table_name)] = int(row[0]) if row else 0
    finally:
        conn.close()

    summary = {
        "exists": True,
        "db_path": str(db_path),
        "schema_version": schema_version,
        "tables": counts,
    }
    if json_output:
        typer.echo(json.dumps(summary, indent=2))
    else:
        typer.echo(f"Cache DB: {db_path} (schema v{schema_version})")
        for name, cnt in counts.items():
            typer.echo(f"  {name}: {cnt}")


@app.command("self-review")
def self_review(
    repo_root: Annotated[
        Path,
        typer.Option("--repo-root", help="Repository root path."),
    ] = Path("."),
    base: Annotated[str, typer.Option("--base", help="Git ref to diff against.")] = "HEAD",
    arm: Annotated[str, typer.Option("--arm", help="Static review arm (A0 or A1).")] = "A1",
    fail_on_high: Annotated[
        bool,
        typer.Option(
            "--fail-on-high/--no-fail-on-high",
            help="Fail when validated HIGH or CRITICAL findings exist.",
        ),
    ] = True,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON summary.")] = False,
) -> None:
    """Run local dry-run A1 static self-review over pending repository changes."""
    parsed_arm = _parse_static_arm(arm)
    settings = _load_effective_settings(config)
    diff_text = _collect_local_diff(repo_root, base, settings.budget.max_bytes_per_file)

    async def _run() -> ReviewResult:
        orch = ReviewOrchestrator(settings=settings)
        return await orch.review_local_diff(
            repo_root=repo_root,
            diff_text=diff_text,
            arm=parsed_arm,
        )

    result = asyncio.run(_run())
    payload = _format_review_summary(result, dry_run=True)
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.echo(
            f"[{result.status.value}] self-review findings={len(result.findings)} "
            f"dropped={result.dropped_findings}"
        )
        for finding in result.findings:
            typer.echo(
                f"  - [{finding.severity.value.upper()}] {finding.file}:{finding.line_start} "
                f"{finding.rule_id}: {finding.message}"
            )

    high_or_crit = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
    if result.status == ReviewStatus.FAILED:
        raise typer.Exit(code=1)
    if fail_on_high and high_or_crit:
        raise typer.Exit(code=1)


def main() -> None:
    """Console script entrypoint for `reflexiguard`."""
    app()


if __name__ == "__main__":
    main()
