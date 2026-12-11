"""Thin Typer CLI adapter for ReflexiGuard V2 static PR review (Phase 3)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

import typer

from reflexiguard.analysis.incremental import is_probably_binary, validate_relative_repo_path
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.errors import ReflexiGuardError, ValidationFailureError
from reflexiguard.core.models import Arm, ReviewResult, ReviewStatus, Severity
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.auth import resolve_github_auth
from reflexiguard.github.client import GitHubClient
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.llm.provider import OllamaHealth
from reflexiguard.policy.estimators import (
    DEFAULT_PARAMS_PATH,
    PolicyArtifact,
    load_policy_artifact,
)
from reflexiguard.policy.learn import save_policy_artifact, train_policy_from_examples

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
ollama_app = typer.Typer(help="Local Ollama daemon health, models, and configuration.")
benchmark_app = typer.Typer(help="Local LLM and replay benchmarking commands.")
policy_app = typer.Typer(
    help="Cost-aware VOI escalation policy inspection, training, and replay.",
    no_args_is_help=True,
)
app.add_typer(ollama_app, name="ollama")
app.add_typer(benchmark_app, name="benchmark")
app.add_typer(policy_app, name="policy")
invariants_app = typer.Typer(
    help="Inspect, approve, or revoke RID project invariants.",
    no_args_is_help=True,
)
app.add_typer(invariants_app, name="invariants")

_ALLOWED_SELF_REVIEW_ROOTS = ("src/", "tests/", "scripts/", "benchmarks/")


def _load_effective_settings(config_path: Path | None) -> Settings:
    if config_path is not None:
        return Settings.from_toml(config_path)
    default_toml = Path("reflexiguard.toml")
    if default_toml.is_file():
        return Settings.from_toml(default_toml)
    return Settings()


def _ensure_benchmarks_importable() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    if (repo_root / "benchmarks").is_dir() and str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))


def _parse_review_arm(raw_arm: str) -> Arm:
    upper = raw_arm.strip().upper()
    mapping = {
        "A0": Arm.A0_REUSE,
        "A1": Arm.A1_STATIC,
        "A2": Arm.A2_LIGHT,
        "A3": Arm.A3_DEEP,
    }
    if upper in mapping:
        return mapping[upper]
    raise typer.BadParameter(
        f"Unsupported review depth/arm {raw_arm!r}; valid values are A0, A1, A2, A3."
    )


def _parse_review_depth(raw_depth: str) -> tuple[Arm | None, bool]:
    upper = raw_depth.strip().upper()
    if upper == "AUTO":
        return None, True
    return _parse_review_arm(upper), False


def _resolve_pr_target(
    owner: str | None,
    repo: str | None,
    pr_number: int | None,
    repo_flag: str | None,
    pr_flag: int | None,
) -> tuple[str, str, int]:
    resolved_owner = owner
    resolved_repo = repo
    if repo_flag is not None:
        if "/" not in repo_flag or repo_flag.count("/") != 1:
            raise typer.BadParameter(f"--repo must be in OWNER/REPO format, got {repo_flag!r}.")
        resolved_owner, resolved_repo = repo_flag.split("/", 1)
    resolved_pr = pr_flag if pr_flag is not None else pr_number
    if not resolved_owner or not resolved_repo or resolved_pr is None or resolved_pr < 1:
        raise typer.BadParameter(
            "Provide `<owner> <repo> <pr_number>` or `--repo OWNER/REPO --pr N`."
        )
    return resolved_owner.strip(), resolved_repo.strip(), resolved_pr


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
        "decisions_count": len(result.decisions),
        "escalated_to_human": result.escalated_to_human,
        "escalation_reasons": list(result.escalation_reasons),
        "partial_reasons": list(result.partial_reasons),
        "timings": dict(result.timings),
        "findings": [f.model_dump(mode="json") for f in result.findings],
        "decisions": [d.model_dump(mode="json") for d in result.decisions],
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
    owner: Annotated[str | None, typer.Argument(help="Repository owner.")] = None,
    repo: Annotated[str | None, typer.Argument(help="Repository name.")] = None,
    pr_number: Annotated[int | None, typer.Argument(help="Pull request number.")] = None,
    repo_slug: Annotated[
        str | None, typer.Option("--repo", help="Repository slug in OWNER/REPO format.")
    ] = None,
    pr_opt: Annotated[int | None, typer.Option("--pr", min=1, help="Pull request number.")] = None,
    depth: Annotated[
        str | None, typer.Option("--depth", help="Review depth (A0, A1, A2, A3, or auto).")
    ] = None,
    arm: Annotated[
        str | None, typer.Option("--arm", help="Alias for --depth (A0, A1, A2, A3, or auto).")
    ] = None,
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
    """Run deterministic A0/A1, local-LLM A2/A3, or auto VOI policy review on a GitHub PR."""
    resolved_owner, resolved_repo, resolved_pr = _resolve_pr_target(
        owner,
        repo,
        pr_number,
        repo_slug,
        pr_opt,
    )
    settings = _load_effective_settings(config)
    raw_depth = depth or arm or settings.llm.default_review_depth
    parsed_arm, use_policy = _parse_review_depth(raw_depth)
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
                    owner=resolved_owner,
                    repo=resolved_repo,
                    pr_number=resolved_pr,
                    arm=parsed_arm,
                    route_with_policy=use_policy,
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
            f"[{result.status.value}] {resolved_owner}/{resolved_repo}#{resolved_pr} "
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
    depth: Annotated[
        str | None,
        typer.Option("--depth", help="Review depth (A0, A1, A2, A3, or auto)."),
    ] = None,
    arm: Annotated[
        str,
        typer.Option("--arm", help="Review arm alias (A0, A1, A2, A3, or auto)."),
    ] = "A1",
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
    """Run local dry-run review over pending repository changes."""
    parsed_arm, use_policy = _parse_review_depth(depth or arm)
    settings = _load_effective_settings(config)
    diff_text = _collect_local_diff(repo_root, base, settings.budget.max_bytes_per_file)

    async def _run() -> ReviewResult:
        orch = ReviewOrchestrator(settings=settings)
        return await orch.review_local_diff(
            repo_root=repo_root,
            diff_text=diff_text,
            arm=parsed_arm,
            route_with_policy=use_policy,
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


@ollama_app.command("health")
def ollama_health(
    model: Annotated[
        str | None, typer.Option("--model", help="Override target Ollama model.")
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON health status.")] = False,
) -> None:
    """Check local Ollama daemon reachability, model installation, and residency."""
    settings = _load_effective_settings(config)
    target = model or settings.llm.model

    async def _run() -> OllamaHealth:
        provider = OllamaProvider(settings=settings.llm, timeouts=settings.timeouts)
        try:
            return await provider.health_check(model=target)
        finally:
            await provider.aclose()

    try:
        health = asyncio.run(_run())
    except ReflexiGuardError as exc:
        typer.echo(f"Ollama config error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    payload: dict[str, Any] = {
        "reachable": health.reachable,
        "base_url": health.base_url,
        "configured_model": health.configured_model,
        "model_installed": health.model_installed,
        "installed_models": list(health.installed_models),
        "resident_models": list(health.resident_models),
        "gpu_active": health.gpu_active,
        "error": health.error,
    }
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.echo(
            f"Ollama ({health.base_url}): reachable={health.reachable} "
            f"model={health.configured_model} installed={health.model_installed} "
            f"resident={list(health.resident_models)} gpu_active={health.gpu_active}"
        )
        if health.error:
            typer.echo(f"  detail: {health.error}")

    if not health.reachable or not health.model_installed:
        raise typer.Exit(code=1)


@ollama_app.command("models")
def ollama_models(
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON model list.")] = False,
) -> None:
    """List locally installed Ollama models without pulling remote weights."""
    settings = _load_effective_settings(config)

    async def _run() -> list[dict[str, Any]]:
        provider = OllamaProvider(settings=settings.llm, timeouts=settings.timeouts)
        try:
            models = await provider.list_models()
            return [
                {
                    "name": m.name,
                    "size_bytes": m.size_bytes,
                    "digest": m.digest,
                    "parameter_size": m.parameter_size,
                    "quantization_level": m.quantization_level,
                    "family": m.family,
                }
                for m in models
            ]
        finally:
            await provider.aclose()

    try:
        rows = asyncio.run(_run())
    except ReflexiGuardError as exc:
        typer.echo(f"Ollama error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps({"models": rows}, indent=2))
    else:
        for row in rows:
            size_gib = row["size_bytes"] / (1024**3)
            typer.echo(
                f"  - {row['name']} ({size_gib:.2f} GiB, "
                f"params={row['parameter_size'] or '?'}, quant={row['quantization_level'] or '?'})"
            )


@ollama_app.command("config")
def ollama_config(
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON config.")] = False,
) -> None:
    """Display effective local Ollama settings without exposing secrets."""
    settings = _load_effective_settings(config)
    payload: dict[str, Any] = {
        "provider": settings.llm.provider,
        "base_url": settings.llm.base_url,
        "model": settings.llm.model,
        "deep_model": settings.llm.deep_model,
        "default_review_depth": settings.llm.default_review_depth,
        "one_resident_model_only": settings.llm.one_resident_model_only,
        "allow_model_swap": settings.llm.allow_model_swap,
        "num_ctx": settings.llm.num_ctx,
        "num_predict": settings.llm.num_predict,
        "a3_num_predict": settings.llm.a3_num_predict,
        "num_thread": settings.llm.num_thread,
        "temperature": settings.llm.temperature,
        "seed": settings.llm.seed,
        "keep_alive": settings.llm.keep_alive,
        "llm_slots": settings.resources.llm_slots,
        "llm_queue_maxsize": settings.resources.llm_queue_maxsize,
    }
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        for key, val in payload.items():
            typer.echo(f"{key}: {val}")


@benchmark_app.command("models")
def benchmark_models(
    split: Annotated[
        str, typer.Option("--split", help="Benchmark split (dev or val; never sealed_test).")
    ] = "dev",
    arm: Annotated[str, typer.Option("--arm", help="Benchmark arm (A2, A3, or both).")] = "both",
    max_cases: Annotated[
        int, typer.Option("--max-cases", min=1, max=15, help="Max cases per arm.")
    ] = 3,
    model: Annotated[
        str | None, typer.Option("--model", help="Override target Ollama model.")
    ] = None,
    cold_load: Annotated[
        bool,
        typer.Option("--cold/--no-cold", help="Unload model first to measure cold load."),
    ] = True,
    per_run_cap_sec: Annotated[
        float,
        typer.Option("--per-run-cap-sec", min=5.0, help="Per-invocation deadline in seconds."),
    ] = 120.0,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Optional path to save JSON benchmark metrics."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Run local LLM benchmark harness on non-sealed dev/val dataset cases."""
    _ensure_benchmarks_importable()
    from benchmarks.model_bench import (
        format_model_bench_markdown,
        run_model_benchmark,
    )

    if split not in ("dev", "val"):
        raise typer.BadParameter("Only 'dev' or 'val' splits may be benchmarked.")
    upper_arm = arm.strip().upper()
    if upper_arm not in ("A2", "A3", "BOTH"):
        raise typer.BadParameter("--arm must be A2, A3, or both.")
    selected_arms: tuple[Any, ...] = ("A2", "A3") if upper_arm == "BOTH" else (upper_arm,)

    settings = _load_effective_settings(config)

    async def _run() -> Any:
        with SQLiteStore(settings.storage.db_path) as store:
            return await run_model_benchmark(
                settings=settings,
                store=store,
                split=split,  # type: ignore[arg-type]
                arms=selected_arms,
                max_cases=max_cases,
                model=model,
                measure_cold_load=cold_load,
                per_run_cap_sec=per_run_cap_sec,
            )

    try:
        report = asyncio.run(_run())
    except (ReflexiGuardError, RuntimeError, ValueError) as exc:
        typer.echo(f"Benchmark error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    if json_output:
        typer.echo(json.dumps(report.to_dict(), indent=2))
    else:
        typer.echo(format_model_bench_markdown(report))


def _parse_splits_option(raw_splits: str) -> tuple[Literal["dev", "val"], ...]:
    raw_items = [s.strip().lower() for s in raw_splits.split(",") if s.strip()]
    if not raw_items:
        raise typer.BadParameter("At least one split ('dev' or 'val') must be specified.")
    if "sealed_test" in raw_items:
        typer.echo(
            "Forbidden: 'sealed_test' split is locked for Phase 7 final evaluation.",
            err=True,
        )
        raise typer.Exit(code=1)
    validated: list[Literal["dev", "val"]] = []
    for item in raw_items:
        if item == "dev":
            validated.append("dev")
        elif item == "val":
            validated.append("val")
        else:
            raise typer.BadParameter(f"Unsupported split {item!r}; allowed: 'dev', 'val'.")
    return tuple(validated)


@policy_app.command("status")
def policy_status(
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Inspect active VOI policy configuration, artifact status, and cold-start state."""
    settings = _load_effective_settings(config)
    source_path = settings.policy.params_path or DEFAULT_PARAMS_PATH
    loaded = load_policy_artifact(
        settings.policy.params_path,
        cold_start_min_samples=settings.policy.cold_start_min_samples,
    )
    art = loaded.artifact
    payload = {
        "mode": settings.policy.mode,
        "params_path": str(source_path),
        "fallback_used": loaded.fallback_used,
        "load_error": loaded.error,
        "policy_status": art.policy_status,
        "policy_version": art.policy_version,
        "feature_schema_version": art.feature_schema_version,
        "sample_count": art.sample_count,
        "cold_start_min_samples": settings.policy.cold_start_min_samples,
        "lambda_shadow_price": settings.policy.lambda_shadow_price,
        "max_review_depth": settings.policy.max_review_depth,
        "calibration_metrics": dict(art.calibration_metrics),
    }
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.echo(
            f"Policy status={art.policy_status} version={art.policy_version} "
            f"schema={art.feature_schema_version} samples={art.sample_count}/"
            f"{settings.policy.cold_start_min_samples} lambda={settings.policy.lambda_shadow_price}"
        )
        typer.echo(f"Artifact: {source_path} (fallback_used={loaded.fallback_used})")
        if loaded.error:
            typer.echo(f"Warning: {loaded.error}", err=True)


@policy_app.command("validate")
def policy_validate(
    params: Annotated[
        Path | None,
        typer.Option("--params", help="Explicit policy artifact JSON path."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Validate policy parameter JSON schema, priors, and calibration bounds."""
    settings = _load_effective_settings(config)
    target = params if params is not None else settings.policy.params_path
    source_path = target or DEFAULT_PARAMS_PATH
    loaded = load_policy_artifact(
        target,
        cold_start_min_samples=settings.policy.cold_start_min_samples,
    )
    valid = (not loaded.fallback_used) and (loaded.artifact.policy_status != "INVALID_FALLBACK")
    payload = {
        "valid": valid,
        "source_path": str(source_path),
        "policy_status": loaded.artifact.policy_status,
        "policy_version": loaded.artifact.policy_version,
        "feature_schema_version": loaded.artifact.feature_schema_version,
        "sample_count": loaded.artifact.sample_count,
        "error": loaded.error,
    }
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.echo(
            f"Policy artifact valid={valid} status={loaded.artifact.policy_status} "
            f"source={source_path}"
        )
    if not valid:
        raise typer.Exit(code=1)


@policy_app.command("train")
def policy_train(
    splits: Annotated[
        str,
        typer.Option("--splits", help="Comma-separated non-sealed training splits (dev,val)."),
    ] = "dev",
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Output path to write trained policy JSON artifact."),
    ] = None,
    write: Annotated[
        bool,
        typer.Option(
            "--write/--no-write",
            help="Overwrite configured params_path or bundled JSON.",
        ),
    ] = False,
    cold_start_min: Annotated[
        int | None,
        typer.Option(
            "--cold-start-min",
            min=200,
            help="Minimum distinct samples (>=200) to activate LEARNED mode.",
        ),
    ] = None,
    l2_reg: Annotated[
        float,
        typer.Option("--l2", min=0.001, help="L2 regularization strength."),
    ] = 1.0,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON summary.")] = False,
) -> None:
    """Train or update VOI policy artifact from non-sealed benchmark/telemetry splits."""
    _ensure_benchmarks_importable()
    from benchmarks.policy_eval import build_examples_from_benchmark_splits

    parsed_splits = _parse_splits_option(splits)
    settings = _load_effective_settings(config)
    min_samples = (
        cold_start_min if cold_start_min is not None else settings.policy.cold_start_min_samples
    )

    examples, ds_hash = build_examples_from_benchmark_splits(splits=parsed_splits)
    summary = train_policy_from_examples(
        examples,
        cold_start_min_samples=min_samples,
        l2_reg=l2_reg,
        dataset_hash=ds_hash,
    )

    written_path: Path | None = None
    if out is not None:
        written_path = save_policy_artifact(summary.artifact, out)
    elif write:
        target = settings.policy.params_path or DEFAULT_PARAMS_PATH
        written_path = save_policy_artifact(summary.artifact, target)

    pos_count = sum(1 for ex in examples if ex.defect_label > 0)
    pos_rate = pos_count / len(examples) if examples else 0.0
    payload = {
        "policy_status": summary.artifact.policy_status,
        "policy_version": summary.artifact.policy_version,
        "sample_count": summary.artifact.sample_count,
        "positive_rate": round(pos_rate, 4),
        "cold_start_active": summary.cold_start_active,
        "cold_start_min_samples": min_samples,
        "ece": summary.calibration.ece,
        "brier_score": summary.calibration.brier_score,
        "log_loss": summary.calibration.log_loss,
        "written_path": str(written_path) if written_path else None,
        "notes": summary.artifact.notes,
    }
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.echo(
            f"Trained policy status={summary.artifact.policy_status} "
            f"samples={summary.artifact.sample_count} (cold_start={summary.cold_start_active}) "
            f"brier={summary.calibration.brier_score:.4f} ece={summary.calibration.ece:.4f}"
        )
        if written_path:
            typer.echo(f"Saved policy artifact -> {written_path}")


@policy_app.command("replay")
def policy_replay(
    splits: Annotated[
        str,
        typer.Option("--splits", help="Comma-separated non-sealed replay splits (dev,val)."),
    ] = "dev,val",
    params: Annotated[
        Path | None,
        typer.Option("--params", help="Optional policy artifact JSON path."),
    ] = None,
    lambda_price: Annotated[
        float | None,
        typer.Option("--lambda-price", min=0.0, help="Override lambda cost shadow price."),
    ] = None,
    available_ram: Annotated[
        float,
        typer.Option("--available-ram", min=0.2, help="Simulated available RAM in GiB."),
    ] = 6.0,
    deadline_sec: Annotated[
        float,
        typer.Option("--deadline-sec", min=5.0, help="Simulated remaining PR deadline (sec)."),
    ] = 180.0,
    llm_unavailable: Annotated[
        bool,
        typer.Option("--llm-unavailable", help="Simulate Ollama daemon unavailable."),
    ] = False,
    ablations: Annotated[
        bool,
        typer.Option("--ablations/--no-ablations", help="Include ablation sweeps."),
    ] = False,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Optional path to save replay JSON report."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON report.")] = False,
) -> None:
    """Evaluate VOI policy and baselines via offline replay on dev/val splits only."""
    _ensure_benchmarks_importable()
    from benchmarks.policy_eval import (
        format_policy_comparison_markdown,
        run_policy_ablations,
        run_policy_comparison,
    )

    parsed_splits = _parse_splits_option(splits)
    settings = _load_effective_settings(config)
    if lambda_price is not None:
        settings = settings.model_copy(
            update={
                "policy": settings.policy.model_copy(update={"lambda_shadow_price": lambda_price})
            }
        )
    artifact: PolicyArtifact | None = None
    if params is not None:
        loaded = load_policy_artifact(
            params,
            cold_start_min_samples=settings.policy.cold_start_min_samples,
        )
        artifact = loaded.artifact

    report = run_policy_comparison(
        splits=parsed_splits,
        artifact=artifact,
        settings=settings,
        available_ram_gib=available_ram,
        deadline_remaining_sec=deadline_sec,
        llm_available=not llm_unavailable,
    )
    out_dict = report.to_dict()
    if ablations:
        out_dict["ablations"] = run_policy_ablations(
            splits=parsed_splits,
            artifact=artifact,
            settings=settings,
        )

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(out_dict, indent=2), encoding="utf-8")

    if json_output:
        typer.echo(json.dumps(out_dict, indent=2))
    else:
        typer.echo(format_policy_comparison_markdown(report))


@policy_app.command("decisions")
def policy_decisions(
    run_id: Annotated[
        str | None,
        typer.Option("--run-id", help="Filter decisions by review run_id."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, max=500, help="Maximum recent decisions to show."),
    ] = 20,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON list.")] = False,
) -> None:
    """List persisted VOI routing decisions from SQLite cache."""
    settings = _load_effective_settings(config)
    db_path = settings.storage.db_path
    if not db_path.exists():
        rows: list[dict[str, Any]] = []
    else:
        with SQLiteStore(db_path) as store:
            rows = store.list_decisions(run_id=run_id, limit=limit)

    if json_output:
        typer.echo(json.dumps({"count": len(rows), "decisions": rows}, indent=2))
    else:
        typer.echo(f"Persisted decisions ({len(rows)}):")
        for row in rows:
            dec = row.get("decision", {})
            typer.echo(
                f"  - run={row.get('run_id')} unit={row.get('unit_id')} "
                f"arm={dec.get('chosen_arm')} voi={dec.get('voi')} "
                f"rules={dec.get('hard_rule_hits')}"
            )


@invariants_app.command("list")
def invariants_list(
    repo: Annotated[str | None, typer.Option("--repo", help="Optional owner/repo filter.")] = None,
    status_filter: Annotated[
        str | None,
        typer.Option(
            "--status", help="Filter by status (pending_approval, active, rejected, revoked)."
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
    json_out: Annotated[bool, typer.Option("--json", help="Emit raw JSON.")] = False,
) -> None:
    """List distilled project invariants stored in SQLite."""
    settings = _load_effective_settings(config)
    with SQLiteStore(settings.storage.db_path) as store:
        rows = store.list_project_invariants(repo=repo, status=status_filter, limit=200)
    if json_out:
        typer.echo(json.dumps({"count": len(rows), "items": rows}, indent=2))
        return
    typer.echo(f"Project invariants ({len(rows)}):")
    for inv in rows:
        typer.echo(
            f"  - {inv.get('invariant_id')} [{inv.get('status')}] "
            f"repo={inv.get('repo')} suppressed={inv.get('suppression_count', 0)} "
            f"rule={inv.get('extracted_rule')}"
        )


@invariants_app.command("approve")
def invariants_approve(
    invariant_id: Annotated[str, typer.Argument(help="Invariant ID (e.g. inv_abc123).")],
    by: Annotated[str, typer.Option("--by", help="Approver identifier.")] = "cli-developer",
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
) -> None:
    """Approve a pending invariant so future PR reviews enforce it."""
    settings = _load_effective_settings(config)
    with SQLiteStore(settings.storage.db_path) as store:
        try:
            updated = store.update_project_invariant_status(
                invariant_id, status="active", approved_by=by
            )
        except ValueError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from exc
    if updated is None:
        typer.echo(f"Invariant not found: {invariant_id}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Approved {invariant_id} (status={updated['status']}, by={by}).")


@invariants_app.command("reject")
def invariants_reject(
    invariant_id: Annotated[str, typer.Argument(help="Invariant ID (e.g. inv_abc123).")],
    by: Annotated[str, typer.Option("--by", help="Reviewer identifier.")] = "cli-developer",
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
) -> None:
    """Reject a pending invariant or revoke an active one."""
    settings = _load_effective_settings(config)
    with SQLiteStore(settings.storage.db_path) as store:
        existing = store.get_project_invariant(invariant_id)
        if existing is None:
            typer.echo(f"Invariant not found: {invariant_id}", err=True)
            raise typer.Exit(code=1)
        next_st = "revoked" if existing.get("status") == "active" else "rejected"
        updated = store.update_project_invariant_status(
            invariant_id, status=next_st, approved_by=by
        )
    assert updated is not None
    typer.echo(f"Updated {invariant_id} -> {updated['status']}.")


@app.command("serve")
def serve(
    host: Annotated[
        str | None,
        typer.Option("--host", help="Bind host address (defaults to server.host, 127.0.0.1)."),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option("--port", min=1, max=65535, help="Bind port (defaults to server.port, 8080)."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--publish",
            help="Override server webhook publishing mode to dry-run preview.",
        ),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML settings path."),
    ] = None,
) -> None:
    """Run local FastAPI GitHub webhook receiver and read-only monitoring dashboard."""
    import uvicorn

    from reflexiguard.adapters.app import create_app

    settings = _load_effective_settings(config)
    if dry_run:
        settings = settings.model_copy(
            update={"server": settings.server.model_copy(update={"webhook_dry_run": True})}
        )
    target_host = host or settings.server.host
    target_port = port or settings.server.port
    if target_host != settings.server.host or target_port != settings.server.port:
        settings = settings.model_copy(
            update={
                "server": settings.server.model_copy(
                    update={"host": target_host, "port": target_port}
                )
            }
        )
    fastapi_app = create_app(settings=settings)
    typer.echo(
        f"Starting ReflexiGuard webhook & read-only dashboard at "
        f"http://{target_host}:{target_port}/dashboard"
    )
    uvicorn.run(fastapi_app, host=target_host, port=target_port, log_level="info")


def main() -> None:
    """Console script entrypoint for `reflexiguard`."""
    app()


if __name__ == "__main__":
    main()
