"""JSON API routes and plain-English finding/status translation for ReflexiGuard dashboard."""

from __future__ import annotations

import datetime as dt
import os
import re
import sqlite3
from collections import Counter, defaultdict
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from reflexiguard.adapters.webhook import (
    SESSION_COOKIE_NAME,
    SESSION_COOKIE_PATH,
    WebhookReviewService,
)
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import (
    ConfigError,
    DeadlineExceededError,
    GitHubAPIError,
    GitHubRateLimitError,
    LLMError,
)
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
    PublishSummary,
    ReviewEvent,
    ReviewPostingPolicy,
    ReviewPublisher,
)
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.policy.estimators import load_policy_artifact
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.rid import (
    find_finding_in_run_history,
    load_file_lines_from_run,
    process_and_store_rebuttal,
    reverify_persisted_invariant,
)
from reflexiguard.validation.findings import redact_secret_text
from reflexiguard.validation.presentation import (
    build_github_file_url,
    describe_finding,
)
from reflexiguard.validation.presentation import (
    friendly_category as _friendly_category,
)

_DEPTH_LABELS: dict[str, str] = {
    "A0": "Cached Reuse",
    "A1": "Quick Review",
    "A2": "Standard Review",
    "A3": "Deep AI Review",
    "auto": "Automatic Review",
}

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


class ManualReviewRequest(BaseModel):
    """Validated payload to trigger a bounded PR review from the dashboard."""

    model_config = ConfigDict(extra="forbid")

    repo: str = Field(min_length=3, max_length=200)
    pr_number: int = Field(ge=1, le=1_000_000)
    depth: str = Field(default="auto", min_length=2, max_length=16)


class GitHubTokenRequest(BaseModel):
    """Validated payload storing an interactive GitHub credential in memory."""

    model_config = ConfigDict(extra="forbid")

    token: SecretStr = Field(min_length=4, max_length=512)


class PublishGitHubReviewRequest(BaseModel):
    """Validated payload to publish a stored review run back to GitHub."""

    model_config = ConfigDict(extra="forbid")

    event: Literal["COMMENT", "APPROVE", "REQUEST_CHANGES"] = "COMMENT"
    dry_run: bool = False


class SubmitRebuttalRequest(BaseModel):
    """Validated developer rebuttal payload for Phase 3 RID extraction."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=3, max_length=128)
    finding_fingerprint: str = Field(min_length=4, max_length=256)
    rebuttal_text: str = Field(min_length=4, max_length=2000)
    author: str = Field(default="developer", min_length=1, max_length=128)
    source_lines: list[str] | None = None


class InvariantDecisionRequest(BaseModel):
    """Explicit developer approval or rejection decision for a distilled invariant."""

    model_config = ConfigDict(extra="forbid")

    reviewer: str = Field(default="developer", min_length=1, max_length=128)
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


def _friendly_depth(arm: str | None) -> str:
    if not arm:
        return "Standard"
    return _DEPTH_LABELS.get(arm, arm)


def _normalize_context_lines(raw_context: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_context, list):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_context[:15]:
        if not isinstance(entry, dict):
            continue
        raw_ln = entry.get("line")
        if not isinstance(raw_ln, int) or isinstance(raw_ln, bool) or raw_ln < 1:
            continue
        out.append(
            {
                "line": raw_ln,
                "code": redact_secret_text(str(entry.get("code") or "")),
                "highlight": bool(entry.get("highlight", False)),
            }
        )
    return out


def _match_related_invariant(
    *,
    rule_id: str,
    file_path: str,
    invariants: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> dict[str, str] | None:
    rule_lc = rule_id.strip().lower()
    norm_file = file_path.replace("\\", "/").lstrip("./").lower()
    for inv in invariants:
        if not isinstance(inv, dict):
            continue
        raw_scope = inv.get("scope")
        scope: dict[str, Any] = raw_scope if isinstance(raw_scope, dict) else {}
        rule_ids = [str(r).strip().lower() for r in (scope.get("rule_ids") or []) if str(r).strip()]
        if rule_ids and rule_lc not in rule_ids:
            continue
        path_patterns = [
            str(p).strip().lower() for p in (scope.get("path_patterns") or []) if str(p).strip()
        ]
        if (
            path_patterns
            and norm_file
            and not any(norm_file.startswith(pat.rstrip("*")) for pat in path_patterns)
        ):
            continue
        inv_id = str(inv.get("invariant_id") or "").strip()
        summary = redact_secret_text(
            str(inv.get("extracted_rule") or inv.get("title") or "")
        ).strip()
        if inv_id or summary:
            return {
                "invariant_id": inv_id,
                "rule_summary": summary,
                "status": str(inv.get("status") or "pending_approval"),
            }
    return None


def enrich_finding(
    raw: dict[str, Any],
    run_meta: dict[str, Any] | None = None,
    *,
    related_invariants: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    """Attach structured developer-friendly guidance while preserving verified raw metadata."""
    rule_id = str(raw.get("rule_id") or "")
    severity = str(raw.get("severity") or "LOW").upper()
    category = str(raw.get("category") or "security")
    raw_msg = redact_secret_text(str(raw.get("message") or ""))
    raw_fix = redact_secret_text(str(raw.get("suggested_fix") or ""))
    guided = describe_finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        raw_message=raw_msg,
        raw_suggested_fix=raw_fix,
    )

    file_path = str(raw.get("file") or "")
    line_start = int(raw.get("line_start") or 0)
    line_end = int(raw.get("line_end") or line_start or 0)
    raw_conf = raw.get("confidence")
    confidence: float | None = (
        round(float(raw_conf), 4)
        if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool)
        else None
    )
    run_summary = (run_meta or {}).get("summary") or {}
    repo_val = str((run_meta or {}).get("repo") or "") or None
    head_sha = str((run_meta or {}).get("head_sha") or "") or None
    raw_stage = str(raw.get("stage") or run_summary.get("arm") or "static").strip()
    cwe_val = str(raw.get("cwe")).strip() if raw.get("cwe") else None

    out: dict[str, Any] = {
        "id": str(raw.get("fingerprint") or f"{rule_id}:{file_path}:{line_start}"),
        "title": guided["title"],
        "severity": severity,
        "classification": guided["classification"],
        "domain": guided["domain"],
        "domain_label": guided["domain_label"],
        "category": category,
        "category_label": guided["category_label"],
        "file": file_path,
        "line_start": line_start,
        "line_end": line_end,
        "explanation": guided["explanation"],
        "problem_description": guided["problem_description"],
        "why_it_matters": guided["why_it_matters"],
        "technical_impact": guided["technical_impact"],
        "suggested_correction": guided["recommendation"],
        "evidence": redact_secret_text(str(raw.get("evidence") or "")),
        "context_lines": _normalize_context_lines(raw.get("context_lines")),
        "github_url": build_github_file_url(repo_val, head_sha, file_path, line_start, line_end),
        "stage": raw_stage,
        "validation_status": str(raw.get("validation_status") or "validated"),
        "related_invariant": _match_related_invariant(
            rule_id=rule_id, file_path=file_path, invariants=related_invariants
        ),
        "technical": {
            "rule_id": rule_id,
            "raw_message": raw_msg,
            "source": str(raw.get("source") or "scanner"),
            "stage": raw_stage,
            "validation_status": str(raw.get("validation_status") or "validated"),
            "confidence": confidence,
            "cwe": cwe_val,
            "fingerprint": raw.get("fingerprint"),
        },
    }
    if run_meta is not None:
        out["run_id"] = str(run_meta.get("run_id") or "")
        out["repo"] = str(run_meta.get("repo") or "")
        out["pr_number"] = int(run_meta.get("pr_number") or 0)
        out["reviewed_at"] = run_meta.get("started_at")
    return out


def _friendly_partial_reason(raw_reason: str) -> str:
    low = raw_reason.lower()
    if "bandit_file_parse_errors" in low or "radon_file_parse_error" in low:
        return (
            "One or more Python files had syntax errors, limiting automated complexity "
            "and security parsing."
        )
    if "ram_insufficient" in low or "admission" in low:
        return (
            "Some AI review checks were skipped because available system memory "
            "was below safety limits."
        )
    if "queue limit" in low:
        return "Some units waited behind queue limits during analysis."
    if "deadline" in low or "timeout" in low:
        return "Part of the review stopped when the stage time limit was reached."
    if "truncated" in low or "length" in low:
        return "One AI model response exceeded output length limits and was omitted for accuracy."
    if "unreachable" in low or "unavailable" in low:
        return "The local AI engine was unavailable; deterministic security scans still completed."
    return "One or more optional analysis checks completed with reduced coverage."


def _user_status_summary(
    status_str: str, findings_count: int, sev_counts: dict[str, int]
) -> dict[str, str]:
    up = status_str.upper()
    high_or_crit = int(sev_counts.get("CRITICAL", 0)) + int(sev_counts.get("HIGH", 0))
    if up == "FAILED":
        return {
            "label": "Failed",
            "headline": "Review could not be completed",
            "tone": "danger",
        }
    if up == "PARTIAL":
        return {
            "label": "Partial",
            "headline": "Review completed with some analysis limitations",
            "tone": "warning",
        }
    if high_or_crit > 0 or findings_count > 0:
        return {
            "label": "Completed",
            "headline": "Potential issues require attention",
            "tone": "success",
        }
    return {
        "label": "Completed",
        "headline": "No major security issues detected",
        "tone": "success",
    }


async def _resolve_rebuttal_source_lines(
    *,
    request: Request,
    store: SQLiteStore,
    run: dict[str, Any],
    finding: Finding,
    explicit_lines: list[str] | None,
) -> list[str] | None:
    if explicit_lines:
        return explicit_lines
    repo_slug = str(run.get("repo") or "")
    pr_number = int(run.get("pr_number") or 0)
    summary = run.get("summary") or {}
    sources_map = summary.get("file_sources_preview")
    norm_path = finding.file.replace("\\", "/").lstrip("./")
    if isinstance(sources_map, dict) and (norm_path in sources_map or finding.file in sources_map):
        stored = load_file_lines_from_run(
            store,
            repo=repo_slug,
            pr_number=pr_number,
            file_path=finding.file,
            run_id=str(run.get("run_id") or ""),
        )
        if stored:
            return stored

    head_sha = str(run.get("head_sha") or "").strip()
    service: WebhookReviewService | None = getattr(request.app.state, "webhook_service", None)
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if (
        service is not None
        and "/" in repo_slug
        and not repo_slug.startswith("local/")
        and head_sha
        and head_sha not in {"manual-latest", "working-tree"}
        and service.has_session_github_auth(session_id)
    ):
        owner, repo_name = repo_slug.split("/", 1)
        try:
            async with service.build_session_github_client(session_id) as client:
                raw_bytes = await client.get_file_content(
                    owner,
                    repo_name,
                    norm_path,
                    head_sha,
                    deadline=Deadline.start(6.0),
                )
            if raw_bytes is not None:
                return (
                    raw_bytes.decode("utf-8-sig", errors="replace")
                    .replace("\r\n", "\n")
                    .split("\n")
                )
        except (GitHubAPIError, ConfigError, DeadlineExceededError, OSError):
            pass

    return load_file_lines_from_run(
        store,
        repo=repo_slug,
        pr_number=pr_number,
        file_path=finding.file,
        run_id=str(run.get("run_id") or ""),
    )


def _summarize_run(run: dict[str, Any]) -> dict[str, Any]:
    summary = run.get("summary") or {}
    findings_raw = summary.get("findings_preview") or []
    sev_counts = dict(summary.get("severity_counts") or {})
    if not sev_counts and findings_raw:
        sev_counts = dict(Counter(str(f.get("severity") or "LOW").upper() for f in findings_raw))

    started = float(run.get("started_at") or 0.0)
    finished = run.get("finished_at")
    timings = dict(summary.get("timings") or {})
    duration_sec = (
        round(max(0.0, float(finished) - started), 2)
        if finished is not None and started > 0
        else round(float(timings.get("total_review_sec") or 0.0), 2)
    )
    findings_cnt = int(summary.get("findings") or len(findings_raw))
    status_info = _user_status_summary(str(run.get("status") or ""), findings_cnt, sev_counts)
    raw_partials = [redact_secret_text(str(p)) for p in (summary.get("partial_reasons") or [])]
    friendly_limitations = list(dict.fromkeys(_friendly_partial_reason(r) for r in raw_partials))

    return {
        "run_id": str(run["run_id"]),
        "repo": str(run["repo"]),
        "pr_number": int(run["pr_number"]),
        "head_sha": str(run.get("head_sha") or ""),
        "branch_display": str(run.get("head_sha") or "")[:8] or "main",
        "status": str(run.get("status") or "UNKNOWN"),
        "friendly_status": status_info["label"],
        "headline": status_info["headline"],
        "tone": status_info["tone"],
        "depth_code": str(summary.get("arm") or ""),
        "depth_label": _friendly_depth(str(summary.get("arm") or "")),
        "findings_count": findings_cnt,
        "critical_count": int(sev_counts.get("CRITICAL", 0)),
        "high_count": int(sev_counts.get("HIGH", 0)),
        "severity_counts": sev_counts,
        "escalated_to_human": bool(summary.get("escalated_to_human", False)),
        "started_at": started,
        "finished_at": finished,
        "duration_sec": duration_sec,
        "limitations": friendly_limitations,
        "category_selection": summary.get("category_selection"),
    }


def _build_overview_payload(
    store: SQLiteStore,
    service: WebhookReviewService,
    *,
    session_id: str | None = None,
) -> dict[str, Any]:
    runs = store.list_runs(limit=100)
    counts = store.count_runs_by_status()
    sev_totals: Counter[str] = Counter()
    cat_totals: Counter[str] = Counter()
    by_day: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"date": "", "reviews": 0, "issues": 0, "critical_high": 0}
    )

    total_issues = 0
    for run in runs:
        summary = run.get("summary") or {}
        run_findings = summary.get("findings_preview") or []
        f_count = int(summary.get("findings") or len(run_findings))
        total_issues += f_count

        sev_map = summary.get("severity_counts") or {}
        if isinstance(sev_map, dict) and sev_map:
            for k, v in sev_map.items():
                sev_totals[str(k).upper()] += int(v)
        else:
            for item in run_findings:
                sev_totals[str(item.get("severity") or "LOW").upper()] += 1

        for item in run_findings:
            cat_totals[str(item.get("category") or "security")] += 1

        ts = float(run.get("started_at") or 0.0)
        day = dt.datetime.fromtimestamp(ts, tz=dt.UTC).strftime("%Y-%m-%d") if ts > 0 else "Unknown"
        bucket = by_day[day]
        bucket["date"] = day
        bucket["reviews"] += 1
        bucket["issues"] += f_count
        crit_hi = sum(
            int(sev_map.get(s, 0)) if isinstance(sev_map, dict) else 0 for s in ("CRITICAL", "HIGH")
        )
        if not sev_map:
            crit_hi = sum(
                1
                for item in run_findings
                if str(item.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
            )
        bucket["critical_high"] += crit_hi

    total_prs = len({(str(r["repo"]), int(r["pr_number"])) for r in runs})
    active_cnt = int(service.status_snapshot().get("active_reviews", 0))
    timeline = [by_day[k] for k in sorted(by_day.keys())]
    sev_dist = [
        {"key": "CRITICAL", "name": "Critical", "value": int(sev_totals.get("CRITICAL", 0))},
        {"key": "HIGH", "name": "High", "value": int(sev_totals.get("HIGH", 0))},
        {"key": "MEDIUM", "name": "Medium", "value": int(sev_totals.get("MEDIUM", 0))},
        {"key": "LOW", "name": "Low", "value": int(sev_totals.get("LOW", 0))},
        {"key": "INFO", "name": "Info", "value": int(sev_totals.get("INFO", 0))},
    ]
    categories = [
        {"category": cat, "label": _friendly_category(cat), "count": cnt}
        for cat, cnt in cat_totals.most_common(8)
    ]

    return {
        "db_available": True,
        "error": None,
        "stats": {
            "total_prs_reviewed": total_prs,
            "total_runs": len(runs),
            "security_issues_detected": total_issues,
            "critical_issues": int(sev_totals.get("CRITICAL", 0)),
            "reviews_completed": int(counts.get("COMPLETE", 0)),
            "partial_reviews": int(counts.get("PARTIAL", 0)),
            "failed_reviews": int(counts.get("FAILED", 0)),
            "in_progress_reviews": active_cnt,
        },
        "severity_distribution": sev_dist,
        "finding_categories": categories,
        "reviews_over_time": timeline,
        "recent_runs": [_summarize_run(r) for r in runs[:8]],
        "queue_status": service.status_snapshot(session_id=session_id),
    }


def _collect_in_progress_items(
    service: WebhookReviewService, deliveries: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for job in service.list_manual_jobs(limit=20):
        if job.get("status") in {"queued", "running"}:
            items.append(
                {
                    "run_id": str(job.get("run_id") or job["job_id"]),
                    "repo": str(job["repo"]),
                    "pr_number": int(job["pr_number"]),
                    "head_sha": "",
                    "branch_display": "pending",
                    "status": "IN_PROGRESS",
                    "friendly_status": "In Progress",
                    "headline": str(job.get("step") or "Analysis in progress"),
                    "tone": "info",
                    "depth_code": str(job.get("depth") or "auto"),
                    "depth_label": _friendly_depth(str(job.get("depth") or "auto")),
                    "findings_count": 0,
                    "critical_count": 0,
                    "high_count": 0,
                    "severity_counts": {},
                    "escalated_to_human": False,
                    "started_at": float(job.get("created_at") or 0.0),
                    "finished_at": None,
                    "duration_sec": 0.0,
                    "limitations": [],
                }
            )
    for d in deliveries:
        if d.get("status") in {"queued", "running"}:
            sha = str(d.get("head_sha") or "")
            items.append(
                {
                    "run_id": str(d.get("run_id") or d["delivery_id"]),
                    "repo": str(d["repo"]),
                    "pr_number": int(d["pr_number"]),
                    "head_sha": sha,
                    "branch_display": sha[:8] or "pending",
                    "status": "IN_PROGRESS",
                    "friendly_status": "In Progress",
                    "headline": "Webhook review currently running",
                    "tone": "info",
                    "depth_code": "auto",
                    "depth_label": "Automatic Review",
                    "findings_count": 0,
                    "critical_count": 0,
                    "high_count": 0,
                    "severity_counts": {},
                    "escalated_to_human": False,
                    "started_at": float(d.get("received_at") or 0.0),
                    "finished_at": None,
                    "duration_sec": 0.0,
                    "limitations": [],
                }
            )
    return items


async def _probe_ai_status(provider: LLMProvider | None, settings: Settings) -> dict[str, Any]:
    owns_provider = provider is None
    active = provider or OllamaProvider(settings=settings.llm, timeouts=settings.timeouts)
    try:
        health = await active.health_check(model=settings.llm.model)
        if health.reachable and health.model_installed:
            return {
                "status": "Operational",
                "tone": "success",
                "label": "Connected",
                "selected_model": health.configured_model,
                "resident_models": list(health.resident_models),
                "installed_models": list(health.installed_models),
                "gpu_active": bool(health.gpu_active),
                "detail": f"AI engine is connected with {health.configured_model} ready.",
            }
        if health.reachable:
            return {
                "status": "Attention Required",
                "tone": "warning",
                "label": "Model Missing",
                "selected_model": health.configured_model,
                "resident_models": list(health.resident_models),
                "installed_models": list(health.installed_models),
                "gpu_active": bool(health.gpu_active),
                "detail": (
                    f"Ollama is running, but {health.configured_model} is not installed locally."
                ),
            }
        return {
            "status": "Unavailable",
            "tone": "danger",
            "label": "Disconnected",
            "selected_model": settings.llm.model,
            "resident_models": [],
            "installed_models": [],
            "gpu_active": False,
            "detail": (
                "Local AI engine is not reachable; deterministic static checks remain active."
            ),
        }
    except (LLMError, ConfigError, DeadlineExceededError, OSError):
        return {
            "status": "Unavailable",
            "tone": "danger",
            "label": "Disconnected",
            "selected_model": settings.llm.model,
            "resident_models": [],
            "installed_models": [],
            "gpu_active": False,
            "detail": "Local AI engine check did not complete.",
        }
    finally:
        if owns_provider:
            await active.aclose()


def _build_runs_payload(
    store: SQLiteStore,
    service: WebhookReviewService,
    *,
    status_filter: str,
    q: str,
    limit: int,
) -> dict[str, Any]:
    query_lc = q.strip().lower()
    target_status = status_filter.strip().lower()
    try:
        raw_runs = store.list_runs(limit=limit)
        deliveries = store.list_webhook_deliveries(limit=30)
        db_err = None
    except (sqlite3.Error, OSError, RuntimeError):
        raw_runs = []
        deliveries = []
        db_err = "Unable to load review history from the local database."

    combined = _collect_in_progress_items(service, deliveries) + [
        _summarize_run(r) for r in raw_runs
    ]
    if query_lc:
        combined = [
            it
            for it in combined
            if query_lc in it["repo"].lower() or query_lc in f"#{it['pr_number']}"
        ]
    if target_status != "all":
        mapping = {
            "completed": {"COMPLETE"},
            "complete": {"COMPLETE"},
            "partial": {"PARTIAL"},
            "failed": {"FAILED"},
            "in_progress": {"IN_PROGRESS"},
        }
        allowed = mapping.get(target_status, {target_status.upper()})
        combined = [it for it in combined if it["status"].upper() in allowed]
    return {"items": combined, "active_jobs": service.list_manual_jobs(limit=10), "error": db_err}


def _build_findings_payload(
    store: SQLiteStore,
    *,
    severity: str,
    category: str,
    domain: str = "all",
    q: str,
    limit: int,
) -> dict[str, Any]:
    try:
        runs = store.list_runs(limit=60)
        db_err = None
    except (sqlite3.Error, OSError, RuntimeError):
        runs = []
        db_err = "Unable to load security findings from the database."

    inv_cache: dict[str, list[dict[str, Any]]] = {}
    all_findings: list[dict[str, Any]] = []
    cats_seen: Counter[str] = Counter()
    domains_seen: Counter[str] = Counter()
    for run in runs:
        summary = run.get("summary") or {}
        repo_slug = str(run.get("repo") or "")
        if repo_slug not in inv_cache:
            try:
                inv_cache[repo_slug] = store.list_project_invariants(repo=repo_slug, limit=50)
            except (sqlite3.Error, OSError, RuntimeError, AttributeError):
                inv_cache[repo_slug] = []
        repo_invs = inv_cache[repo_slug]
        for raw in summary.get("findings_preview") or []:
            enriched = enrich_finding(raw, run, related_invariants=repo_invs)
            cats_seen[enriched["category"]] += 1
            domains_seen[enriched["domain"]] += 1
            all_findings.append(enriched)

    sev_filter = severity.strip().upper()
    cat_filter = category.strip().lower()
    dom_filter = domain.strip().lower()
    q_lc = q.strip().lower()
    filtered = all_findings
    if sev_filter and sev_filter != "ALL":
        filtered = [f for f in filtered if f["severity"] == sev_filter]
    if cat_filter and cat_filter != "all":
        filtered = [f for f in filtered if f["category"].lower() == cat_filter]
    if dom_filter and dom_filter != "all":
        filtered = [f for f in filtered if f["domain"].lower() == dom_filter]
    if q_lc:
        filtered = [
            f
            for f in filtered
            if q_lc in f["title"].lower()
            or q_lc in f["file"].lower()
            or q_lc in f.get("repo", "").lower()
            or q_lc in f["explanation"].lower()
            or q_lc in f["technical"]["rule_id"].lower()
        ]
    return {
        "items": filtered[:limit],
        "total": len(filtered),
        "categories": [
            {"value": c, "label": _friendly_category(c), "count": n}
            for c, n in cats_seen.most_common()
        ],
        "domains": {
            "security": domains_seen.get("security", 0),
            "correctness": domains_seen.get("correctness", 0),
            "code_quality": domains_seen.get("code_quality", 0),
        },
        "error": db_err,
    }


def _build_publish_status_from_run(
    run: dict[str, Any],
    *,
    published_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    summary = run.get("summary") or {}
    repo_slug = str(run.get("repo") or "")
    pr_number = int(run.get("pr_number") or 0)
    pr_url = (
        f"https://github.com/{repo_slug}/pull/{pr_number}"
        if "/" in repo_slug and pr_number > 0
        else None
    )
    reviewed_head_sha = str(run.get("head_sha") or "")
    last_pub = summary.get("last_publish")
    last_pub_dict = last_pub if isinstance(last_pub, dict) else {}

    published_events: list[str] = []
    for row in published_rows or ():
        st_val = str(row.get("status") or "")
        if st_val.startswith("review:"):
            ev = st_val.split(":", 1)[1]
            if ev and ev not in published_events:
                published_events.append(ev)

    err_detail_raw = last_pub_dict.get("error_detail")
    return {
        "pr_url": pr_url,
        "reviewed_head_sha": reviewed_head_sha,
        "published_inline": int(
            last_pub_dict.get("published_inline", summary.get("published_inline") or 0)
        ),
        "failed_inline": int(last_pub_dict.get("failed_inline", summary.get("failed_inline") or 0)),
        "skipped_duplicate": int(last_pub_dict.get("skipped_duplicate", 0)),
        "summary_only_count": int(
            last_pub_dict.get("summary_only_count", summary.get("summary_only_count") or 0)
        ),
        "summary_action": str(
            last_pub_dict.get("summary_action") or summary.get("summary_action") or "none"
        ),
        "review_event": str(
            last_pub_dict.get("review_event") or summary.get("review_event") or "COMMENT"
        ),
        "review_action": str(
            last_pub_dict.get("review_action") or summary.get("review_action") or "none"
        ),
        "review_id": last_pub_dict.get("review_id", summary.get("review_id")),
        "review_url": last_pub_dict.get("review_url") or summary.get("review_url") or pr_url,
        "published_at": last_pub_dict.get("published_at"),
        "dry_run": bool(last_pub_dict.get("dry_run", False)),
        "error_code": last_pub_dict.get("error_code"),
        "error_detail": redact_secret_text(str(err_detail_raw)) if err_detail_raw else None,
        "published_review_events": published_events,
    }


def _map_github_file_status(raw_status: str) -> FileChangeStatus:
    norm = raw_status.strip().lower()
    if norm in {"removed", "deleted"}:
        return FileChangeStatus.DELETED
    if norm == "added":
        return FileChangeStatus.ADDED
    if norm == "renamed":
        return FileChangeStatus.RENAMED
    if norm == "binary":
        return FileChangeStatus.BINARY
    if norm == "generated":
        return FileChangeStatus.GENERATED
    return FileChangeStatus.MODIFIED


def _extract_pr_identity(
    run: dict[str, Any],
    pr_number: int,
    live_pr: dict[str, Any] | None,
) -> tuple[str, str, str, str]:
    head_sha = str(run.get("head_sha") or "").strip()
    base_sha = "0000000"
    title = f"PR #{pr_number}"
    author = "unknown"
    if isinstance(live_pr, dict):
        head_obj = live_pr.get("head") if isinstance(live_pr.get("head"), dict) else {}
        base_obj = live_pr.get("base") if isinstance(live_pr.get("base"), dict) else {}
        user_obj = live_pr.get("user") if isinstance(live_pr.get("user"), dict) else {}
        head_sha = str((head_obj or {}).get("sha") or "").strip() or head_sha
        base_sha = str((base_obj or {}).get("sha") or "").strip() or base_sha
        title = redact_secret_text(str(live_pr.get("title") or "").strip()) or title
        author = str((user_obj or {}).get("login") or "").strip() or author
    return head_sha or "0000000", base_sha, title, author


def _build_files_from_live_pr(
    live_files: list[dict[str, Any]],
) -> tuple[list[ChangedFile], list[ParsedFileDiff]]:
    changed_files: list[ChangedFile] = []
    diff_files: list[ParsedFileDiff] = []
    for item in live_files:
        if not isinstance(item, dict):
            continue
        path = str(item.get("filename") or "").strip()
        if not path:
            continue
        fc_status = _map_github_file_status(str(item.get("status") or "modified"))
        prev_path = str(item.get("previous_filename") or "").strip() or None
        patch_text = str(item.get("patch") or "")
        is_binary = not patch_text and fc_status != FileChangeStatus.DELETED
        added_lines: tuple[int, ...] = ()
        if patch_text:
            ps = summarize_file_patch(patch_text)
            added_lines = ps.added_lines
            diff_files.append(
                ParsedFileDiff(
                    path=path,
                    previous_path=prev_path,
                    status=fc_status,
                    hunks=ps.hunks,
                    added_lines=ps.added_lines,
                    deleted_lines=ps.deleted_lines,
                    is_binary=is_binary,
                    patch_text=patch_text,
                )
            )
        changed_files.append(
            ChangedFile(
                path=path,
                previous_path=prev_path,
                status=fc_status,
                added_lines=added_lines,
            )
        )
    return changed_files, diff_files


def _build_files_from_summary(summary: dict[str, Any]) -> list[ChangedFile]:
    changed_files: list[ChangedFile] = []
    for fr in summary.get("files_reviewed") or ():
        if not isinstance(fr, dict):
            continue
        path = str(fr.get("path") or "").strip()
        if not path:
            continue
        changed_files.append(
            ChangedFile(
                path=path,
                status=_map_github_file_status(str(fr.get("status") or "modified")),
                language=str(fr.get("language") or "unknown"),
                skip_reason=str(fr.get("skip_reason") or "") or None,
            )
        )
    return changed_files


def _reconstruct_finding(
    idx: int,
    raw_f: dict[str, Any],
    fallback_source: FindingSource,
) -> Finding | None:
    file_path = str(raw_f.get("file") or "").strip()
    if not file_path:
        return None
    line_start = max(1, int(raw_f.get("line_start") or 1))
    line_end = max(line_start, int(raw_f.get("line_end") or line_start))
    try:
        sev = Severity(str(raw_f.get("severity") or "LOW").upper())
    except ValueError:
        sev = Severity.LOW
    try:
        src = FindingSource(str(raw_f.get("source") or "").lower())
    except ValueError:
        src = fallback_source
    raw_conf = raw_f.get("confidence")
    conf = min(1.0, max(0.0, float(raw_conf) if isinstance(raw_conf, (int, float)) else 0.7))
    rule_id = str(raw_f.get("rule_id") or "FINDING")
    message = redact_secret_text(str(raw_f.get("message") or "Detected issue.")).strip()
    evidence = redact_secret_text(str(raw_f.get("evidence") or "")).strip()
    suggested_fix = redact_secret_text(str(raw_f.get("suggested_fix") or "")).strip()
    return Finding(
        fingerprint=str(raw_f.get("fingerprint") or f"{rule_id}:{file_path}:{line_start}:{idx}"),
        source=src,
        rule_id=rule_id,
        category=str(raw_f.get("category") or "code_quality"),
        severity=sev,
        confidence=conf,
        file=file_path,
        line_start=line_start,
        line_end=line_end,
        cwe=str(raw_f.get("cwe")) if raw_f.get("cwe") else None,
        evidence=evidence or f"{file_path}:{line_start}",
        message=message or "Potential issue detected.",
        suggested_fix=suggested_fix or "Review and remediate the affected lines.",
        trace=FindingTrace(stage="dashboard_publish"),
    )


def _reconstruct_review_result_from_run(
    run: dict[str, Any],
    *,
    live_pr: dict[str, Any] | None = None,
    live_files: list[dict[str, Any]] | None = None,
) -> tuple[ReviewResult, list[ParsedFileDiff]]:
    repo_slug = str(run.get("repo") or "")
    owner, repo_name = repo_slug.split("/", 1)
    pr_number = int(run.get("pr_number") or 0)
    summary = run.get("summary") or {}

    head_sha, base_sha, title, author = _extract_pr_identity(run, pr_number, live_pr)
    if live_files is not None:
        changed_files, diff_files = _build_files_from_live_pr(live_files)
    else:
        changed_files = _build_files_from_summary(summary)
        diff_files = []

    fallback_source = next(iter(FindingSource))
    findings_out: list[Finding] = []
    for idx, raw_f in enumerate(summary.get("findings_preview") or ()):
        if isinstance(raw_f, dict):
            parsed = _reconstruct_finding(idx, raw_f, fallback_source)
            if parsed is not None:
                findings_out.append(parsed)

    try:
        review_status = ReviewStatus(str(run.get("status") or "COMPLETE").upper())
    except ValueError:
        review_status = ReviewStatus.COMPLETE

    return (
        ReviewResult(
            run_id=str(run["run_id"]),
            pr=PRContext(
                owner=owner,
                repo=repo_name,
                pr_number=pr_number,
                head_sha=head_sha,
                base_sha=base_sha,
                title=title,
                author=author,
                files=tuple(changed_files),
            ),
            status=review_status,
            partial_reasons=tuple(
                redact_secret_text(str(r)) for r in (summary.get("partial_reasons") or ())
            ),
            findings=tuple(findings_out),
            timings={
                str(k): float(v)
                for k, v in (summary.get("timings") or {}).items()
                if isinstance(v, (int, float))
            },
            escalated_to_human=bool(summary.get("escalated_to_human", False)),
            escalation_reasons=tuple(
                redact_secret_text(str(r)) for r in (summary.get("escalation_reasons") or ())
            ),
            category_selection=summary.get("category_selection"),
        ),
        diff_files,
    )


def _build_run_detail_payload(store: SQLiteStore, run_id: str) -> tuple[int, dict[str, Any]]:
    try:
        run = store.get_run(run_id)
        decisions = store.list_decisions(run_id=run_id, limit=200) if run else []
        metrics = store.list_metrics(run_id=run_id, limit=50) if run else []
        published_rows = (
            store.list_published_findings(repo=str(run["repo"]), pr_number=int(run["pr_number"]))
            if run
            else []
        )
        invariants = store.list_project_invariants(repo=str(run["repo"]), limit=50) if run else []
    except (sqlite3.Error, OSError, RuntimeError):
        return status.HTTP_503_SERVICE_UNAVAILABLE, {"detail": "Database is currently unavailable."}
    if run is None:
        return status.HTTP_404_NOT_FOUND, {"detail": "Review run not found."}

    summary = run.get("summary") or {}
    raw_findings = summary.get("findings_preview") or []
    return status.HTTP_200_OK, {
        "review": _summarize_run(run),
        "findings": [enrich_finding(f, run, related_invariants=invariants) for f in raw_findings],
        "files_reviewed": list(summary.get("files_reviewed") or []),
        "category_selection": summary.get("category_selection"),
        "publish_status": _build_publish_status_from_run(run, published_rows=published_rows),
        "escalation": {
            "escalated": bool(summary.get("escalated_to_human", False)),
            "attempted": bool(summary.get("escalation_attempted", False)),
            "succeeded": bool(summary.get("escalation_succeeded", False)),
            "reasons": [
                redact_secret_text(str(r)) for r in (summary.get("escalation_reasons") or [])
            ],
            "errors": [
                redact_secret_text(str(e)) for e in (summary.get("escalation_errors") or [])
            ],
        },
        "technical": {
            "partial_reasons": [
                redact_secret_text(str(r)) for r in (summary.get("partial_reasons") or [])
            ],
            "arm_distribution": dict(summary.get("arm_distribution") or {}),
            "timings": dict(summary.get("timings") or {}),
            "decisions": [
                {
                    "unit_id": str(d.get("unit_id") or ""),
                    "chosen_arm": str((d.get("decision") or {}).get("chosen_arm") or ""),
                    "voi": (d.get("decision") or {}).get("voi"),
                    "estimated_cost_sec": (d.get("decision") or {}).get("estimated_cost_sec"),
                    "hard_rule_hits": list((d.get("decision") or {}).get("hard_rule_hits") or []),
                    "rationale": redact_secret_text(
                        str((d.get("decision") or {}).get("rationale") or "")
                    ),
                }
                for d in decisions
            ],
            "metrics": [
                {"name": str(m["metric_name"]), "value": round(float(m["metric_value"]), 4)}
                for m in metrics[:20]
            ],
            "suppressed_by_invariants": int(summary.get("suppressed_by_invariants") or 0),
            "invariant_suppressions": list(summary.get("invariant_suppressions") or ()),
            "invariant_revalidation_failures": list(
                summary.get("invariant_revalidation_failures") or ()
            ),
        },
    }


UI_CSRF_HEADER = "X-ReflexiGuard-UI"
UI_CSRF_VALUE = "1"
_LOOPBACK_BIND_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _trusted_origin_and_host_sets(settings: Settings) -> tuple[frozenset[str], frozenset[str]]:
    """Compute exact trusted Origin URLs and Host values from configured server settings."""
    raw_host = settings.server.host.strip().lower()
    port = settings.server.port
    if raw_host in _LOOPBACK_BIND_HOSTS:
        hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "[::1]")
    else:
        formatted = (
            f"[{raw_host}]" if ":" in raw_host and not raw_host.startswith("[") else raw_host
        )
        hosts = (formatted,)

    origins: set[str] = set()
    trusted_hosts: set[str] = set()
    for host in hosts:
        trusted_hosts.add(f"{host}:{port}")
        origins.add(f"http://{host}:{port}")
        origins.add(f"https://{host}:{port}")
        if port == 80:
            trusted_hosts.add(host)
            origins.add(f"http://{host}")
        elif port == 443:
            trusted_hosts.add(host)
            origins.add(f"https://{host}")
    if os.environ.get("VERCEL") == "1":
        for env_key in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
            vercel_host = os.environ.get(env_key, "").strip().lower()
            if vercel_host and "/" not in vercel_host:
                trusted_hosts.add(vercel_host)
                origins.add(f"https://{vercel_host}")
    return frozenset(origins), frozenset(trusted_hosts)


def _extract_normalized_origin(raw_value: str, *, allow_path: bool) -> str | None:
    cleaned = raw_value.strip()
    if not cleaned or cleaned.lower() == "null" or any(ch.isspace() for ch in cleaned):
        return None
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not allow_path and (parsed.path or parsed.query or parsed.fragment):
        return None
    return f"{scheme}://{parsed.netloc.lower()}"


def _classify_github_error(
    exc: Exception,
    *,
    during_auth: bool = False,
    during_publish: bool = False,
) -> tuple[int, str, str]:
    """Map GitHub client/network exceptions to distinct HTTP status, error_code, and safe text."""
    if isinstance(exc, GitHubRateLimitError) or getattr(exc, "code", "") == "GITHUB_RATE_LIMIT":
        return (
            status.HTTP_429_TOO_MANY_REQUESTS,
            "GITHUB_RATE_LIMIT",
            "GitHub API rate limit exceeded. Wait briefly and retry; "
            "your token was not marked invalid.",
        )
    if isinstance(exc, DeadlineExceededError) or getattr(exc, "code", "") == "GITHUB_TIMEOUT":
        return (
            status.HTTP_504_GATEWAY_TIMEOUT,
            "GITHUB_TIMEOUT",
            "GitHub API request timed out. Check network connectivity and retry.",
        )
    if isinstance(exc, ConfigError):
        return (
            status.HTTP_401_UNAUTHORIZED,
            "SESSION_EXPIRED",
            "Your browser GitHub session is not connected or has expired. Reconnect your token.",
        )
    if isinstance(exc, OSError) or getattr(exc, "code", "") == "GITHUB_TRANSPORT_ERROR":
        return (
            status.HTTP_502_BAD_GATEWAY,
            "NETWORK_UNAVAILABLE",
            "Unable to reach GitHub API right now. Check internet access and retry.",
        )
    if isinstance(exc, GitHubAPIError):
        code_str = getattr(exc, "code", "") or ""
        err_msg = redact_secret_text(str(exc))
        low = err_msg.lower()
        if code_str == "GITHUB_HTTP_401" or "401" in err_msg or "bad credentials" in low:
            msg = (
                "GitHub rejected that token (401 Unauthorized). "
                "Verify it is active and not revoked."
                if during_auth
                else (
                    "Your GitHub session token was rejected by GitHub (401). "
                    "Please reconnect with an active token."
                )
            )
            return status.HTTP_401_UNAUTHORIZED, "INVALID_TOKEN", msg
        if code_str == "GITHUB_FORBIDDEN" or "403" in err_msg:
            if during_publish:
                msg = (
                    "Connected, but GitHub denied permission to post this PR review (403). "
                    "Fine-grained tokens need Pull requests: Read and write; classic tokens "
                    "need repo (or public_repo for public repositories)."
                )
            elif during_auth:
                msg = (
                    "GitHub recognized the token but denied access (403 Forbidden). "
                    "Authorize organization SAML SSO or verify permissions."
                )
            else:
                msg = (
                    "Connected, but GitHub denied repository access (403). For fine-grained "
                    "tokens, select repositories and grant Metadata: Read, Pull requests: Read, "
                    "and Contents: Read."
                )
            return status.HTTP_403_FORBIDDEN, "INSUFFICIENT_PERMISSIONS", msg
        if code_str == "GITHUB_HTTP_404" or "404" in err_msg:
            return (
                status.HTTP_404_NOT_FOUND,
                "NOT_FOUND",
                "GitHub returned 404 Not Found. Verify the repository exists and "
                "your token has write/read access to the pull request.",
            )
        if code_str == "GITHUB_HTTP_422" or "422" in err_msg:
            msg = (
                "GitHub rejected the PR review submission (422 Unprocessable Entity). "
                "Common causes: submitting APPROVE or REQUEST_CHANGES on your own PR, "
                "a locked/closed PR, or a stale commit SHA."
                if during_publish
                else f"GitHub rejected the request (422: {err_msg})."
            )
            return status.HTTP_422_UNPROCESSABLE_CONTENT, "UNPROCESSABLE_REVIEW", msg
        if code_str.startswith("GITHUB_HTTP_5") or "server error" in low:
            return (
                status.HTTP_502_BAD_GATEWAY,
                "GITHUB_UNAVAILABLE",
                "GitHub API is experiencing a temporary server error. Please retry shortly.",
            )
        return (
            status.HTTP_400_BAD_REQUEST,
            code_str or "GITHUB_API_ERROR",
            f"GitHub request failed ({err_msg}).",
        )
    return (
        status.HTTP_502_BAD_GATEWAY,
        "GITHUB_UNAVAILABLE",
        "GitHub API request failed unexpectedly. Please retry.",
    )


def _no_store_json(content: Any, *, status_code: int = status.HTTP_200_OK) -> JSONResponse:
    """Return a JSONResponse marked Cache-Control: no-store for session-sensitive responses."""
    return JSONResponse(
        status_code=status_code,
        content=content,
        headers={"Cache-Control": "no-store"},
    )


def _enforce_dashboard_csrf(request: Request) -> None:
    """Enforce CSRF, Fetch Metadata, Origin, and Host checks on unsafe dashboard routes."""
    if request.method.upper() in _SAFE_METHODS:
        return

    ui_hdr = request.headers.get(UI_CSRF_HEADER.lower())
    if ui_hdr is None or ui_hdr.strip() != UI_CSRF_VALUE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or invalid ReflexiGuard UI CSRF header.",
        )

    sec_fetch_site = request.headers.get("sec-fetch-site")
    if sec_fetch_site is not None:
        normalized_fetch = sec_fetch_site.strip().lower()
        if normalized_fetch not in {"same-origin", "none"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-site dashboard mutations are forbidden.",
            )

    settings: Settings = request.app.state.settings
    trusted_origins, trusted_hosts = _trusted_origin_and_host_sets(settings)

    host_hdr = request.headers.get("host")
    if host_hdr is not None:
        norm_host = host_hdr.strip().lower()
        is_testclient = request.client is not None and request.client.host == "testclient"
        if norm_host not in trusted_hosts and not (is_testclient and norm_host == "testserver"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Untrusted Host header for dashboard mutation.",
            )

    origin_hdr = request.headers.get("origin")
    if origin_hdr is not None:
        origin = _extract_normalized_origin(origin_hdr, allow_path=False)
        if origin is None or origin not in trusted_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or untrusted Origin header for dashboard mutation.",
            )
    else:
        referer_hdr = request.headers.get("referer")
        referer_origin = (
            _extract_normalized_origin(referer_hdr, allow_path=True)
            if referer_hdr is not None
            else None
        )
        if referer_origin is None or referer_origin not in trusted_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing or untrusted Origin header for dashboard mutation.",
            )


def create_dashboard_api_router() -> APIRouter:
    """Build sanitized JSON endpoints for the interactive ReflexiGuard UI."""
    router = APIRouter(
        prefix="/api/dashboard",
        tags=["dashboard-api"],
        dependencies=[Depends(_enforce_dashboard_csrf)],
    )

    @router.get("/overview")
    async def overview(request: Request) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        service: WebhookReviewService = request.app.state.webhook_service
        session_id = request.cookies.get(SESSION_COOKIE_NAME)
        try:
            payload = _build_overview_payload(store, service, session_id=session_id)
        except (sqlite3.Error, OSError, RuntimeError) as exc:
            err = redact_secret_text(f"{type(exc).__name__}: Database temporarily unavailable")
            payload = {
                "db_available": False,
                "error": err,
                "stats": {
                    "total_prs_reviewed": 0,
                    "total_runs": 0,
                    "security_issues_detected": 0,
                    "critical_issues": 0,
                    "reviews_completed": 0,
                    "partial_reviews": 0,
                    "failed_reviews": 0,
                    "in_progress_reviews": 0,
                },
                "severity_distribution": [],
                "finding_categories": [],
                "reviews_over_time": [],
                "recent_runs": [],
                "queue_status": service.status_snapshot(session_id=session_id),
            }
        return JSONResponse(content=payload)

    @router.get("/runs")
    async def list_runs(
        request: Request,
        status_filter: str = Query(default="all", alias="status"),
        q: str = Query(default=""),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        service: WebhookReviewService = request.app.state.webhook_service
        return JSONResponse(
            content=_build_runs_payload(
                store, service, status_filter=status_filter, q=q, limit=limit
            )
        )

    @router.get("/runs/{run_id}")
    async def run_detail(request: Request, run_id: str) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        code, payload = _build_run_detail_payload(store, run_id)
        return JSONResponse(status_code=code, content=payload)

    @router.get("/findings")
    async def list_findings(
        request: Request,
        severity: str = Query(default="all"),
        category: str = Query(default="all"),
        domain: str = Query(default="all"),
        q: str = Query(default=""),
        limit: int = Query(default=150, ge=1, le=500),
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        return JSONResponse(
            content=_build_findings_payload(
                store, severity=severity, category=category, domain=domain, q=q, limit=limit
            )
        )

    @router.get("/status")
    async def system_status(request: Request) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        resources: ResourceManager = request.app.state.resources
        service: WebhookReviewService = request.app.state.webhook_service
        settings: Settings = request.app.state.settings
        provider: LLMProvider | None = getattr(request.app.state, "llm_provider", None)

        sample = resources.sample_once()
        session_id = request.cookies.get(SESSION_COOKIE_NAME)
        snap = service.status_snapshot(session_id=session_id)
        ai_info = await _probe_ai_status(provider, settings)
        loaded_policy = load_policy_artifact(
            settings.policy.params_path,
            cold_start_min_samples=settings.policy.cold_start_min_samples,
        )

        try:
            db_health = store.check_health()
            recent_errors = store.list_recent_errors(limit=15)
            db_status = {
                "status": "Operational",
                "tone": "success",
                "detail": f"Connected ({db_health['runs_count']} reviews stored)",
                "schema_version": db_health["schema_version"],
                "runs_count": db_health["runs_count"],
                "deliveries_count": db_health["deliveries_count"],
            }
        except (sqlite3.Error, OSError, RuntimeError):
            recent_errors = []
            db_status = {
                "status": "Unavailable",
                "tone": "danger",
                "detail": "Local SQLite database check failed.",
                "schema_version": None,
                "runs_count": 0,
                "deliveries_count": 0,
            }

        gh_info = service.github_auth_summary(session_id=session_id)
        gh_ok = bool(gh_info["configured"])
        gh_login = gh_info.get("account_login")
        gh_detail = (
            f"Connected via browser session token (@{gh_login})."
            if gh_info["source"] == "custom" and gh_login
            else (
                "Server-level GitHub credentials are configured for automated reviews; "
                "connect a personal token to browse account repositories."
            )
            if gh_ok
            else (
                "No GitHub token detected; enter a personal access token or configure GITHUB_TOKEN."
            )
        )
        return _no_store_json(
            {
                "components": {
                    "backend": {
                        "name": "Backend API",
                        "status": "Operational",
                        "tone": "success",
                        "detail": "FastAPI service is responding normally.",
                    },
                    "github": {
                        "name": "GitHub Connection",
                        "status": "Operational" if gh_ok else "Attention Required",
                        "tone": "success" if gh_ok else "warning",
                        "detail": gh_detail,
                        "source": gh_info["source"],
                        "account_login": gh_login,
                        "session_connected": bool(gh_info["session_connected"]),
                        "server_auth_configured": bool(gh_info["server_auth_configured"]),
                    },
                    "ollama": {
                        "name": "Local AI Engine (Ollama)",
                        "status": ai_info["status"],
                        "tone": ai_info["tone"],
                        "detail": ai_info["detail"],
                        "label": ai_info["label"],
                    },
                    "model": {
                        "name": "Selected AI Model",
                        "status": ai_info["status"],
                        "tone": ai_info["tone"],
                        "detail": ai_info["selected_model"],
                        "installed_models": ai_info["installed_models"],
                        "resident_models": ai_info["resident_models"],
                    },
                    "database": {"name": "Database", **db_status},
                    "review_engine": {
                        "name": "Review Engine",
                        "status": "Operational" if snap["running"] else "Attention Required",
                        "tone": "success" if snap["running"] else "warning",
                        "detail": (
                            f"{snap['active_reviews']} active reviews, "
                            f"{snap['queue_depth']}/{snap['queue_maxsize']} queued"
                        ),
                    },
                },
                "technical": {
                    "memory_available_gib": round(sample.available_ram_gib, 2),
                    "memory_total_gib": round(sample.total_ram_gib, 2),
                    "cpu_percent": round(sample.cpu_percent, 1),
                    "swap_used_gib": round(sample.swap_used_gib, 2),
                    "queue": snap,
                    "policy": {
                        "status": loaded_policy.artifact.policy_status,
                        "version": loaded_policy.artifact.policy_version,
                        "sample_count": loaded_policy.artifact.sample_count,
                        "min_samples_required": settings.policy.cold_start_min_samples,
                    },
                    "recent_errors": [
                        {
                            "kind": str(e["kind"]),
                            "id": str(e["id"]),
                            "repo": str(e["repo"]),
                            "pr_number": int(e["pr_number"]),
                            "status": str(e["status"]),
                            "detail": redact_secret_text(str(e["detail"])),
                            "timestamp": float(e["timestamp"]),
                        }
                        for e in recent_errors
                    ],
                },
            }
        )

    @router.get("/settings")
    async def safe_settings(request: Request) -> JSONResponse:
        settings: Settings = request.app.state.settings
        service: WebhookReviewService = request.app.state.webhook_service
        session_id = request.cookies.get(SESSION_COOKIE_NAME)
        gh_info = service.github_auth_summary(session_id=session_id)
        return _no_store_json(
            {
                "default_review_depth": settings.llm.default_review_depth,
                "selected_model": settings.llm.model,
                "preview_only_mode": bool(settings.server.webhook_dry_run),
                "github_auth_configured": bool(gh_info["configured"]),
                "github_token_source": gh_info["source"],
                "github_account_login": gh_info["account_login"],
                "github_session_connected": bool(gh_info["session_connected"]),
                "server_auth_configured": bool(gh_info["server_auth_configured"]),
                "server_auth_source": gh_info["server_auth_source"],
                "queue_capacity": settings.server.review_queue_maxsize,
            }
        )

    @router.post("/github/token")
    async def configure_github_token(request: Request, body: GitHubTokenRequest) -> JSONResponse:
        settings: Settings = request.app.state.settings
        service: WebhookReviewService = request.app.state.webhook_service
        raw_token = body.token.get_secret_value().strip()
        if not raw_token:
            return _no_store_json(
                {
                    "detail": "GitHub personal access token cannot be blank.",
                    "error_code": "BLANK_TOKEN",
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        try:
            async with GitHubClient(
                TokenAuth(token=raw_token),
                settings=settings.github,
                timeouts=settings.timeouts,
            ) as client:
                user_obj = await client.request_json(
                    "GET",
                    "/user",
                    deadline=Deadline.start(max(20.0, settings.timeouts.github_http_sec * 1.5)),
                    use_etag=False,
                )
        except (GitHubAPIError, ConfigError, DeadlineExceededError, OSError) as exc:
            code_num, err_code, detail_msg = _classify_github_error(exc, during_auth=True)
            return _no_store_json(
                {"detail": detail_msg, "error_code": err_code},
                status_code=code_num,
            )

        login_name = str(user_obj.get("login") or "").strip() if isinstance(user_obj, dict) else ""
        old_session_id = request.cookies.get(SESSION_COOKIE_NAME)
        new_session_id = service.set_session_github_auth(
            raw_token,
            account_login=login_name or None,
            previous_session_id=old_session_id,
        )
        response = _no_store_json(service.github_auth_summary(new_session_id))
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=new_session_id,
            httponly=True,
            samesite="strict",
            secure=(request.url.scheme.lower() == "https"),
            path=SESSION_COOKIE_PATH,
        )
        return response

    @router.delete("/github/token")
    async def clear_github_token(request: Request) -> JSONResponse:
        service: WebhookReviewService = request.app.state.webhook_service
        session_id = request.cookies.get(SESSION_COOKIE_NAME)
        service.clear_session_github_auth(session_id)
        response = _no_store_json(service.github_auth_summary(None))
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path=SESSION_COOKIE_PATH,
            httponly=True,
            samesite="strict",
            secure=(request.url.scheme.lower() == "https"),
        )
        return response

    @router.get("/github/repos")
    async def list_accessible_repos(request: Request) -> JSONResponse:
        service: WebhookReviewService = request.app.state.webhook_service
        session_id = request.cookies.get(SESSION_COOKIE_NAME)
        if not service.has_session_github_auth(session_id):
            return _no_store_json(
                {
                    "detail": (
                        "Connect a personal GitHub token in this browser session "
                        "before browsing repositories."
                    ),
                    "error_code": "SESSION_EXPIRED",
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        settings: Settings = request.app.state.settings
        try:
            async with service.build_session_github_client(session_id) as client:
                dl = Deadline.start(max(45.0, settings.timeouts.github_http_sec * 3.0))
                user_obj = await client.request_json("GET", "/user", deadline=dl, use_etag=False)
                raw_repos = await client.get_paginated(
                    "/user/repos",
                    params={
                        "per_page": 100,
                        "sort": "updated",
                        "affiliation": "owner,collaborator,organization_member",
                    },
                    deadline=dl,
                    max_pages=5,
                )
        except (GitHubAPIError, ConfigError, DeadlineExceededError, OSError) as exc:
            code_num, err_code, detail_msg = _classify_github_error(exc, during_auth=False)
            return _no_store_json(
                {"detail": detail_msg, "error_code": err_code},
                status_code=code_num,
            )

        account_login = (
            str(user_obj.get("login") or "").strip() if isinstance(user_obj, dict) else ""
        )
        repos_out: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for item in raw_repos:
            if not isinstance(item, dict):
                continue
            full_name = str(item.get("full_name") or "").strip()
            if not full_name or full_name in seen_names:
                continue
            seen_names.add(full_name)
            owner_obj = item.get("owner")
            owner_login = (
                str(owner_obj.get("login") or "").strip() if isinstance(owner_obj, dict) else ""
            ) or full_name.split("/", 1)[0]
            repo_name = str(item.get("name") or "").strip() or full_name.split("/", 1)[-1]
            desc_raw = str(item.get("description") or "").strip()
            lang_raw = str(item.get("language") or "").strip()
            repos_out.append(
                {
                    "full_name": full_name,
                    "name": repo_name,
                    "owner": owner_login,
                    "private": bool(item.get("private", False)),
                    "default_branch": str(item.get("default_branch") or "main"),
                    "description": redact_secret_text(desc_raw) if desc_raw else None,
                    "language": lang_raw or None,
                    "updated_at": str(item.get("updated_at") or ""),
                }
            )
        permission_notice = (
            None
            if repos_out
            else (
                "Authenticated successfully, but 0 accessible repositories were returned. "
                "For fine-grained PATs, select repositories and grant Metadata: Read, "
                "Pull requests: Read, and Contents: Read."
            )
        )
        return _no_store_json(
            {
                "account_login": account_login
                or service.github_auth_summary(session_id).get("account_login"),
                "repos": repos_out,
                "permission_notice": permission_notice,
            }
        )

    @router.get("/github/repos/{owner}/{repo}/pulls")
    async def list_repo_pulls(request: Request, owner: str, repo: str) -> JSONResponse:
        if not (_SAFE_SEGMENT_RE.match(owner) and _SAFE_SEGMENT_RE.match(repo)):
            return _no_store_json(
                {
                    "detail": "Invalid repository owner or name.",
                    "error_code": "INVALID_REPO",
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        service: WebhookReviewService = request.app.state.webhook_service
        session_id = request.cookies.get(SESSION_COOKIE_NAME)
        if not service.has_session_github_auth(session_id):
            return _no_store_json(
                {
                    "detail": (
                        "Connect a personal GitHub token in this browser session "
                        "before browsing pull requests."
                    ),
                    "error_code": "SESSION_EXPIRED",
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        settings: Settings = request.app.state.settings
        try:
            async with service.build_session_github_client(session_id) as client:
                raw_pulls = await client.request_json(
                    "GET",
                    f"/repos/{owner}/{repo}/pulls",
                    params={"state": "open", "per_page": 50},
                    deadline=Deadline.start(max(30.0, settings.timeouts.github_http_sec * 2.0)),
                    use_etag=False,
                )
        except (GitHubAPIError, ConfigError, DeadlineExceededError, OSError) as exc:
            code_num, err_code, detail_msg = _classify_github_error(exc, during_auth=False)
            return _no_store_json(
                {"detail": detail_msg, "error_code": err_code},
                status_code=code_num,
            )

        pulls_out: list[dict[str, Any]] = []
        if isinstance(raw_pulls, list):
            for pr in raw_pulls:
                if not isinstance(pr, dict):
                    continue
                head_obj = pr.get("head")
                base_obj = pr.get("base")
                ref = str(head_obj.get("ref") or "") if isinstance(head_obj, dict) else ""
                base_ref = str(base_obj.get("ref") or "") if isinstance(base_obj, dict) else ""
                pulls_out.append(
                    {
                        "number": int(pr.get("number") or 0),
                        "title": redact_secret_text(str(pr.get("title") or "")),
                        "branch": ref,
                        "base_branch": base_ref,
                        "state": str(pr.get("state") or "open"),
                        "draft": bool(pr.get("draft", False)),
                        "updated_at": str(pr.get("updated_at") or ""),
                    }
                )
        return _no_store_json({"items": [p for p in pulls_out if p["number"] > 0]})

    @router.post("/reviews")
    async def submit_review(request: Request, body: ManualReviewRequest) -> JSONResponse:
        service: WebhookReviewService = request.app.state.webhook_service
        session_id = request.cookies.get(SESSION_COOKIE_NAME)
        code, payload = service.submit_manual_review(
            repo_slug=body.repo,
            pr_number=body.pr_number,
            depth=body.depth,
            session_id=session_id,
        )
        return JSONResponse(status_code=code, content=payload)

    @router.get("/reviews/jobs/{job_id}")
    async def review_job_status(request: Request, job_id: str) -> JSONResponse:
        service: WebhookReviewService = request.app.state.webhook_service
        job = service.get_manual_job(job_id)
        if job is None:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "Review job not found."},
            )
        return JSONResponse(content=job)

    @router.post("/reviews/{run_id}/publish")
    async def publish_review_to_github(
        request: Request,
        run_id: str,
        body: PublishGitHubReviewRequest,
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        settings: Settings = request.app.state.settings
        service: WebhookReviewService = request.app.state.webhook_service
        session_id = request.cookies.get(SESSION_COOKIE_NAME)

        try:
            run = store.get_run(run_id)
        except (sqlite3.Error, OSError, RuntimeError):
            return _no_store_json(
                {"detail": "Database is currently unavailable.", "error_code": "DB_UNAVAILABLE"},
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        if run is None:
            return _no_store_json(
                {"detail": "Review run not found.", "error_code": "RUN_NOT_FOUND"},
                status_code=status.HTTP_404_NOT_FOUND,
            )

        repo_slug = str(run.get("repo") or "")
        pr_number = int(run.get("pr_number") or 0)
        if "/" not in repo_slug or pr_number <= 0:
            return _no_store_json(
                {
                    "detail": "Invalid repository metadata on review run.",
                    "error_code": "INVALID_RUN",
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        owner, repo_name = repo_slug.split("/", 1)
        if not (_SAFE_SEGMENT_RE.match(owner) and _SAFE_SEGMENT_RE.match(repo_name)):
            return _no_store_json(
                {"detail": "Invalid repository owner or name.", "error_code": "INVALID_REPO"},
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        requested_event = ReviewEvent(body.event)
        publish_policy = ReviewPostingPolicy(
            mode="policy_auto",
            allow_auto_approve=True,
            block_on_severities=settings.github.block_on_severities,
            block_on_escalation=settings.github.block_on_escalation,
        )

        if body.dry_run:
            result_obj, diff_files = _reconstruct_review_result_from_run(run)
            publisher = ReviewPublisher(
                client=None,
                store=store,
                dry_run=True,
                escalation_label=settings.github.escalation_label,
                fallback_reviewers=settings.github.codeowners_fallback,
                posting_policy=publish_policy,
            )
            pub_summary: PublishSummary = await publisher.publish(
                result_obj,
                diff_files=diff_files or None,
                review_event=requested_event,
                posting_policy=publish_policy,
                explicit_publish=True,
            )
            pr_url = f"https://github.com/{repo_slug}/pull/{pr_number}"
            return _no_store_json(
                {
                    "dry_run": True,
                    "run_id": run_id,
                    "repo": repo_slug,
                    "pr_number": pr_number,
                    "pr_url": pr_url,
                    "reviewed_head_sha": str(run.get("head_sha") or ""),
                    "published_inline": pub_summary.published_inline,
                    "failed_inline": pub_summary.failed_inline,
                    "skipped_duplicate": pub_summary.skipped_duplicate,
                    "summary_only_count": pub_summary.summary_only_count,
                    "summary_action": pub_summary.summary_action,
                    "review_event": pub_summary.review_event,
                    "review_action": pub_summary.review_action,
                    "review_id": pub_summary.review_id,
                    "review_url": pub_summary.review_url or pr_url,
                    "summary_body": pub_summary.summary_body,
                    "error_code": None,
                    "error_detail": None,
                }
            )

        if not service.has_session_github_auth(session_id):
            return _no_store_json(
                {
                    "detail": (
                        "Connect a personal GitHub token in this browser session "
                        "before posting reviews to GitHub."
                    ),
                    "error_code": "SESSION_EXPIRED",
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        reviewed_head_sha = str(run.get("head_sha") or "").strip()
        try:
            async with service.build_session_github_client(session_id) as client:
                live_pr = await client.get_pull_request(
                    owner,
                    repo_name,
                    pr_number,
                    deadline=Deadline.start(12.0),
                )
                live_head_sha = str(
                    ((live_pr.get("head") or {}) if isinstance(live_pr, dict) else {}).get("sha")
                    or ""
                ).strip()
                if (
                    reviewed_head_sha
                    and reviewed_head_sha != "manual-latest"
                    and live_head_sha
                    and live_head_sha != reviewed_head_sha
                ):
                    return _no_store_json(
                        {
                            "detail": (
                                f"Pull request #{pr_number} now points to commit "
                                f"{live_head_sha[:8]}, which differs from reviewed commit "
                                f"{reviewed_head_sha[:8]}. Re-run the review before publishing "
                                "so inline comments match the current diff."
                            ),
                            "error_code": "STALE_PR_COMMIT",
                            "reviewed_head_sha": reviewed_head_sha,
                            "live_head_sha": live_head_sha,
                        },
                        status_code=status.HTTP_409_CONFLICT,
                    )

                live_files = await client.list_pull_request_files(
                    owner,
                    repo_name,
                    pr_number,
                    deadline=Deadline.start(15.0),
                )
                result_obj, diff_files = _reconstruct_review_result_from_run(
                    run,
                    live_pr=live_pr if isinstance(live_pr, dict) else None,
                    live_files=live_files,
                )
                publisher = ReviewPublisher(
                    client=client,
                    store=store,
                    dry_run=False,
                    escalation_label=settings.github.escalation_label,
                    fallback_reviewers=settings.github.codeowners_fallback,
                    posting_policy=publish_policy,
                )
                pub_summary = await publisher.publish(
                    result_obj,
                    diff_files=diff_files or None,
                    review_event=requested_event,
                    posting_policy=publish_policy,
                    explicit_publish=True,
                    deadline=Deadline.start(30.0),
                )
        except (GitHubAPIError, ConfigError, DeadlineExceededError, OSError) as exc:
            code_num, err_code, detail_msg = _classify_github_error(exc, during_publish=True)
            safe_detail = redact_secret_text(detail_msg)
            try:
                updated_summary = dict(run.get("summary") or {})
                updated_summary["last_publish"] = {
                    "published_inline": 0,
                    "failed_inline": 0,
                    "skipped_duplicate": 0,
                    "summary_only_count": 0,
                    "summary_action": "failed",
                    "review_event": requested_event.value,
                    "review_action": "failed",
                    "review_id": None,
                    "review_url": f"https://github.com/{repo_slug}/pull/{pr_number}",
                    "published_at": dt.datetime.now(dt.UTC).timestamp(),
                    "dry_run": False,
                    "error_code": err_code,
                    "error_detail": safe_detail,
                }
                store.record_run(
                    run_id=str(run["run_id"]),
                    repo=repo_slug,
                    pr_number=pr_number,
                    head_sha=str(run.get("head_sha") or ""),
                    status=str(run.get("status") or "COMPLETE"),
                    summary_payload=updated_summary,
                    started_at=float(run.get("started_at") or 0.0),
                    finished_at=run.get("finished_at"),
                )
            except (sqlite3.Error, OSError, RuntimeError):
                pass
            return _no_store_json(
                {"detail": safe_detail, "error_code": err_code},
                status_code=code_num,
            )

        pr_url = f"https://github.com/{repo_slug}/pull/{pr_number}"
        published_at = dt.datetime.now(dt.UTC).timestamp()
        last_publish_record = {
            "published_inline": pub_summary.published_inline,
            "failed_inline": pub_summary.failed_inline,
            "skipped_duplicate": pub_summary.skipped_duplicate,
            "summary_only_count": pub_summary.summary_only_count,
            "summary_action": pub_summary.summary_action,
            "review_event": pub_summary.review_event,
            "review_action": pub_summary.review_action,
            "review_id": pub_summary.review_id,
            "review_url": pub_summary.review_url or pr_url,
            "published_at": published_at,
            "dry_run": False,
            "error_code": None,
            "error_detail": None,
        }
        try:
            updated_summary = dict(run.get("summary") or {})
            updated_summary["published_inline"] = pub_summary.published_inline
            updated_summary["failed_inline"] = pub_summary.failed_inline
            updated_summary["summary_only_count"] = pub_summary.summary_only_count
            updated_summary["summary_action"] = pub_summary.summary_action
            updated_summary["review_event"] = pub_summary.review_event
            updated_summary["review_action"] = pub_summary.review_action
            updated_summary["review_id"] = pub_summary.review_id
            updated_summary["review_url"] = pub_summary.review_url or pr_url
            updated_summary["last_publish"] = last_publish_record
            store.record_run(
                run_id=str(run["run_id"]),
                repo=repo_slug,
                pr_number=pr_number,
                head_sha=str(run.get("head_sha") or ""),
                status=str(run.get("status") or "COMPLETE"),
                summary_payload=updated_summary,
                started_at=float(run.get("started_at") or 0.0),
                finished_at=run.get("finished_at"),
            )
            published_rows = store.list_published_findings(repo=repo_slug, pr_number=pr_number)
        except (sqlite3.Error, OSError, RuntimeError):
            published_rows = []

        return _no_store_json(
            {
                "dry_run": False,
                "run_id": run_id,
                "repo": repo_slug,
                "pr_number": pr_number,
                "pr_url": pr_url,
                "reviewed_head_sha": result_obj.pr.head_sha,
                **last_publish_record,
                "summary_body": pub_summary.summary_body,
                "published_review_events": [
                    str(r["status"]).split(":", 1)[1]
                    for r in published_rows
                    if str(r.get("status") or "").startswith("review:")
                ],
            }
        )

    @router.get("/invariants")
    async def list_invariants(
        request: Request,
        repo: str | None = Query(default=None),
        status_filter: str | None = Query(default=None, alias="status"),
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        try:
            items = store.list_project_invariants(repo=repo, status=status_filter, limit=200)
            rebuttals = store.list_rebuttals(repo=repo, limit=100)
            suppressions = store.list_invariant_suppressions(repo=repo, limit=200)
            audit_rows = store.list_invariant_audit_log(repo=repo, limit=250)
        except (sqlite3.Error, OSError, RuntimeError):
            return _no_store_json(
                {"detail": "Database is currently unavailable.", "error_code": "DB_UNAVAILABLE"},
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        sup_by_inv: dict[str, list[dict[str, Any]]] = {}
        for s_row in suppressions:
            iid = str(s_row.get("invariant_id") or "")
            if iid:
                sup_by_inv.setdefault(iid, []).append(s_row)
        audit_by_inv: dict[str, list[dict[str, Any]]] = {}
        for a_row in audit_rows:
            iid = str(a_row.get("invariant_id") or "")
            if iid:
                audit_by_inv.setdefault(iid, []).append(a_row)
        for item in items:
            iid = str(item.get("invariant_id") or "")
            ver_obj = item.get("verification") or {}
            item["verification_status"] = str(ver_obj.get("verification_status") or "REJECTED")
            item["recent_suppressions"] = sup_by_inv.get(iid, [])[:10]
            item["audit_history"] = audit_by_inv.get(iid, [])[:15]

        return _no_store_json(
            {
                "items": items,
                "rebuttals": rebuttals,
                "suppressions": suppressions,
                "audit_log": audit_rows,
            }
        )

    @router.get("/invariants/{invariant_id}/audit")
    async def get_invariant_audit(
        request: Request,
        invariant_id: str,
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        existing = store.get_project_invariant(invariant_id)
        if existing is None:
            return _no_store_json(
                {"detail": "Project invariant not found.", "error_code": "INVARIANT_NOT_FOUND"},
                status_code=status.HTTP_404_NOT_FOUND,
            )
        history = store.list_invariant_audit_log(invariant_id=invariant_id, limit=100)
        suppressions = [
            s
            for s in store.list_invariant_suppressions(
                repo=str(existing.get("repo") or ""), limit=200
            )
            if s.get("invariant_id") == invariant_id
        ]
        return _no_store_json(
            {
                "invariant": existing,
                "audit_history": history,
                "suppressions": suppressions,
            }
        )

    @router.post("/rebuttals")
    async def submit_rebuttal(
        request: Request,
        body: SubmitRebuttalRequest,
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        run = store.get_run(body.run_id)
        if run is None:
            return _no_store_json(
                {"detail": "Review run not found.", "error_code": "RUN_NOT_FOUND"},
                status_code=status.HTTP_404_NOT_FOUND,
            )

        repo_slug = str(run.get("repo") or "")
        pr_number = int(run.get("pr_number") or 0)
        finding = find_finding_in_run_history(
            store,
            repo=repo_slug,
            pr_number=pr_number,
            fingerprint=body.finding_fingerprint,
            run_id=body.run_id,
        )
        if finding is None:
            return _no_store_json(
                {
                    "detail": "Finding fingerprint was not found in this review run.",
                    "error_code": "FINDING_NOT_FOUND",
                },
                status_code=status.HTTP_404_NOT_FOUND,
            )

        source_lines = await _resolve_rebuttal_source_lines(
            request=request,
            store=store,
            run=run,
            finding=finding,
            explicit_lines=body.source_lines,
        )
        head_sha = str(run.get("head_sha") or "") or None
        distilled = process_and_store_rebuttal(
            store,
            repo=repo_slug,
            pr_number=pr_number,
            finding=finding,
            rebuttal_text=body.rebuttal_text,
            author=body.author,
            source="dashboard",
            file_lines=source_lines,
            source_commit_sha=head_sha,
            source_finding_id=finding.fingerprint,
        )
        payload = {
            "accepted": distilled.accepted,
            "rebuttal": distilled.rebuttal.model_dump(mode="json"),
            "invariant": (
                distilled.invariant.model_dump(mode="json") if distilled.invariant else None
            ),
            "verification": distilled.verification.model_dump(mode="json"),
        }
        if not distilled.accepted:
            return _no_store_json(
                {
                    "detail": (
                        distilled.verification.rejected_reason
                        or "Rebuttal could not be verified as a safe project invariant."
                    ),
                    "error_code": "INVARIANT_REJECTED",
                    **payload,
                },
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            )
        return _no_store_json(payload)

    @router.post("/invariants/{invariant_id}/approve")
    async def approve_invariant(
        request: Request,
        invariant_id: str,
        body: InvariantDecisionRequest,
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        expires_at = (
            dt.datetime.now(dt.UTC).timestamp() + float(body.expires_in_days) * 86400.0
            if body.expires_in_days is not None
            else None
        )
        reverified = reverify_persisted_invariant(
            store,
            invariant_id=invariant_id,
            actor=body.reviewer.strip() or "developer",
        )
        if reverified is None:
            return _no_store_json(
                {"detail": "Project invariant not found.", "error_code": "INVARIANT_NOT_FOUND"},
                status_code=status.HTTP_404_NOT_FOUND,
            )
        try:
            updated = store.update_project_invariant_status(
                invariant_id,
                status="active",
                approved_by=body.reviewer.strip() or "developer",
                expires_at=expires_at,
            )
        except ValueError as exc:
            ver_obj = reverified.get("verification") or {}
            reason = str(ver_obj.get("rejected_reason") or "").strip()
            msg = f"{exc} Reason: {reason}" if reason else str(exc)
            return _no_store_json(
                {"detail": msg, "error_code": "INVARIANT_NOT_VERIFIED", "invariant": reverified},
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            )
        if updated is None:
            return _no_store_json(
                {"detail": "Project invariant not found.", "error_code": "INVARIANT_NOT_FOUND"},
                status_code=status.HTTP_404_NOT_FOUND,
            )
        return _no_store_json({"invariant": updated})

    @router.post("/invariants/{invariant_id}/reject")
    async def reject_invariant(
        request: Request,
        invariant_id: str,
        body: InvariantDecisionRequest,
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        existing = store.get_project_invariant(invariant_id)
        if existing is None:
            return _no_store_json(
                {"detail": "Project invariant not found.", "error_code": "INVARIANT_NOT_FOUND"},
                status_code=status.HTTP_404_NOT_FOUND,
            )
        next_status = "revoked" if existing.get("status") == "active" else "rejected"
        updated = store.update_project_invariant_status(
            invariant_id,
            status=next_status,
            approved_by=body.reviewer.strip() or "developer",
        )
        return _no_store_json({"invariant": updated})

    return router


__all__ = ["create_dashboard_api_router", "enrich_finding"]
