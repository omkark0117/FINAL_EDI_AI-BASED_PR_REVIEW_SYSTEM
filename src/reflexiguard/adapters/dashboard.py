"""Read-only FastAPI dashboard HTML adapter with strict XSS escaping and secret redaction."""

from __future__ import annotations

import html
import mimetypes
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote as url_quote

from fastapi import APIRouter, Request, status
from fastapi.responses import HTMLResponse, Response

from reflexiguard.adapters.webhook import WebhookReviewService
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.errors import ConfigError, DeadlineExceededError, LLMError
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.policy.estimators import load_policy_artifact
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.validation.findings import redact_secret_text

_BASE_CSS = """
:root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
body { margin: 0; padding: 16px; line-height: 1.5; max-width: 1120px; margin-inline: auto; }
nav { display: flex; flex-wrap: wrap; gap: 12px; padding-bottom: 12px;
      border-bottom: 1px solid #8884; margin-bottom: 20px; }
nav a { text-decoration: none; font-weight: 600; padding: 4px 10px;
        border-radius: 6px; border: 1px solid #8885; color: inherit; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
         gap: 12px; margin-bottom: 20px; }
.card { border: 1px solid #8884; border-radius: 8px; padding: 12px; }
.card h3 { margin: 0 0 6px 0; font-size: 0.9rem; opacity: 0.8; }
.card .val { font-size: 1.35rem; font-weight: 700; }
.table-wrap { overflow-x: auto; margin-bottom: 20px; }
table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #8883; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px;
         border: 1px solid #8886; font-size: 0.8rem; font-weight: 600; }
.banner-err { border: 1px solid #d33; background: #d331; padding: 10px 14px;
              border-radius: 6px; margin-bottom: 16px; }
.muted { opacity: 0.75; }
""".strip()


def _safe(value: Any) -> str:
    """Redact potential secrets and escape HTML to neutralize untrusted GitHub text."""
    return html.escape(redact_secret_text(str(value)), quote=True)


def _fmt_ts(ts: float | None) -> str:
    if not ts:
        return "n/a"
    return datetime.fromtimestamp(float(ts), tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


_WEB_DIST_DIR = Path(__file__).resolve().parent / "web"


def _load_spa_index_html() -> str | None:
    index_file = _WEB_DIST_DIR / "index.html"
    if not index_file.is_file():
        return None
    try:
        return index_file.read_text(encoding="utf-8")
    except OSError:
        return None


def _render_page(*, title: str, body_html: str) -> HTMLResponse:
    _ = title
    spa_html = _load_spa_index_html()
    if spa_html is not None:
        rendered = spa_html
        ssr_block = f'<div id="rg-ssr-snapshot" hidden aria-hidden="true">{body_html}</div>'
        if '<div id="root"></div>' in rendered:
            rendered = rendered.replace(
                '<div id="root"></div>', f'<div id="root"></div>{ssr_block}', 1
            )
        elif "</body>" in rendered:
            rendered = rendered.replace("</body>", f"{ssr_block}</body>", 1)
        return HTMLResponse(content=rendered, status_code=status.HTTP_200_OK)

    doc = (
        "<!DOCTYPE html><html lang='en'><head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<meta name='application-name' content='ReflexiGuard'>"
        "<title>ReflexiGuard</title>"
        "<link rel='icon' type='image/svg+xml' href='/dashboard/favicon.svg'>"
        "<link rel='manifest' href='/dashboard/manifest.json'>"
        f"<style>{_BASE_CSS}</style></head><body>"
        "<header><h1>ReflexiGuard</h1>"
        "<nav>"
        "<a href='/dashboard'>Overview</a>"
        "<a href='/dashboard/pull-requests'>Pull Requests</a>"
        "<a href='/dashboard/findings'>Security Findings</a>"
        "<a href='/dashboard/history'>Review History</a>"
        "<a href='/dashboard/status'>System Status</a>"
        "<a href='/dashboard/settings'>Settings</a>"
        "</nav></header>"
        f"<main>{body_html}</main>"
        "</body></html>"
    )
    return HTMLResponse(content=doc, status_code=status.HTTP_200_OK)


def _render_overview_body(store: SQLiteStore, service: WebhookReviewService) -> str:
    try:
        runs = store.list_runs(limit=50)
        status_counts = store.count_runs_by_status()
        db_err: str | None = None
    except (sqlite3.Error, OSError, RuntimeError) as exc:
        runs = []
        status_counts = {}
        db_err = redact_secret_text(f"{type(exc).__name__}: {exc}")

    arm_totals: dict[str, int] = {"A0": 0, "A1": 0, "A2": 0, "A3": 0, "A4": 0}
    for run in runs:
        summary = run.get("summary") or {}
        dist = summary.get("arm_distribution") or {}
        if isinstance(dist, dict) and dist:
            for k, v in dist.items():
                key = str(k)
                if key in arm_totals:
                    arm_totals[key] += int(v)
        else:
            raw_arm = str(summary.get("arm") or "").upper()
            if raw_arm in arm_totals:
                arm_totals[raw_arm] += 1

    snap = service.status_snapshot()
    parts: list[str] = []
    if db_err:
        parts.append(
            "<div class='banner-err'><strong>Database Error (data unavailable):</strong> "
            f"{_safe(db_err)}</div>"
        )

    arm_str = ", ".join(f"{k}:{v}" for k, v in arm_totals.items())
    parts.append(
        "<section class='cards'>"
        f"<div class='card'><h3>Total Recent Runs</h3><div class='val'>{len(runs)}</div></div>"
        "<div class='card'><h3>Status Breakdown</h3>"
        f"<div>Complete={status_counts.get('COMPLETE', 0)}, "
        f"Partial={status_counts.get('PARTIAL', 0)}, "
        f"Failed={status_counts.get('FAILED', 0)}</div></div>"
        f"<div class='card'><h3>Arm Distribution</h3><div>{_safe(arm_str)}</div></div>"
        "<div class='card'><h3>Queue Status</h3>"
        f"<div>{snap['queue_depth']}/{snap['queue_maxsize']} queued, "
        f"{snap['active_reviews']} active</div></div>"
        "</section>"
    )

    if not runs:
        parts.append("<p class='muted'>No review runs recorded yet.</p>")
        return "".join(parts)

    rows_html: list[str] = []
    for run in runs:
        rid = str(run["run_id"])
        summary = run.get("summary") or {}
        esc_badge = " | ESCALATED" if summary.get("escalated_to_human") else ""
        rows_html.append(
            "<tr>"
            f"<td><a href='/dashboard/reviews/{_safe(url_quote(rid, safe=''))}'>"
            f"{_safe(rid)}</a></td>"
            f"<td>{_safe(run['repo'])}#{int(run['pr_number'])}</td>"
            f"<td><code>{_safe(str(run['head_sha'])[:12])}</code></td>"
            f"<td><span class='badge'>{_safe(run['status'])}{_safe(esc_badge)}</span></td>"
            f"<td>{_safe(summary.get('arm', 'n/a'))}</td>"
            f"<td>{int(summary.get('findings', 0))}</td>"
            f"<td>{_safe(_fmt_ts(run.get('started_at')))}</td>"
            "</tr>"
        )
    parts.append(
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Run ID</th><th>PR</th><th>Head SHA</th><th>Status</th>"
        "<th>Mode/Arm</th><th>Findings</th><th>Started</th>"
        "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table></div>"
    )
    return "".join(parts)


def _render_review_detail_body(store: SQLiteStore, run_id: str) -> tuple[str, int]:
    try:
        run = store.get_run(run_id)
        decisions = store.list_decisions(run_id=run_id, limit=200) if run else []
        metrics = store.list_metrics(run_id=run_id, limit=50) if run else []
    except (sqlite3.Error, OSError, RuntimeError) as exc:
        err = redact_secret_text(f"{type(exc).__name__}: {exc}")
        return (
            f"<div class='banner-err'><strong>Database Error:</strong> {_safe(err)}</div>",
            status.HTTP_200_OK,
        )

    if run is None:
        return (
            f"<div class='banner-err'>Review run <code>{_safe(run_id)}</code> not found.</div>",
            status.HTTP_404_NOT_FOUND,
        )

    summary = run.get("summary") or {}
    findings_preview = summary.get("findings_preview") or []
    esc_reasons = summary.get("escalation_reasons") or []
    esc_errors = summary.get("escalation_errors") or []

    parts: list[str] = [
        f"<h2>Review {_safe(run['run_id'])}</h2>",
        "<section class='cards'>"
        f"<div class='card'><h3>Repository / PR</h3>"
        f"<div>{_safe(run['repo'])}#{int(run['pr_number'])}</div></div>"
        f"<div class='card'><h3>Head SHA</h3>"
        f"<div><code>{_safe(run['head_sha'])}</code></div></div>"
        f"<div class='card'><h3>Status</h3><div>{_safe(run['status'])}</div></div>"
        f"<div class='card'><h3>Selected Mode / Arm</h3>"
        f"<div>{_safe(summary.get('arm', 'n/a'))}</div></div>"
        "</section>",
        "<h3>Human Escalation Status</h3>",
        f"<p>Escalated: <strong>{_safe(summary.get('escalated_to_human', False))}</strong> | "
        f"Attempted: <strong>{_safe(summary.get('escalation_attempted', False))}</strong> | "
        f"Succeeded: <strong>{_safe(summary.get('escalation_succeeded', False))}</strong></p>",
    ]
    if esc_reasons:
        parts.append("<ul>" + "".join(f"<li>{_safe(r)}</li>" for r in esc_reasons) + "</ul>")
    if esc_errors:
        parts.append(
            "<div class='banner-err'>Escalation API errors: "
            + ", ".join(_safe(e) for e in esc_errors)
            + "</div>"
        )

    parts.append(f"<h3>Validated Findings ({len(findings_preview)})</h3>")
    if findings_preview:
        f_rows = "".join(
            "<tr>"
            f"<td><span class='badge'>{_safe(f.get('severity'))}</span></td>"
            f"<td><code>{_safe(f.get('rule_id'))}</code></td>"
            f"<td><code>{_safe(f.get('file'))}:{int(f.get('line_start') or 0)}</code></td>"
            f"<td>{_safe(f.get('message'))}</td>"
            "</tr>"
            for f in findings_preview
        )
        parts.append(
            "<div class='table-wrap'><table><thead><tr>"
            "<th>Severity</th><th>Rule</th><th>Location</th><th>Message</th>"
            f"</tr></thead><tbody>{f_rows}</tbody></table></div>"
        )
    else:
        parts.append("<p class='muted'>No findings persisted in summary.</p>")

    parts.append(f"<h3>Policy Decisions ({len(decisions)})</h3>")
    if decisions:
        d_rows = ""
        for item in decisions:
            d = item.get("decision") or {}
            d_rows += (
                "<tr>"
                f"<td><code>{_safe(item.get('unit_id'))}</code></td>"
                f"<td><span class='badge'>{_safe(d.get('chosen_arm'))}</span></td>"
                f"<td>{_safe(d.get('voi'))}</td>"
                f"<td>{_safe(d.get('estimated_cost_sec'))}s</td>"
                f"<td>{_safe(', '.join(d.get('hard_rule_hits') or []) or 'none')}</td>"
                f"<td>{_safe(d.get('rationale', ''))}</td>"
                "</tr>"
            )
        parts.append(
            "<div class='table-wrap'><table><thead><tr>"
            "<th>Unit</th><th>Arm</th><th>VOI</th><th>Est Cost</th>"
            "<th>Hard Rules</th><th>Rationale</th>"
            f"</tr></thead><tbody>{d_rows}</tbody></table></div>"
        )
    else:
        parts.append("<p class='muted'>No policy decisions recorded for this run.</p>")

    if metrics:
        m_items = ", ".join(
            f"{_safe(m['metric_name'])}={_safe(round(float(m['metric_value']), 4))}"
            for m in metrics[:15]
        )
        parts.append(f"<h3>Metrics</h3><p>{m_items}</p>")

    return "".join(parts), status.HTTP_200_OK


def _render_policy_body(store: SQLiteStore, settings: Settings) -> str:
    loaded = load_policy_artifact(
        settings.policy.params_path,
        cold_start_min_samples=settings.policy.cold_start_min_samples,
    )
    art = loaded.artifact
    parts: list[str] = [
        "<h2>Policy Status &amp; Recent Decisions</h2>",
        "<section class='cards'>"
        f"<div class='card'><h3>Policy Status</h3>"
        f"<div class='val'>{_safe(art.policy_status)}</div></div>"
        f"<div class='card'><h3>Policy Version</h3>"
        f"<div>{_safe(art.policy_version)}</div></div>"
        f"<div class='card'><h3>Training Samples</h3>"
        f"<div>{art.sample_count} / {settings.policy.cold_start_min_samples}</div></div>"
        f"<div class='card'><h3>Lambda Shadow Price</h3>"
        f"<div>{settings.policy.lambda_shadow_price}</div></div>"
        "</section>",
    ]
    if art.notes:
        parts.append(f"<p class='muted'>{_safe(art.notes)}</p>")

    try:
        decisions = store.list_decisions(limit=100)
        db_err: str | None = None
    except (sqlite3.Error, OSError, RuntimeError) as exc:
        decisions = []
        db_err = redact_secret_text(f"{type(exc).__name__}: {exc}")

    if db_err:
        parts.append(
            f"<div class='banner-err'><strong>Database Error:</strong> {_safe(db_err)}</div>"
        )
        return "".join(parts)

    if not decisions:
        parts.append("<p class='muted'>No policy decisions persisted yet.</p>")
        return "".join(parts)

    rows = ""
    for item in decisions:
        d = item.get("decision") or {}
        reasons = "; ".join(str(r) for r in (d.get("reasons") or [])[:4])
        rid_str = str(item["run_id"])
        rows += (
            "<tr>"
            f"<td><a href='/dashboard/reviews/{_safe(url_quote(rid_str, safe=''))}'>"
            f"{_safe(rid_str)}</a></td>"
            f"<td><code>{_safe(item['unit_id'])}</code></td>"
            f"<td><span class='badge'>{_safe(d.get('chosen_arm'))}</span></td>"
            f"<td>{_safe(d.get('voi'))}</td>"
            f"<td>{_safe(d.get('estimated_cost_sec'))}s</td>"
            f"<td>{_safe(reasons)}</td>"
            "</tr>"
        )
    parts.append(
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Run</th><th>Unit</th><th>Arm</th><th>VOI</th><th>Est Cost</th><th>Reasons</th>"
        f"</tr></thead><tbody>{rows}</tbody></table></div>"
    )
    return "".join(parts)


async def _probe_ollama_status(provider: LLMProvider | None, settings: Settings) -> tuple[str, str]:
    owns_provider = provider is None
    active = provider or OllamaProvider(settings=settings.llm, timeouts=settings.timeouts)
    try:
        health = await active.health_check(model=settings.llm.model)
        if health.reachable and health.model_installed:
            return "AVAILABLE", (
                f"model={health.configured_model} (resident={list(health.resident_models)})"
            )
        if health.reachable:
            return "MODEL_MISSING", (f"daemon reachable, {health.configured_model} not installed")
        return "UNAVAILABLE", health.error or "Ollama daemon unreachable"
    except (LLMError, ConfigError, DeadlineExceededError, OSError) as exc:
        return "UNAVAILABLE", redact_secret_text(f"{type(exc).__name__}: {exc}")
    finally:
        if owns_provider:
            await active.aclose()


async def _render_health_body(
    store: SQLiteStore,
    resources: ResourceManager,
    service: WebhookReviewService,
    settings: Settings,
    provider: LLMProvider | None,
) -> str:
    sample = resources.sample_once()
    snap = service.status_snapshot()
    ollama_state, ollama_detail = await _probe_ollama_status(provider, settings)

    try:
        db_health = store.check_health()
        recent_errors = store.list_recent_errors(limit=20)
        db_state = "OK"
        db_detail = (
            f"schema v{db_health['schema_version']}, "
            f"runs={db_health['runs_count']}, deliveries={db_health['deliveries_count']}"
        )
    except (sqlite3.Error, OSError, RuntimeError) as exc:
        recent_errors = []
        db_state = "ERROR"
        db_detail = redact_secret_text(f"{type(exc).__name__}: {exc}")

    parts: list[str] = [
        "<h2>System Health</h2>",
        "<section class='cards'>"
        f"<div class='card'><h3>Memory (Free / Total)</h3>"
        f"<div class='val'>{sample.available_ram_gib:.2f} / {sample.total_ram_gib:.2f} GiB</div>"
        f"<div>CPU: {sample.cpu_percent:.1f}% | Swap: {sample.swap_used_gib:.2f} GiB</div></div>"
        f"<div class='card'><h3>Queue &amp; Workers</h3>"
        f"<div class='val'>{snap['queue_depth']} / {snap['queue_maxsize']}</div>"
        f"<div>Workers={snap['worker_count']}, Active={snap['active_reviews']}, "
        f"Running={snap['running']}</div></div>"
        f"<div class='card'><h3>Ollama ({_safe(settings.llm.model)})</h3>"
        f"<div class='val'>{_safe(ollama_state)}</div>"
        f"<div>{_safe(ollama_detail)}</div></div>"
        f"<div class='card'><h3>SQLite Database</h3>"
        f"<div class='val'>{_safe(db_state)}</div>"
        f"<div>{_safe(db_detail)}</div></div>"
        "</section>",
        "<h3>Recent Sanitized Operational Errors</h3>",
    ]
    if not recent_errors:
        parts.append("<p class='muted'>No recent operational errors recorded.</p>")
    else:
        rows = "".join(
            "<tr>"
            f"<td>{_safe(item['kind'])}</td>"
            f"<td><code>{_safe(item['id'])}</code></td>"
            f"<td>{_safe(item['repo'])}#{int(item['pr_number'])}</td>"
            f"<td><span class='badge'>{_safe(item['status'])}</span></td>"
            f"<td>{_safe(item['detail'])}</td>"
            f"<td>{_safe(_fmt_ts(item.get('timestamp')))}</td>"
            "</tr>"
            for item in recent_errors
        )
        parts.append(
            "<div class='table-wrap'><table><thead><tr>"
            "<th>Type</th><th>ID</th><th>PR</th><th>Status</th><th>Detail</th><th>Time</th>"
            f"</tr></thead><tbody>{rows}</tbody></table></div>"
        )
    return "".join(parts)


def create_dashboard_router() -> APIRouter:
    """Build strictly read-only GET routes for monitoring reviews, policy, and health."""
    router = APIRouter(tags=["dashboard"])

    @router.get("/dashboard/assets/{asset_path:path}")
    async def static_asset(asset_path: str) -> Response:
        assets_root = (_WEB_DIST_DIR / "assets").resolve()
        candidate = (assets_root / asset_path).resolve()
        try:
            candidate.relative_to(assets_root)
        except ValueError:
            return Response(status_code=status.HTTP_404_NOT_FOUND)
        if not candidate.is_file():
            return Response(status_code=status.HTTP_404_NOT_FOUND)
        media_type, _ = mimetypes.guess_type(candidate.name)
        return Response(
            content=candidate.read_bytes(),
            media_type=media_type or "application/octet-stream",
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )

    @router.get("/manifest.json")
    @router.get("/dashboard/manifest.json")
    async def web_manifest() -> Response:
        candidate = _WEB_DIST_DIR / "manifest.json"
        if candidate.is_file():
            return Response(
                content=candidate.read_bytes(),
                media_type="application/manifest+json",
            )
        return Response(
            content=b'{"name":"ReflexiGuard","short_name":"ReflexiGuard","start_url":"/dashboard"}',
            media_type="application/manifest+json",
        )

    @router.get("/favicon.svg")
    @router.get("/dashboard/favicon.svg")
    async def web_favicon() -> Response:
        candidate = _WEB_DIST_DIR / "favicon.svg"
        if candidate.is_file():
            return Response(content=candidate.read_bytes(), media_type="image/svg+xml")
        return Response(status_code=status.HTTP_404_NOT_FOUND)

    @router.get("/", response_class=HTMLResponse)
    @router.get("/dashboard", response_class=HTMLResponse)
    @router.get("/dashboard/pull-requests", response_class=HTMLResponse)
    @router.get("/dashboard/findings", response_class=HTMLResponse)
    @router.get("/dashboard/history", response_class=HTMLResponse)
    @router.get("/dashboard/status", response_class=HTMLResponse)
    @router.get("/dashboard/settings", response_class=HTMLResponse)
    async def overview(request: Request) -> HTMLResponse:
        store: SQLiteStore = request.app.state.store
        service: WebhookReviewService = request.app.state.webhook_service
        return _render_page(title="Overview", body_html=_render_overview_body(store, service))

    @router.get("/dashboard/reviews/{run_id}", response_class=HTMLResponse)
    async def review_detail(request: Request, run_id: str) -> HTMLResponse:
        store: SQLiteStore = request.app.state.store
        body_html, code = _render_review_detail_body(store, run_id)
        resp = _render_page(title=f"Review {run_id}", body_html=body_html)
        resp.status_code = code
        return resp

    @router.get("/dashboard/policy", response_class=HTMLResponse)
    async def policy_view(request: Request) -> HTMLResponse:
        store: SQLiteStore = request.app.state.store
        settings: Settings = request.app.state.settings
        return _render_page(
            title="Policy Decisions",
            body_html=_render_policy_body(store, settings),
        )

    @router.get("/dashboard/health", response_class=HTMLResponse)
    async def health_view(request: Request) -> HTMLResponse:
        store: SQLiteStore = request.app.state.store
        resources: ResourceManager = request.app.state.resources
        service: WebhookReviewService = request.app.state.webhook_service
        settings: Settings = request.app.state.settings
        provider: LLMProvider | None = getattr(request.app.state, "llm_provider", None)
        body_html = await _render_health_body(store, resources, service, settings, provider)
        return _render_page(title="System Health", body_html=body_html)

    return router


__all__ = ["create_dashboard_router"]
