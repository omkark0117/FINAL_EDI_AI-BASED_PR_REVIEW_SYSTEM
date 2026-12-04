"""Single-writer SQLite WAL persistence store for ReflexiGuard V2."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from reflexiguard.cache.migrations import apply_migrations
from reflexiguard.core.errors import CacheIntegrityError


class SQLiteStore:
    """Thread-safe, single-writer SQLite WAL store with startup integrity check."""

    def __init__(
        self,
        db_path: Path,
        *,
        clock: Callable[[], float] = time.time,
        busy_timeout_ms: int = 5000,
    ) -> None:
        self.db_path = db_path
        self._clock = clock
        self._write_lock = threading.RLock()
        db_path.parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            str(db_path),
            check_same_thread=False,
            isolation_level=None,
            timeout=busy_timeout_ms / 1000.0,
        )
        self._closed = False
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")

            integrity_row = self._conn.execute("PRAGMA integrity_check").fetchone()
            if integrity_row is None or str(integrity_row[0]).lower() != "ok":
                raise CacheIntegrityError(
                    f"SQLite integrity_check failed for {db_path}: {integrity_row}"
                )

            with self._write_lock:
                self.schema_version, self.fts5_available = apply_migrations(self._conn)
        except Exception:
            self._conn.close()
            raise

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._write_lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def _run_read(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        with self._write_lock:
            return fn(self._conn)

    def _run_write(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        with self._write_lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                res = fn(self._conn)
                self._conn.execute("COMMIT")
                return res
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # --- File hashes ---
    def upsert_file_hash(
        self,
        *,
        repo: str,
        head_sha: str,
        path: str,
        content_sha256: str,
        ast_sha256: str | None = None,
    ) -> None:
        now = self._clock()
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO file_hashes(
                    repo, head_sha, path, content_sha256, ast_sha256, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(repo, head_sha, path) DO UPDATE SET
                    content_sha256=excluded.content_sha256,
                    ast_sha256=excluded.ast_sha256,
                    updated_at=excluded.updated_at
                """,
                (repo, head_sha, path, content_sha256, ast_sha256, now),
            )
        )

    def get_file_hash(self, *, repo: str, head_sha: str, path: str) -> dict[str, Any] | None:
        row = self._run_read(
            lambda c: c.execute(
                "SELECT * FROM file_hashes WHERE repo=? AND head_sha=? AND path=?",
                (repo, head_sha, path),
            ).fetchone()
        )
        return dict(row) if row is not None else None

    # --- Static scan cache ---
    def put_scan_result(
        self,
        *,
        cache_key: str,
        unit_id: str,
        scanner: str,
        result_payload: dict[str, Any],
        ttl_sec: float,
    ) -> None:
        now = self._clock()
        expires = now + max(0.0, ttl_sec)
        blob = json.dumps(result_payload, sort_keys=True)
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO scan_results(
                    cache_key, unit_id, scanner, result_json, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    result_json=excluded.result_json,
                    created_at=excluded.created_at,
                    expires_at=excluded.expires_at
                """,
                (cache_key, unit_id, scanner, blob, now, expires),
            )
        )

    def get_scan_result(self, cache_key: str) -> dict[str, Any] | None:
        now = self._clock()
        row = self._run_read(
            lambda c: c.execute(
                "SELECT result_json, expires_at FROM scan_results WHERE cache_key=?",
                (cache_key,),
            ).fetchone()
        )
        if row is None or float(row["expires_at"]) <= now:
            return None
        loaded: dict[str, Any] = json.loads(str(row["result_json"]))
        return loaded

    # --- LLM finding cache ---
    def put_llm_findings(
        self,
        *,
        cache_key: str,
        unit_id: str,
        model: str,
        prompt_version: str,
        findings: list[dict[str, Any]],
        validated: bool,
        ttl_sec: float,
    ) -> None:
        now = self._clock()
        expires = now + max(0.0, ttl_sec)
        blob = json.dumps(findings, sort_keys=True)
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO llm_findings(
                    cache_key, unit_id, model, prompt_version, findings_json,
                    validated, dismissed, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    findings_json=excluded.findings_json,
                    validated=excluded.validated,
                    created_at=excluded.created_at,
                    expires_at=excluded.expires_at
                """,
                (cache_key, unit_id, model, prompt_version, blob, int(validated), now, expires),
            )
        )

    def get_llm_findings(self, cache_key: str) -> list[dict[str, Any]] | None:
        """Return cached LLM findings only if validated, not dismissed, and within TTL."""
        now = self._clock()
        row = self._run_read(
            lambda c: c.execute(
                """
                SELECT findings_json, validated, dismissed, expires_at
                FROM llm_findings WHERE cache_key=?
                """,
                (cache_key,),
            ).fetchone()
        )
        if row is None:
            return None
        if not bool(row["validated"]) or bool(row["dismissed"]) or float(row["expires_at"]) <= now:
            return None
        loaded: list[dict[str, Any]] = json.loads(str(row["findings_json"]))
        return loaded

    def dismiss_llm_finding(self, cache_key: str) -> None:
        """Mark a cached LLM finding entry dismissed so it is never reused."""
        self._run_write(
            lambda c: c.execute(
                "UPDATE llm_findings SET dismissed=1 WHERE cache_key=?",
                (cache_key,),
            )
        )

    # --- Model performance history ---
    def record_model_perf(
        self,
        *,
        model: str,
        quant: str,
        num_ctx: int,
        num_thread: int,
        backend: str,
        load_sec: float,
        prompt_tok_per_sec: float,
        gen_tok_per_sec: float,
        peak_rss_mib: float,
    ) -> None:
        now = self._clock()
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO model_perf(
                    model, quant, num_ctx, num_thread, backend,
                    load_sec, prompt_tok_per_sec, gen_tok_per_sec, peak_rss_mib, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    model,
                    quant,
                    num_ctx,
                    num_thread,
                    backend,
                    load_sec,
                    prompt_tok_per_sec,
                    gen_tok_per_sec,
                    peak_rss_mib,
                    now,
                ),
            )
        )

    def query_model_perf(
        self,
        *,
        model: str,
        quant: str,
        num_ctx: int,
        num_thread: int,
        backend: str,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        rows = self._run_read(
            lambda c: c.execute(
                """
                SELECT load_sec, prompt_tok_per_sec, gen_tok_per_sec, peak_rss_mib, recorded_at
                FROM model_perf
                WHERE model=? AND quant=? AND num_ctx=? AND num_thread=? AND backend=?
                ORDER BY recorded_at DESC
                LIMIT ?
                """,
                (model, quant, num_ctx, num_thread, backend, limit),
            ).fetchall()
        )
        return [dict(r) for r in rows]

    # --- Runs, decisions, outcomes, metrics, published findings ---
    def record_run(
        self,
        *,
        run_id: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        status: str,
        summary_payload: dict[str, Any],
        started_at: float,
        finished_at: float | None = None,
    ) -> None:
        blob = json.dumps(summary_payload, sort_keys=True)
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO runs(
                    run_id, repo, pr_number, head_sha, status,
                    summary_json, started_at, finished_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status=excluded.status,
                    summary_json=excluded.summary_json,
                    finished_at=excluded.finished_at
                """,
                (run_id, repo, pr_number, head_sha, status, blob, started_at, finished_at),
            )
        )

    def record_decision(
        self, *, run_id: str, unit_id: str, decision_payload: dict[str, Any]
    ) -> None:
        now = self._clock()
        blob = json.dumps(decision_payload, sort_keys=True)
        self._run_write(
            lambda c: c.execute(
                "INSERT INTO decisions(run_id, unit_id, decision_json, created_at) "
                "VALUES (?, ?, ?, ?)",
                (run_id, unit_id, blob, now),
            )
        )

    def list_decisions(
        self, *, run_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Return persisted decision records ordered newest first."""
        if run_id is not None:
            rows = self._run_read(
                lambda c: c.execute(
                    "SELECT run_id, unit_id, decision_json, created_at "
                    "FROM decisions WHERE run_id=? ORDER BY id DESC LIMIT ?",
                    (run_id, limit),
                ).fetchall()
            )
        else:
            rows = self._run_read(
                lambda c: c.execute(
                    "SELECT run_id, unit_id, decision_json, created_at "
                    "FROM decisions ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            )
        results: list[dict[str, Any]] = []
        for row in rows:
            parsed: Any = json.loads(str(row["decision_json"]))
            results.append(
                {
                    "run_id": str(row["run_id"]),
                    "unit_id": str(row["unit_id"]),
                    "created_at": float(row["created_at"]),
                    "decision": parsed if isinstance(parsed, dict) else {},
                }
            )
        return results

    def count_outcomes_for_repo(self, *, repo: str) -> int:
        """Count recorded historical finding outcomes for `repo`."""
        row = self._run_read(
            lambda c: c.execute(
                "SELECT COUNT(*) AS cnt FROM outcomes WHERE repo=?",
                (repo,),
            ).fetchone()
        )
        return int(row["cnt"]) if row is not None else 0

    def record_outcome(
        self, *, finding_fingerprint: str, repo: str, action: str, source: str
    ) -> None:
        now = self._clock()
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO outcomes(finding_fingerprint, repo, action, source, recorded_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (finding_fingerprint, repo, action, source, now),
            )
        )

    def record_metric(self, *, run_id: str, metric_name: str, metric_value: float) -> None:
        now = self._clock()
        self._run_write(
            lambda c: c.execute(
                "INSERT INTO metrics(run_id, metric_name, metric_value, recorded_at) "
                "VALUES (?, ?, ?, ?)",
                (run_id, metric_name, metric_value, now),
            )
        )

    def upsert_published_finding(
        self,
        *,
        fingerprint: str,
        repo: str,
        pr_number: int,
        comment_id: int | None,
        body_sha256: str,
        head_sha: str,
        status: str,
    ) -> None:
        now = self._clock()
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO published_findings(
                    fingerprint, repo, pr_number, comment_id,
                    body_sha256, head_sha, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint, repo, pr_number) DO UPDATE SET
                    comment_id=excluded.comment_id,
                    body_sha256=excluded.body_sha256,
                    head_sha=excluded.head_sha,
                    status=excluded.status,
                    updated_at=excluded.updated_at
                """,
                (fingerprint, repo, pr_number, comment_id, body_sha256, head_sha, status, now),
            )
        )

    def list_published_findings(self, *, repo: str, pr_number: int) -> list[dict[str, Any]]:
        rows = self._run_read(
            lambda c: c.execute(
                "SELECT * FROM published_findings WHERE repo=? AND pr_number=?",
                (repo, pr_number),
            ).fetchall()
        )
        return [dict(r) for r in rows]

    # --- Repo policies & docs (FTS5) ---
    def upsert_repo_policy(
        self, *, repo: str, policy_hash: str, policy_payload: dict[str, Any]
    ) -> None:
        now = self._clock()
        blob = json.dumps(policy_payload, sort_keys=True)
        self._run_write(
            lambda c: c.execute(
                """
                INSERT INTO repo_policies(repo, policy_hash, policy_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(repo) DO UPDATE SET
                    policy_hash=excluded.policy_hash,
                    policy_json=excluded.policy_json,
                    updated_at=excluded.updated_at
                """,
                (repo, policy_hash, blob, now),
            )
        )

    def upsert_repo_doc(
        self,
        *,
        doc_id: str,
        repo: str,
        path: str,
        heading: str,
        content: str,
        content_sha256: str,
    ) -> None:
        now = self._clock()

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO repo_docs(
                    doc_id, repo, path, heading, content, content_sha256, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id) DO UPDATE SET
                    heading=excluded.heading,
                    content=excluded.content,
                    content_sha256=excluded.content_sha256,
                    updated_at=excluded.updated_at
                """,
                (doc_id, repo, path, heading, content, content_sha256, now),
            )
            if self.fts5_available:
                conn.execute("DELETE FROM repo_docs_fts WHERE doc_id=?", (doc_id,))
                conn.execute(
                    "INSERT INTO repo_docs_fts(doc_id, repo, heading, content) VALUES (?, ?, ?, ?)",
                    (doc_id, repo, heading, content),
                )

        self._run_write(_tx)

    def search_repo_docs(self, *, repo: str, query: str, limit: int = 3) -> list[dict[str, Any]]:
        if self.fts5_available and query.strip():
            safe_terms = " ".join(
                f'"{tok}"' for tok in query.replace('"', " ").split() if tok.strip()
            )
            if safe_terms:
                rows = self._run_read(
                    lambda c: c.execute(
                        """
                        SELECT d.doc_id, d.path, d.heading, d.content
                        FROM repo_docs_fts f
                        JOIN repo_docs d ON d.doc_id = f.doc_id
                        WHERE f.repo=? AND repo_docs_fts MATCH ?
                        ORDER BY bm25(repo_docs_fts)
                        LIMIT ?
                        """,
                        (repo, safe_terms, limit),
                    ).fetchall()
                )
                return [dict(r) for r in rows]
        rows = self._run_read(
            lambda c: c.execute(
                "SELECT doc_id, path, heading, content FROM repo_docs WHERE repo=? LIMIT ?",
                (repo, limit),
            ).fetchall()
        )
        return [dict(r) for r in rows]

    # --- Webhook deliveries & dashboard telemetry ---
    def claim_webhook_delivery(
        self,
        *,
        delivery_id: str,
        event_type: str,
        action: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        initial_status: str = "queued",
    ) -> tuple[bool, dict[str, Any] | None]:
        """Atomically claim a webhook delivery ID, allowing retries only after failure."""
        now = self._clock()
        retriable = ("failed", "rejected_saturated", "rejected_resource")

        def _tx(conn: sqlite3.Connection) -> tuple[bool, dict[str, Any] | None]:
            existing = conn.execute(
                "SELECT * FROM webhook_deliveries WHERE delivery_id=?",
                (delivery_id,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO webhook_deliveries(
                        delivery_id, event_type, action, repo, pr_number, head_sha,
                        status, run_id, error_summary, received_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        delivery_id,
                        event_type,
                        action,
                        repo,
                        pr_number,
                        head_sha,
                        initial_status,
                        now,
                        now,
                    ),
                )
                return True, None

            existing_dict = dict(existing)
            if str(existing_dict.get("status", "")) in retriable:
                conn.execute(
                    """
                    UPDATE webhook_deliveries
                    SET action=?, head_sha=?, status=?, run_id=NULL,
                        error_summary=NULL, updated_at=?
                    WHERE delivery_id=?
                    """,
                    (action, head_sha, initial_status, now, delivery_id),
                )
                return True, existing_dict
            return False, existing_dict

        res: tuple[bool, dict[str, Any] | None] = self._run_write(_tx)
        return res

    def update_webhook_delivery(
        self,
        *,
        delivery_id: str,
        status: str,
        run_id: str | None = None,
        error_summary: str | None = None,
    ) -> None:
        """Update persisted webhook delivery state."""
        now = self._clock()
        self._run_write(
            lambda c: c.execute(
                """
                UPDATE webhook_deliveries
                SET status=?,
                    run_id=COALESCE(?, run_id),
                    error_summary=?,
                    updated_at=?
                WHERE delivery_id=?
                """,
                (status, run_id, error_summary, now, delivery_id),
            )
        )

    def get_webhook_delivery(self, delivery_id: str) -> dict[str, Any] | None:
        """Return one persisted webhook delivery row if present."""
        row = self._run_read(
            lambda c: c.execute(
                "SELECT * FROM webhook_deliveries WHERE delivery_id=?",
                (delivery_id,),
            ).fetchone()
        )
        return dict(row) if row is not None else None

    def list_webhook_deliveries(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """List recent webhook deliveries ordered newest first."""
        rows = self._run_read(
            lambda c: c.execute(
                "SELECT * FROM webhook_deliveries ORDER BY received_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        )
        return [dict(r) for r in rows]

    def mark_stale_deliveries_failed(self) -> int:
        """Mark interrupted queued/running deliveries as failed so retries recover safely."""
        now = self._clock()

        def _tx(conn: sqlite3.Connection) -> int:
            cur = conn.execute(
                """
                UPDATE webhook_deliveries
                SET status='failed',
                    error_summary='interrupted_previous_process',
                    updated_at=?
                WHERE status IN ('queued', 'running')
                """,
                (now,),
            )
            return int(cur.rowcount)

        cnt: int = self._run_write(_tx)
        return cnt

    def list_runs(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """List recorded review runs ordered newest first."""
        rows = self._run_read(
            lambda c: c.execute(
                "SELECT * FROM runs ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        )
        out: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            try:
                parsed = json.loads(str(d.get("summary_json") or "{}"))
            except json.JSONDecodeError:
                parsed = {}
            d["summary"] = parsed if isinstance(parsed, dict) else {}
            out.append(d)
        return out

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Fetch one recorded review run by ID."""
        row = self._run_read(
            lambda c: c.execute(
                "SELECT * FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
        )
        if row is None:
            return None
        d = dict(row)
        try:
            parsed = json.loads(str(d.get("summary_json") or "{}"))
        except json.JSONDecodeError:
            parsed = {}
        d["summary"] = parsed if isinstance(parsed, dict) else {}
        return d

    def list_metrics(self, *, run_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Return persisted scalar metrics ordered newest first."""
        if run_id is not None:
            rows = self._run_read(
                lambda c: c.execute(
                    "SELECT run_id, metric_name, metric_value, recorded_at "
                    "FROM metrics WHERE run_id=? ORDER BY id DESC LIMIT ?",
                    (run_id, limit),
                ).fetchall()
            )
        else:
            rows = self._run_read(
                lambda c: c.execute(
                    "SELECT run_id, metric_name, metric_value, recorded_at "
                    "FROM metrics ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            )
        return [dict(r) for r in rows]

    def count_runs_by_status(self) -> dict[str, int]:
        """Return total review runs grouped by status."""
        rows = self._run_read(
            lambda c: c.execute(
                "SELECT status, COUNT(*) AS cnt FROM runs GROUP BY status"
            ).fetchall()
        )
        return {str(r["status"]): int(r["cnt"]) for r in rows}

    def list_recent_errors(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """Collect recent failed/partial runs and failed webhook deliveries for diagnostics."""
        run_rows = self._run_read(
            lambda c: c.execute(
                "SELECT run_id, repo, pr_number, status, summary_json, started_at "
                "FROM runs WHERE status IN ('FAILED', 'PARTIAL') "
                "ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        )
        del_rows = self._run_read(
            lambda c: c.execute(
                "SELECT delivery_id, repo, pr_number, status, error_summary, updated_at "
                "FROM webhook_deliveries "
                "WHERE status IN ('failed', 'rejected_saturated', 'rejected_resource') "
                "ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        )
        items: list[dict[str, Any]] = []
        for r in run_rows:
            try:
                summary = json.loads(str(r["summary_json"] or "{}"))
            except json.JSONDecodeError:
                summary = {}
            partials = summary.get("partial_reasons") or []
            items.append(
                {
                    "kind": "review_run",
                    "id": str(r["run_id"]),
                    "repo": str(r["repo"]),
                    "pr_number": int(r["pr_number"]),
                    "status": str(r["status"]),
                    "detail": "; ".join(str(x) for x in partials[:3]) or str(r["status"]),
                    "timestamp": float(r["started_at"]),
                }
            )
        for d in del_rows:
            items.append(
                {
                    "kind": "webhook_delivery",
                    "id": str(d["delivery_id"]),
                    "repo": str(d["repo"]),
                    "pr_number": int(d["pr_number"]),
                    "status": str(d["status"]),
                    "detail": str(d["error_summary"] or d["status"]),
                    "timestamp": float(d["updated_at"]),
                }
            )
        items.sort(key=lambda x: float(x["timestamp"]), reverse=True)
        return items[:limit]

    def check_health(self) -> dict[str, Any]:
        """Verify database read connectivity and return high-level counts."""

        def _probe(conn: sqlite3.Connection) -> tuple[int, int]:
            conn.execute("SELECT 1").fetchone()
            runs_row = conn.execute("SELECT COUNT(*) AS cnt FROM runs").fetchone()
            del_row = conn.execute("SELECT COUNT(*) AS cnt FROM webhook_deliveries").fetchone()
            return (
                int(runs_row["cnt"]) if runs_row else 0,
                int(del_row["cnt"]) if del_row else 0,
            )

        runs_cnt, deliveries_cnt = self._run_read(_probe)
        return {
            "ok": True,
            "schema_version": self.schema_version,
            "fts5_available": self.fts5_available,
            "runs_count": runs_cnt,
            "deliveries_count": deliveries_cnt,
        }
