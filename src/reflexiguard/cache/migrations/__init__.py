"""SQLite schema migrations using PRAGMA user_version."""

from __future__ import annotations

import sqlite3

SCHEMA_VERSION = 4

_CORE_TABLES_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS file_hashes (
        repo TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        path TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        ast_sha256 TEXT,
        updated_at REAL NOT NULL,
        PRIMARY KEY (repo, head_sha, path)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_results (
        cache_key TEXT PRIMARY KEY,
        unit_id TEXT NOT NULL,
        scanner TEXT NOT NULL,
        result_json TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS llm_findings (
        cache_key TEXT PRIMARY KEY,
        unit_id TEXT NOT NULL,
        model TEXT NOT NULL,
        prompt_version TEXT NOT NULL,
        findings_json TEXT NOT NULL,
        validated INTEGER NOT NULL DEFAULT 1,
        dismissed INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_policies (
        repo TEXT PRIMARY KEY,
        policy_hash TEXT NOT NULL,
        policy_json TEXT NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_docs (
        doc_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        path TEXT NOT NULL,
        heading TEXT NOT NULL,
        content TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS model_perf (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        model TEXT NOT NULL,
        quant TEXT NOT NULL,
        num_ctx INTEGER NOT NULL,
        num_thread INTEGER NOT NULL,
        backend TEXT NOT NULL,
        load_sec REAL NOT NULL,
        prompt_tok_per_sec REAL NOT NULL,
        gen_tok_per_sec REAL NOT NULL,
        peak_rss_mib REAL NOT NULL,
        recorded_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS decisions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        unit_id TEXT NOT NULL,
        decision_json TEXT NOT NULL,
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS outcomes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_fingerprint TEXT NOT NULL,
        repo TEXT NOT NULL,
        action TEXT NOT NULL,
        source TEXT NOT NULL,
        recorded_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS published_findings (
        fingerprint TEXT NOT NULL,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        comment_id INTEGER,
        body_sha256 TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        status TEXT NOT NULL,
        updated_at REAL NOT NULL,
        PRIMARY KEY (fingerprint, repo, pr_number)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS runs (
        run_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        head_sha TEXT NOT NULL,
        status TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        started_at REAL NOT NULL,
        finished_at REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS metrics (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        metric_name TEXT NOT NULL,
        metric_value REAL NOT NULL,
        recorded_at REAL NOT NULL
    )
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_model_perf_profile "
        "ON model_perf(model, quant, num_ctx, num_thread, backend)"
    ),
    "CREATE INDEX IF NOT EXISTS idx_decisions_run ON decisions(run_id)",
    "CREATE INDEX IF NOT EXISTS idx_metrics_run ON metrics(run_id)",
)

_V2_TABLES_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS webhook_deliveries (
        delivery_id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        action TEXT NOT NULL,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        head_sha TEXT NOT NULL,
        status TEXT NOT NULL,
        run_id TEXT,
        error_summary TEXT,
        received_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_deliveries_pr "
        "ON webhook_deliveries(repo, pr_number, head_sha)"
    ),
    "CREATE INDEX IF NOT EXISTS idx_deliveries_updated ON webhook_deliveries(updated_at DESC)",
)

_V3_TABLES_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS rebuttals (
        rebuttal_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        finding_fingerprint TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        file_path TEXT NOT NULL,
        line_start INTEGER NOT NULL,
        author TEXT NOT NULL,
        rebuttal_text TEXT NOT NULL,
        source TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS project_invariants (
        invariant_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        title TEXT NOT NULL,
        rationale TEXT NOT NULL,
        extracted_rule TEXT NOT NULL,
        source_rebuttal_id TEXT NOT NULL,
        source_finding_fingerprint TEXT NOT NULL,
        source_pr_number INTEGER NOT NULL,
        source_author TEXT NOT NULL,
        scope_json TEXT NOT NULL,
        verification_json TEXT NOT NULL,
        status TEXT NOT NULL,
        approved_by TEXT,
        approved_at REAL,
        expires_at REAL,
        suppression_count INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS invariant_suppressions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        invariant_id TEXT NOT NULL,
        finding_fingerprint TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        file_path TEXT NOT NULL,
        line_start INTEGER NOT NULL,
        reason TEXT NOT NULL,
        recorded_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rebuttals_repo ON rebuttals(repo, pr_number, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_invariants_repo_status ON project_invariants(repo, status)",
    "CREATE INDEX IF NOT EXISTS idx_suppressions_run ON invariant_suppressions(run_id)",
)

_V4_INVARIANT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("language", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("category", "TEXT NOT NULL DEFAULT 'security'"),
    ("source_finding_id", "TEXT"),
    ("evidence_locations_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("evidence_fingerprint", "TEXT NOT NULL DEFAULT ''"),
    ("source_commit_sha", "TEXT"),
    ("verifier_version", "TEXT NOT NULL DEFAULT 'evpi-v1'"),
    ("last_validated_at", "REAL"),
    ("revalidation_required", "INTEGER NOT NULL DEFAULT 0"),
    ("invalidation_reason", "TEXT"),
)

_V4_SUPPRESSION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("verification_status", "TEXT NOT NULL DEFAULT 'VERIFIED'"),
    ("code_fingerprint", "TEXT NOT NULL DEFAULT ''"),
    ("source_commit_sha", "TEXT"),
)

_V4_TABLES_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS invariant_audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        invariant_id TEXT NOT NULL,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL DEFAULT 0,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT 'system',
        verification_status TEXT NOT NULL DEFAULT '',
        code_fingerprint TEXT NOT NULL DEFAULT '',
        commit_sha TEXT,
        detail TEXT NOT NULL DEFAULT '',
        recorded_at REAL NOT NULL
    )
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_inv_audit_inv "
        "ON invariant_audit_log(invariant_id, recorded_at DESC)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_inv_audit_repo "
        "ON invariant_audit_log(repo, recorded_at DESC)"
    ),
)


def _add_missing_columns(
    conn: sqlite3.Connection,
    table_name: str,
    columns: tuple[tuple[str, str], ...],
) -> None:
    existing = {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
    for col_name, col_type in columns:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}")


def probe_fts5(conn: sqlite3.Connection) -> bool:
    """Return True if SQLite FTS5 virtual tables are supported at runtime."""
    try:
        conn.execute("CREATE VIRTUAL TABLE temp._fts5_probe USING fts5(content)")
        conn.execute("DROP TABLE temp._fts5_probe")
        return True
    except sqlite3.OperationalError:
        return False


def apply_migrations(conn: sqlite3.Connection) -> tuple[int, bool]:
    """Ensure schema is migrated to ``SCHEMA_VERSION`` and return ``(version, fts5)``."""
    fts5 = probe_fts5(conn)
    row = conn.execute("PRAGMA user_version").fetchone()
    current = int(row[0]) if row else 0
    if current > SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema version {current} is newer than supported {SCHEMA_VERSION}."
        )
    if current < SCHEMA_VERSION:
        conn.execute("BEGIN IMMEDIATE")
        try:
            if current < 1:
                for ddl in _CORE_TABLES_DDL:
                    conn.execute(ddl)
                if fts5:
                    conn.execute(
                        "CREATE VIRTUAL TABLE IF NOT EXISTS repo_docs_fts "
                        "USING fts5(doc_id UNINDEXED, repo UNINDEXED, heading, content)"
                    )
            if current < 2:
                for ddl in _V2_TABLES_DDL:
                    conn.execute(ddl)
            if current < 3:
                for ddl in _V3_TABLES_DDL:
                    conn.execute(ddl)
            if current < 4:
                _add_missing_columns(conn, "project_invariants", _V4_INVARIANT_COLUMNS)
                _add_missing_columns(conn, "invariant_suppressions", _V4_SUPPRESSION_COLUMNS)
                for ddl in _V4_TABLES_DDL:
                    conn.execute(ddl)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        current = SCHEMA_VERSION
    return current, fts5
