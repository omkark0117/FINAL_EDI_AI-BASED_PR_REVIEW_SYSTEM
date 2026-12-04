"""Phase 2 tests for SQLite WAL store, migrations, cache invalidation, and concurrency."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from reflexiguard.cache.keys import (
    CacheKeyComponents,
    build_cache_key,
    canonical_model_params_hash,
    explain_invalidation,
    normalize_newlines,
    sha256_text,
)
from reflexiguard.cache.migrations import SCHEMA_VERSION
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.core.errors import CacheIntegrityError


@pytest.mark.unit
def test_cache_key_newline_normalization_and_invalidation() -> None:
    crlf = "def f():\r\n    return 1\r\n"
    lf = "def f():\n    return 1\n"
    assert normalize_newlines(crlf) == lf
    assert sha256_text(crlf) == sha256_text(lf)

    base = CacheKeyComponents(
        content_hash=sha256_text(lf),
        dep_context_hash="dep1",
        analyzer_name_version="ruff:0.17.6",
        ruleset_version="v1",
        prompt_version="p1",
        model_id_digest="3b:abc",
        model_params_hash=canonical_model_params_hash(num_ctx=4096, temperature=0.0, seed=42),
        repo_policy_hash="pol1",
    )
    base_key = build_cache_key(base)

    # Every single component change must invalidate the key and report the exact reason
    mutations = {
        "content_hash": "changed-content",
        "dep_context_hash": "dep2",
        "analyzer_name_version": "ruff:0.18.0",
        "ruleset_version": "v2",
        "prompt_version": "p2",
        "model_id_digest": "3b:def",
        "model_params_hash": canonical_model_params_hash(num_ctx=2048, temperature=0.0, seed=42),
        "repo_policy_hash": "pol2",
    }
    for field_name, new_val in mutations.items():
        mutated = CacheKeyComponents(**{**base.__dict__, field_name: new_val})
        assert build_cache_key(mutated) != base_key
        assert explain_invalidation(base, mutated) == (field_name,)


@pytest.mark.unit
def test_sqlite_store_migrations_ttl_dismissal_and_fts5(tmp_path: Path) -> None:
    now = {"t": 1000.0}
    db_path = tmp_path / "rg.db"

    with SQLiteStore(db_path, clock=lambda: now["t"]) as store:
        assert store.schema_version == SCHEMA_VERSION

        # File hashes
        store.upsert_file_hash(
            repo="o/r", head_sha="sha1", path="app.py", content_sha256="c1", ast_sha256="a1"
        )
        fh = store.get_file_hash(repo="o/r", head_sha="sha1", path="app.py")
        assert fh is not None and fh["ast_sha256"] == "a1"

        # Scan result TTL
        store.put_scan_result(
            cache_key="k1",
            unit_id="u1",
            scanner="ruff",
            result_payload={"findings": []},
            ttl_sec=60.0,
        )
        assert store.get_scan_result("k1") == {"findings": []}
        now["t"] += 61.0
        assert store.get_scan_result("k1") is None

        # LLM finding reuse requires validated=True, not dismissed, within TTL
        store.put_llm_findings(
            cache_key="k-unval",
            unit_id="u1",
            model="qwen2.5-coder:3b",
            prompt_version="p1",
            findings=[{"msg": "bad"}],
            validated=False,
            ttl_sec=300.0,
        )
        assert store.get_llm_findings("k-unval") is None

        store.put_llm_findings(
            cache_key="k-val",
            unit_id="u1",
            model="qwen2.5-coder:3b",
            prompt_version="p1",
            findings=[{"msg": "real"}],
            validated=True,
            ttl_sec=300.0,
        )
        assert store.get_llm_findings("k-val") == [{"msg": "real"}]
        store.dismiss_llm_finding("k-val")
        assert store.get_llm_findings("k-val") is None

        # Model perf, runs, decisions, outcomes, metrics, published findings, repo docs
        store.record_model_perf(
            model="qwen2.5-coder:3b",
            quant="Q4_K_M",
            num_ctx=4096,
            num_thread=8,
            backend="cpu",
            load_sec=3.8,
            prompt_tok_per_sec=44.9,
            gen_tok_per_sec=9.8,
            peak_rss_mib=2200.0,
        )
        perf = store.query_model_perf(
            model="qwen2.5-coder:3b", quant="Q4_K_M", num_ctx=4096, num_thread=8, backend="cpu"
        )
        assert len(perf) == 1 and perf[0]["prompt_tok_per_sec"] == 44.9

        store.record_run(
            run_id="r1",
            repo="o/r",
            pr_number=1,
            head_sha="sha1",
            status="COMPLETE",
            summary_payload={"findings": 0},
            started_at=1000.0,
            finished_at=1005.0,
        )
        store.record_decision(run_id="r1", unit_id="u1", decision_payload={"arm": "A1"})
        store.record_outcome(finding_fingerprint="fp1", repo="o/r", action="resolved", source="gh")
        store.record_metric(run_id="r1", metric_name="total_sec", metric_value=5.0)
        store.upsert_published_finding(
            fingerprint="fp1",
            repo="o/r",
            pr_number=1,
            comment_id=99,
            body_sha256="b1",
            head_sha="sha1",
            status="active",
        )
        assert len(store.list_published_findings(repo="o/r", pr_number=1)) == 1
        store.upsert_repo_policy(repo="o/r", policy_hash="ph1", policy_payload={"strict": True})

        store.upsert_repo_doc(
            doc_id="d1",
            repo="o/r",
            path="SECURITY.md",
            heading="SQL Queries",
            content="Always use parameterized SQL queries to prevent SQL injection.",
            content_sha256="doc1",
        )
        hits = store.search_repo_docs(repo="o/r", query="parameterized SQL")
        assert len(hits) == 1 and hits[0]["path"] == "SECURITY.md"


@pytest.mark.unit
def test_sqlite_store_corrupt_db_raises_integrity_error(tmp_path: Path) -> None:
    bad_db = tmp_path / "corrupt.db"
    bad_db.write_bytes(b"this is definitely not a valid sqlite database file" * 8)
    with pytest.raises((CacheIntegrityError, sqlite3.DatabaseError)):
        SQLiteStore(bad_db)


@pytest.mark.unit
def test_sqlite_store_reopen_idempotent_and_rejects_newer_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "reopen.db"
    with SQLiteStore(db_path) as s1:
        assert s1.schema_version == SCHEMA_VERSION
    with SQLiteStore(db_path) as s2:
        assert s2.schema_version == SCHEMA_VERSION

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="newer than supported"):
        SQLiteStore(db_path)


@pytest.mark.unit
def test_sqlite_store_fts5_fallback_and_migration_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("reflexiguard.cache.migrations.probe_fts5", lambda _c: False)
    db_path = tmp_path / "no_fts5.db"
    with SQLiteStore(db_path) as store:
        assert store.fts5_available is False
        store.upsert_repo_doc(
            doc_id="d1",
            repo="o/r",
            path="README.md",
            heading="Rules",
            content="Always validate inputs",
            content_sha256="h1",
        )
        hits = store.search_repo_docs(repo="o/r", query="validate")
        assert len(hits) == 1 and hits[0]["doc_id"] == "d1"


@pytest.mark.unit
def test_migrations_probe_failure_and_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    from reflexiguard.cache import migrations

    class _BadConn:
        def execute(self, *_args: object, **_kwargs: object) -> None:
            raise sqlite3.OperationalError("no fts5")

    assert migrations.probe_fts5(_BadConn()) is False  # type: ignore[arg-type]

    conn = sqlite3.connect(":memory:")
    monkeypatch.setattr(migrations, "_CORE_TABLES_DDL", ("INVALID SQL SYNTAX",))
    with pytest.raises(sqlite3.OperationalError):
        migrations.apply_migrations(conn)
    conn.close()


@pytest.mark.unit
def test_sqlite_store_concurrent_writers_race_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.db"
    with SQLiteStore(db_path) as store:

        def _worker(worker_id: int) -> None:
            for j in range(15):
                store.upsert_file_hash(
                    repo="o/r",
                    head_sha="sha1",
                    path=f"file_{worker_id}_{j}.py",
                    content_sha256=f"h_{worker_id}_{j}",
                )
                store.record_metric(
                    run_id=f"run_{worker_id}",
                    metric_name="unit_ms",
                    metric_value=float(j),
                )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(8)))

        for w in range(8):
            row = store.get_file_hash(repo="o/r", head_sha="sha1", path=f"file_{w}_14.py")
            assert row is not None and row["content_sha256"] == f"h_{w}_14"


@pytest.mark.unit
def test_sqlite_store_concurrent_readers_and_writers(tmp_path: Path) -> None:
    db_path = tmp_path / "rw_concurrent.db"
    store = SQLiteStore(db_path)
    try:
        store.upsert_file_hash(repo="o/r", head_sha="sha1", path="shared.py", content_sha256="init")
        store.put_scan_result(
            cache_key="shared-scan",
            unit_id="u1",
            scanner="ruff",
            result_payload={"ok": True},
            ttl_sec=600.0,
        )
        store.upsert_repo_doc(
            doc_id="doc-shared",
            repo="o/r",
            path="SECURITY.md",
            heading="Auth",
            content="Always verify tokens",
            content_sha256="d1",
        )

        def _writer(wid: int) -> None:
            for i in range(25):
                store.upsert_file_hash(
                    repo="o/r",
                    head_sha="sha1",
                    path="shared.py",
                    content_sha256=f"w{wid}-{i}",
                )
                store.record_model_perf(
                    model="qwen2.5-coder:3b",
                    quant="Q4_K_M",
                    num_ctx=4096,
                    num_thread=8,
                    backend="cpu",
                    load_sec=3.0,
                    prompt_tok_per_sec=40.0 + i,
                    gen_tok_per_sec=9.0,
                    peak_rss_mib=2100.0,
                )

        def _reader(_rid: int) -> list[bool]:
            checks: list[bool] = []
            for _ in range(30):
                fh = store.get_file_hash(repo="o/r", head_sha="sha1", path="shared.py")
                scan = store.get_scan_result("shared-scan")
                perf = store.query_model_perf(
                    model="qwen2.5-coder:3b",
                    quant="Q4_K_M",
                    num_ctx=4096,
                    num_thread=8,
                    backend="cpu",
                )
                docs = store.search_repo_docs(repo="o/r", query="tokens")
                checks.append(
                    fh is not None
                    and scan == {"ok": True}
                    and isinstance(perf, list)
                    and len(docs) == 1
                )
            return checks

        with ThreadPoolExecutor(max_workers=8) as pool:
            writer_futs = [pool.submit(_writer, i) for i in range(4)]
            reader_futs = [pool.submit(_reader, i) for i in range(4)]
            for wf in writer_futs:
                wf.result()
            for rf in reader_futs:
                assert all(rf.result())
    finally:
        store.close()
        # Idempotent close check
        store.close()


@pytest.mark.unit
def test_sqlite_v1_migrates_to_v2_and_webhook_deliveries(tmp_path: Path) -> None:
    from reflexiguard.cache.migrations import _CORE_TABLES_DDL

    db_path = tmp_path / "v1_upgrade.db"
    conn = sqlite3.connect(str(db_path))
    for ddl in _CORE_TABLES_DDL:
        conn.execute(ddl)
    conn.execute(
        "INSERT INTO file_hashes(repo, head_sha, path, content_sha256, ast_sha256, updated_at) "
        "VALUES ('o/r', 's1', 'a.py', 'c1', NULL, 100.0)"
    )
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    with SQLiteStore(db_path) as store:
        assert store.schema_version == SCHEMA_VERSION
        assert store.get_file_hash(repo="o/r", head_sha="s1", path="a.py") is not None
        claimed, _ = store.claim_webhook_delivery(
            delivery_id="d-mig-1",
            event_type="pull_request",
            action="opened",
            repo="o/r",
            pr_number=1,
            head_sha="s1",
        )
        assert claimed is True
        dup, existing = store.claim_webhook_delivery(
            delivery_id="d-mig-1",
            event_type="pull_request",
            action="opened",
            repo="o/r",
            pr_number=1,
            head_sha="s1",
        )
        assert dup is False and existing is not None and existing["status"] == "queued"
        health = store.check_health()
        assert health["ok"] is True and health["deliveries_count"] == 1
