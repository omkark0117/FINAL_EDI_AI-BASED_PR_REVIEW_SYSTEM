"""Phase 2 tests for secret-redacting logging, metrics, and perf reports."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reflexiguard.obs.logging import StructuredLogger, redact_secrets
from reflexiguard.obs.metrics import MetricsCollector
from reflexiguard.obs.report import write_perf_report


@pytest.mark.unit
def test_structured_logger_redacts_secrets(tmp_path: Path) -> None:
    log_file = tmp_path / "run.jsonl"
    logger = StructuredLogger(log_file, run_id="run-1", pr="o/r#5", head_sha="abc")

    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"
    fake_pat = "github_" + "pat_" + "00001111222233334444"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    rec = logger.log(
        "info",
        "github_fetch",
        headers={"Authorization": f"Bearer {fake_gh}", "x": fake_pat},
        aws=fake_aws,
        note="pass" + "word=supersecretvalue",
    )

    serialized = json.dumps(rec)
    assert fake_gh not in serialized
    assert fake_pat not in serialized
    assert fake_aws not in serialized
    assert "supersecretvalue" not in serialized
    assert "***REDACTED***" in serialized

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["run_id"] == "run-1"
    pem = "-----BEGIN " + "PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----"
    assert "PRIVATE KEY" not in redact_secrets(pem)


@pytest.mark.unit
def test_metrics_collector_and_perf_report(tmp_path: Path) -> None:
    m = MetricsCollector("run/42")
    m.record_timing("llm_load_sec", 3.0)
    m.record_timing("llm_prompt_eval_sec", 10.0)
    m.record_timing("llm_gen_sec", 4.0)
    m.record_timing("total_review_sec", 20.0)
    m.increment("cache_hits", 3)
    m.increment("cache_misses", 1)
    m.increment("generated_tokens", 40)
    m.set_gauge("available_ram_min_gib", 1.65)

    assert m.cache_hit_rate() == 0.75
    assert m.tokens_per_sec() == 10.0

    snap = m.snapshot()
    assert snap["model_time_sec"] == 17.0
    assert snap["app_time_sec"] == 3.0
    assert snap["cache_hit_rate"] == 0.75
    assert snap["gen_tokens_per_sec"] == 10.0

    report_path = write_perf_report(
        tmp_path,
        "run/42",
        pr="owner/repo#42",
        head_sha="deadbeef",
        status="COMPLETE",
        metrics_snapshot=snap,
        resource_summary={"available_ram_min_gib": 1.65},
        decisions=[{"unit_id": "u1", "token": "ghp_" + "Z" * 20}],
    )
    assert report_path.name == "perf_run_42.json"
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["status"] == "COMPLETE"
    assert "ghp_" not in json.dumps(data)


@pytest.mark.unit
def test_structured_logger_in_memory_bound_and_jsonl(tmp_path: Path) -> None:
    default_logger = StructuredLogger(None, run_id="default")
    assert default_logger.max_records == 1000

    with pytest.raises(ValueError, match="max_records"):
        StructuredLogger(None, run_id="bad", max_records=-1)

    bounded_log = tmp_path / "bounded.jsonl"
    logger = StructuredLogger(bounded_log, run_id="run-b", max_records=3)
    for i in range(5):
        logger.log("info", f"ev_{i}", auth_header="Bearer " + "X" * 20)

    assert len(logger.records) == 3
    assert [r["event"] for r in logger.records] == ["ev_2", "ev_3", "ev_4"]
    jsonl_lines = bounded_log.read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 5
    assert all("Bearer" not in line and "***REDACTED***" in line for line in jsonl_lines)

    zero_log = tmp_path / "zero.jsonl"
    zero_logger = StructuredLogger(zero_log, run_id="run-z", max_records=0)
    zero_logger.log("info", "only_disk", idx=1)
    assert len(zero_logger.records) == 0
    assert len(zero_log.read_text(encoding="utf-8").splitlines()) == 1
