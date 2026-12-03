"""Phase 1 unit tests for Benchmark Dataset v0 and sealed-test isolation."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from benchmarks.replay import (
    DEFAULT_DATASET_DIR,
    DEFAULT_MANIFEST_PATH,
    BenchmarkIntegrityError,
    SealedTestAccessError,
    load_split,
    run_replay_smoke,
    verify_manifest,
)


@pytest.mark.unit
def test_v0_manifest_hashes_and_split_counts() -> None:
    manifest = verify_manifest()
    assert manifest["total_cases"] >= 30
    assert manifest["total_cases"] == 35
    assert manifest["split_counts"] == {"dev": 14, "val": 7, "sealed_test": 14}


@pytest.mark.unit
def test_sealed_test_is_blocked_by_default() -> None:
    with pytest.raises(SealedTestAccessError):
        load_split("sealed_test")

    dev_cases = load_split("dev")
    val_cases = load_split("val")
    assert len(dev_cases) == 14
    assert len(val_cases) == 7
    assert all(c.split == "dev" for c in dev_cases)
    assert all(c.split == "val" for c in val_cases)


@pytest.mark.unit
def test_replay_smoke_never_touches_sealed_test() -> None:
    res = run_replay_smoke()
    assert res["status"] == "ok"
    assert res["sealed_test_accessed"] is False
    assert res["dev_count"] == 14
    assert res["val_count"] == 7


@pytest.mark.unit
def test_manifest_detects_tampered_case_hash(tmp_path: Path) -> None:
    ds_copy = tmp_path / "dataset"
    shutil.copytree(DEFAULT_DATASET_DIR, ds_copy)
    manifest_copy = tmp_path / "manifest.json"
    shutil.copy2(DEFAULT_MANIFEST_PATH, manifest_copy)

    # Tamper with one diff file
    diff_path = ds_copy / "case_001" / "pr.diff"
    diff_path.write_text(diff_path.read_text(encoding="utf-8") + "# tampered\n", encoding="utf-8")

    with pytest.raises(BenchmarkIntegrityError):
        verify_manifest(dataset_dir=ds_copy, manifest_path=manifest_copy)
