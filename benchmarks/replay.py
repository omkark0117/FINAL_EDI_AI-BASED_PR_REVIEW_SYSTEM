"""Deterministic benchmark loader, hash verifier, and replay harness.

Enforces sealed-test split isolation: ``sealed_test`` cannot be loaded or
replayed during dev/val iteration unless ``allow_sealed_test=True`` is
explicitly passed for the final evaluation report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

SplitName = Literal["dev", "val", "sealed_test"]

DEFAULT_BENCHMARKS_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET_DIR = DEFAULT_BENCHMARKS_DIR / "dataset"
DEFAULT_MANIFEST_PATH = DEFAULT_BENCHMARKS_DIR / "manifest.json"
DEFAULT_REPLAY_DIR = DEFAULT_BENCHMARKS_DIR / "replay_cache"


class SealedTestAccessError(PermissionError):
    """Raised when attempting to access sealed_test without explicit opt-in."""


class BenchmarkIntegrityError(ValueError):
    """Raised when benchmark files fail schema or SHA-256 verification."""


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    split: SplitName
    category: str
    meta: dict[str, Any]
    pr_diff: str
    expected: dict[str, Any]
    content_sha256: str


def _normalize_text(text: str) -> bytes:
    return text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def compute_case_sha256(case_dir: Path) -> str:
    """Compute a deterministic LF-normalized SHA-256 over meta, diff, and expected."""
    hasher = hashlib.sha256()
    for name in ("meta.json", "pr.diff", "expected.json"):
        file_path = case_dir / name
        if not file_path.is_file():
            raise BenchmarkIntegrityError(f"Missing required benchmark file: {file_path}")
        hasher.update(name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(_normalize_text(file_path.read_text(encoding="utf-8")))
        hasher.update(b"\0")
    return hasher.hexdigest()


def compute_dataset_sha256(case_hashes: dict[str, str]) -> str:
    """Compute aggregate SHA-256 across sorted (case_id, case_hash) pairs."""
    hasher = hashlib.sha256()
    for case_id in sorted(case_hashes):
        hasher.update(f"{case_id}:{case_hashes[case_id]}\n".encode())
    return hasher.hexdigest()


def verify_manifest(
    dataset_dir: Path = DEFAULT_DATASET_DIR,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    """Verify every case hash, split membership, and aggregate dataset hash."""
    if not manifest_path.is_file():
        raise BenchmarkIntegrityError(f"Manifest not found: {manifest_path}")
    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    cases_meta: dict[str, Any] = manifest.get("cases", {})
    if not cases_meta:
        raise BenchmarkIntegrityError("Manifest contains zero cases.")

    actual_dirs = sorted(p.name for p in dataset_dir.iterdir() if p.is_dir())
    if sorted(cases_meta.keys()) != actual_dirs:
        raise BenchmarkIntegrityError("Dataset directories on disk do not match manifest cases.")

    computed_hashes: dict[str, str] = {}
    for case_id, entry in cases_meta.items():
        case_hash = compute_case_sha256(dataset_dir / case_id)
        if case_hash != entry.get("sha256"):
            raise BenchmarkIntegrityError(
                f"Hash mismatch for {case_id}: expected {entry.get('sha256')}, got {case_hash}"
            )
        computed_hashes[case_id] = case_hash

    agg_hash = compute_dataset_sha256(computed_hashes)
    if agg_hash != manifest.get("dataset_sha256"):
        expected_hash = manifest.get("dataset_sha256")
        raise BenchmarkIntegrityError(
            f"Aggregate dataset_sha256 mismatch: expected {expected_hash}, got {agg_hash}"
        )
    return manifest


def load_split(
    split: SplitName,
    *,
    allow_sealed_test: bool = False,
    dataset_dir: Path = DEFAULT_DATASET_DIR,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> list[BenchmarkCase]:
    """Load verified benchmark cases for a single split."""
    if split == "sealed_test" and not allow_sealed_test:
        raise SealedTestAccessError(
            "Access to 'sealed_test' is forbidden during development/tuning. "
            "Pass allow_sealed_test=True only for the final evaluation."
        )
    manifest = verify_manifest(dataset_dir=dataset_dir, manifest_path=manifest_path)
    loaded: list[BenchmarkCase] = []
    for case_id, entry in sorted(manifest["cases"].items()):
        if entry["split"] != split:
            continue
        cdir = dataset_dir / case_id
        meta = json.loads((cdir / "meta.json").read_text(encoding="utf-8"))
        diff = (cdir / "pr.diff").read_text(encoding="utf-8")
        expected = json.loads((cdir / "expected.json").read_text(encoding="utf-8"))
        loaded.append(
            BenchmarkCase(
                case_id=case_id,
                split=split,
                category=entry["category"],
                meta=meta,
                pr_diff=diff,
                expected=expected,
                content_sha256=entry["sha256"],
            )
        )
    return loaded


def run_replay_smoke(
    *,
    dataset_dir: Path = DEFAULT_DATASET_DIR,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    replay_dir: Path = DEFAULT_REPLAY_DIR,
) -> dict[str, Any]:
    """Verify benchmark integrity and smoke-check dev/val splits (never sealed_test)."""
    manifest = verify_manifest(dataset_dir=dataset_dir, manifest_path=manifest_path)
    dev_cases = load_split("dev", dataset_dir=dataset_dir, manifest_path=manifest_path)
    val_cases = load_split("val", dataset_dir=dataset_dir, manifest_path=manifest_path)
    replay_entries = 0
    if replay_dir.is_dir():
        replay_entries = sum(1 for p in replay_dir.glob("*.json"))
    return {
        "status": "ok",
        "dataset_sha256": manifest["dataset_sha256"],
        "total_cases": manifest["total_cases"],
        "dev_count": len(dev_cases),
        "val_count": len(val_cases),
        "sealed_test_count": manifest["split_counts"]["sealed_test"],
        "sealed_test_accessed": False,
        "replay_cache_entries": replay_entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="ReflexiGuard benchmark verification & replay smoke"
    )
    parser.add_argument("--smoke", action="store_true", help="Run integrity + dev/val replay smoke")
    parser.add_argument("--verify", action="store_true", help="Verify manifest hashes only")
    args = parser.parse_args()

    if args.verify:
        manifest = verify_manifest()
        summary = {
            "verified": True,
            "total_cases": manifest["total_cases"],
            "dataset_sha256": manifest["dataset_sha256"],
        }
        print(json.dumps(summary, indent=2))
        return

    res = run_replay_smoke()
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
