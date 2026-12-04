"""Performance report writer (reports/perf_<run>.json)."""

from __future__ import annotations

import json
import platform
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reflexiguard.obs.logging import sanitize_value


def _safe_filename_part(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in value)


def write_perf_report(
    output_dir: Path,
    run_id: str,
    *,
    pr: str,
    head_sha: str,
    status: str,
    metrics_snapshot: dict[str, Any],
    resource_summary: dict[str, Any] | None = None,
    decisions: list[dict[str, Any]] | None = None,
    extra: dict[str, Any] | None = None,
) -> Path:
    """Write a secret-sanitized ``perf_<run>.json`` report atomically."""
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / f"perf_{_safe_filename_part(run_id)}.json"
    tmp_path = output_dir / f".perf_{_safe_filename_part(run_id)}.tmp"

    payload: dict[str, Any] = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "run_id": run_id,
        "pr": pr,
        "head_sha": head_sha,
        "status": status,
        "machine": {
            "platform": platform.platform(),
            "processor": platform.processor(),
        },
        "metrics": sanitize_value(metrics_snapshot),
        "resources": sanitize_value(resource_summary or {}),
        "decisions": sanitize_value(decisions or []),
        "extra": sanitize_value(extra or {}),
    }
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(target)
    return target
