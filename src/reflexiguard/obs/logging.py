"""Secret-redacting structured JSONL logger for ReflexiGuard V2."""

from __future__ import annotations

import json
import re
import threading
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ghp_[A-Za-z0-9]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
    re.compile(r"gho_[A-Za-z0-9]{16,}"),
    re.compile(r"ghs_[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{12,}", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b(api[_-]?key|token|secret|password|authorization)\b\s*[:=]\s*['\"]?([^\s'\",;]{6,})"
    ),
)


def redact_secrets(text: str) -> str:
    """Mask potential secrets and credential values before logging or caching."""
    masked = text
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 2:
            masked = pat.sub(r"\1=***REDACTED***", masked)
        else:
            masked = pat.sub("***REDACTED***", masked)
    return masked


def sanitize_value(value: Any) -> Any:
    """Recursively redact strings in structured log payloads."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {str(k): sanitize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_value(v) for v in value]
    return value


class StructuredLogger:
    """Thread-safe JSONL event logger that scrubs secrets from all fields."""

    def __init__(
        self,
        log_path: Path | None,
        *,
        run_id: str,
        pr: str = "",
        head_sha: str = "",
        max_records: int | None = 1000,
    ) -> None:
        if max_records is not None and max_records < 0:
            raise ValueError("max_records must be >= 0 or None.")
        self.log_path = log_path
        self.run_id = run_id
        self.pr = pr
        self.head_sha = head_sha
        self.max_records = max_records
        self._lock = threading.Lock()
        self.records: deque[dict[str, Any]] = deque(maxlen=max_records)
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, level: str, event: str, **fields: Any) -> dict[str, Any]:
        """Emit one secret-redacted JSONL record."""
        record: dict[str, Any] = {
            "ts_utc": datetime.now(UTC).isoformat(),
            "run_id": self.run_id,
            "pr": self.pr,
            "head_sha": self.head_sha,
            "level": level.upper(),
            "event": event,
            "fields": sanitize_value(fields),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            self.records.append(record)
            if self.log_path is not None:
                with self.log_path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
        return record
