"""Deterministic detect-secrets scanner wrapper with strict secret redaction."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from reflexiguard.analysis.scanners import (
    ScannerContext,
    ScannerRunResult,
    ScannerStatus,
    build_scanner_finding,
    normalize_scanner_path,
    run_subprocess_bounded,
)
from reflexiguard.core.models import Finding, ScanResult, Severity


class SecretsScanner:
    """Wrapper invoking `python -m detect_secrets scan` with shell=False and no raw secret echo."""

    name = "detect-secrets"
    version = "1.5.0"
    ruleset_version = "detect-secrets-v1"

    def __init__(self, python_executable: str | None = None) -> None:
        self._python = python_executable or sys.executable

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        existing_files = [f for f in context.target_files if (context.workdir / f).is_file()]
        if not existing_files:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.SKIPPED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=0.0,
                ),
                reason="no_target_files",
            )

        timeout_sec = context.timeouts.scanner_timeout("detect-secrets")
        cmd = [self._python, "-m", "detect_secrets", "scan", *existing_files]
        out = await run_subprocess_bounded(
            cmd,
            cwd=context.workdir,
            timeout_sec=timeout_sec,
            deadline=context.deadline,
        )
        if out.timed_out:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.TIMEOUT,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=out.duration_sec,
                    timed_out=True,
                    error="detect-secrets exceeded timeout.",
                ),
                reason="scanner_timeout",
            )

        if out.returncode != 0:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.FAILED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=out.duration_sec,
                    error=(out.stderr or out.stdout or f"exit {out.returncode}")[:400],
                ),
                reason="scanner_exit_error",
            )

        try:
            payload: dict[str, Any] = json.loads(out.stdout or "{}")
        except json.JSONDecodeError as exc:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.FAILED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=out.duration_sec,
                    error=f"Invalid JSON from detect-secrets: {exc}",
                ),
                reason="invalid_json_output",
            )

        findings = _parse_secrets_results(payload, context.workdir)
        return ScannerRunResult(
            scanner=self.name,
            status=ScannerStatus.SUCCESS,
            scan=ScanResult(
                scanner=self.name,
                scanner_version=str(payload.get("version") or self.version),
                ruleset_version=self.ruleset_version,
                findings=tuple(findings),
                duration_sec=out.duration_sec,
            ),
        )


def _parse_secrets_results(payload: dict[str, Any], workdir: Path) -> list[Finding]:
    findings: list[Finding] = []
    results = payload.get("results") or {}
    for raw_file, entries in results.items():
        rel_file = normalize_scanner_path(str(raw_file), workdir)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            secret_type = str(entry.get("type") or "Secret")
            line_no = int(entry.get("line_number") or 1)
            hashed = str(entry.get("hashed_secret") or "")[:12]
            # Never read or embed source line content for secret findings
            redacted_evidence = f"[REDACTED {secret_type}] hash={hashed}"
            findings.append(
                build_scanner_finding(
                    scanner="detect-secrets",
                    rule_id=f"SECRET:{secret_type.replace(' ', '_')}",
                    category="secret_exposure",
                    severity=Severity.CRITICAL,
                    file_path=rel_file,
                    line_start=line_no,
                    line_end=line_no,
                    evidence=redacted_evidence,
                    message=(
                        f"Potential hardcoded credential ({secret_type}) detected on line "
                        f"{line_no}. Remove the secret and rotate affected credentials."
                    ),
                    suggested_fix="Move credential to environment variables or a secret manager.",
                    cwe="CWE-798",
                    confidence=0.95 if bool(entry.get("is_verified")) else 0.85,
                )
            )
    return findings
