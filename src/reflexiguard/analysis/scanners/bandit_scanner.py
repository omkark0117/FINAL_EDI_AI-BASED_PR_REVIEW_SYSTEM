"""Deterministic Bandit security scanner wrapper."""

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
    read_line_evidence,
    run_subprocess_bounded,
)
from reflexiguard.core.models import Finding, ScanResult, Severity


def _map_bandit_severity(raw: str) -> Severity:
    val = raw.upper()
    if val == "HIGH":
        return Severity.HIGH
    if val == "MEDIUM":
        return Severity.MEDIUM
    return Severity.LOW


def _map_bandit_confidence(raw: str) -> float:
    val = raw.upper()
    if val == "HIGH":
        return 0.92
    if val == "MEDIUM":
        return 0.75
    return 0.55


class BanditScanner:
    """Wrapper invoking `python -m bandit -f json -q` with shell=False."""

    name = "bandit"
    version = "1.9.4"
    ruleset_version = "bandit-default-v1"

    def __init__(self, python_executable: str | None = None) -> None:
        self._python = python_executable or sys.executable

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        py_files = [
            f
            for f in context.target_files
            if f.lower().endswith(".py") and (context.workdir / f).is_file()
        ]
        if not py_files:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.SKIPPED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=0.0,
                ),
                reason="no_python_targets",
            )

        timeout_sec = context.timeouts.scanner_timeout(self.name)
        cmd = [self._python, "-m", "bandit", "-f", "json", "-q", *py_files]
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
                    error="Bandit exceeded timeout.",
                ),
                reason="scanner_timeout",
            )

        if out.returncode not in (0, 1):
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
                    error=f"Invalid JSON from bandit: {exc}",
                ),
                reason="invalid_json_output",
            )

        findings = _parse_bandit_results(payload, context.workdir)
        errors = payload.get("errors") or []
        status = ScannerStatus.PARTIAL if errors else ScannerStatus.SUCCESS
        reason = "bandit_file_parse_errors" if errors else None
        return ScannerRunResult(
            scanner=self.name,
            status=status,
            scan=ScanResult(
                scanner=self.name,
                scanner_version=self.version,
                ruleset_version=self.ruleset_version,
                findings=tuple(findings),
                duration_sec=out.duration_sec,
                error=f"{len(errors)} file parse errors in bandit" if errors else None,
            ),
            reason=reason,
        )


def _parse_bandit_results(payload: dict[str, Any], workdir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for item in payload.get("results") or []:
        test_id = str(item.get("test_id") or "B000")
        test_name = str(item.get("test_name") or "")
        filename = normalize_scanner_path(str(item.get("filename") or ""), workdir)
        line_start = int(item.get("line_number") or 1)
        line_range = item.get("line_range") or [line_start]
        line_end = int(max(line_range)) if line_range else line_start
        evidence = read_line_evidence(workdir, filename, line_start)
        cwe_obj = item.get("issue_cwe")
        cwe = f"CWE-{cwe_obj['id']}" if isinstance(cwe_obj, dict) and cwe_obj.get("id") else None
        message = str(item.get("issue_text") or test_name or f"Bandit {test_id}")

        findings.append(
            build_scanner_finding(
                scanner="bandit",
                rule_id=f"BANDIT:{test_id}",
                category="security",
                severity=_map_bandit_severity(str(item.get("issue_severity") or "LOW")),
                file_path=filename,
                line_start=line_start,
                line_end=line_end,
                evidence=evidence,
                message=message,
                cwe=cwe,
                confidence=_map_bandit_confidence(str(item.get("issue_confidence") or "MEDIUM")),
            )
        )
    return findings
