"""Deterministic Ruff static linter wrapper."""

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

_SECURITY_PREFIXES = ("S", "BLE", "B")


def _map_ruff_severity(code: str) -> Severity:
    upper = code.upper()
    if upper.startswith("S"):
        return Severity.HIGH
    if upper.startswith(("F", "B", "E9")):
        return Severity.MEDIUM
    return Severity.LOW


def _map_ruff_category(code: str) -> str:
    upper = code.upper()
    if upper.startswith(_SECURITY_PREFIXES):
        return "security" if upper.startswith("S") else "bug_risk"
    if upper.startswith(("C90", "PLR")):
        return "complexity"
    return "lint"


class RuffScanner:
    """Wrapper invoking `python -m ruff check --output-format=json` with shell=False."""

    name = "ruff"
    version = "0.17.6"
    ruleset_version = "ruff-default-v1"

    def __init__(self, python_executable: str | None = None) -> None:
        self._python = python_executable or sys.executable

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        py_files = [
            f
            for f in context.target_files
            if f.lower().endswith((".py", ".pyi")) and (context.workdir / f).is_file()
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
        cmd = [
            self._python,
            "-m",
            "ruff",
            "check",
            "--no-fix",
            "--no-cache",
            "--output-format=json",
            *py_files,
        ]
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
                    error="Ruff exceeded timeout.",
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
            raw_items: list[dict[str, Any]] = json.loads(out.stdout or "[]")
        except json.JSONDecodeError as exc:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.FAILED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=out.duration_sec,
                    error=f"Invalid JSON from ruff: {exc}",
                ),
                reason="invalid_json_output",
            )

        findings = _parse_ruff_items(raw_items, context.workdir)
        return ScannerRunResult(
            scanner=self.name,
            status=ScannerStatus.SUCCESS,
            scan=ScanResult(
                scanner=self.name,
                scanner_version=self.version,
                ruleset_version=self.ruleset_version,
                findings=tuple(findings),
                duration_sec=out.duration_sec,
            ),
        )


def _parse_ruff_items(items: list[dict[str, Any]], workdir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for item in items:
        code = str(item.get("code") or "RUFF")
        filename = normalize_scanner_path(str(item.get("filename") or ""), workdir)
        loc = item.get("location") or {}
        end_loc = item.get("end_location") or {}
        line_start = int(loc.get("row") or 1)
        line_end = int(end_loc.get("row") or line_start)
        evidence = read_line_evidence(workdir, filename, line_start)
        message = str(item.get("message") or f"Ruff diagnostic {code}")
        fix_info = item.get("fix")
        suggested_fix = str(fix_info.get("message") or "") if isinstance(fix_info, dict) else ""

        findings.append(
            build_scanner_finding(
                scanner="ruff",
                rule_id=f"RUFF:{code}",
                category=_map_ruff_category(code),
                severity=_map_ruff_severity(code),
                file_path=filename,
                line_start=line_start,
                line_end=line_end,
                evidence=evidence,
                message=message,
                suggested_fix=suggested_fix,
                confidence=0.92,
            )
        )
    return findings
