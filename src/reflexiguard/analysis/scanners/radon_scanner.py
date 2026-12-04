"""Deterministic Radon cyclomatic complexity scanner wrapper."""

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


class RadonScanner:
    """Wrapper invoking `python -m radon cc -j` with shell=False."""

    name = "radon"
    version = "6.0.1"
    ruleset_version = "radon-cc-v1"

    def __init__(
        self,
        *,
        complexity_threshold: int = 10,
        python_executable: str | None = None,
    ) -> None:
        self._threshold = max(2, complexity_threshold)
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
        cmd = [self._python, "-m", "radon", "cc", "-j", *py_files]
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
                    error="Radon exceeded timeout.",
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
                    error=f"Invalid JSON from radon: {exc}",
                ),
                reason="invalid_json_output",
            )

        findings, has_errors = _parse_radon_payload(
            payload,
            context.workdir,
            threshold=self._threshold,
        )
        return ScannerRunResult(
            scanner=self.name,
            status=ScannerStatus.PARTIAL if has_errors else ScannerStatus.SUCCESS,
            scan=ScanResult(
                scanner=self.name,
                scanner_version=self.version,
                ruleset_version=self.ruleset_version,
                findings=tuple(findings),
                duration_sec=out.duration_sec,
                error="Syntax error in one or more files during radon analysis"
                if has_errors
                else None,
            ),
            reason="radon_file_parse_error" if has_errors else None,
        )


def _parse_radon_payload(
    payload: dict[str, Any],
    workdir: Path,
    *,
    threshold: int,
) -> tuple[list[Finding], bool]:
    findings: list[Finding] = []
    has_errors = False
    for raw_file, blocks in payload.items():
        if isinstance(blocks, dict) and "error" in blocks:
            has_errors = True
            continue
        if not isinstance(blocks, list):
            continue
        rel_file = normalize_scanner_path(str(raw_file), workdir)
        for block in blocks:
            complexity = int(block.get("complexity") or 0)
            if complexity < threshold:
                continue
            line_start = int(block.get("lineno") or 1)
            line_end = int(block.get("endline") or line_start)
            name = str(block.get("name") or "<block>")
            rank = str(block.get("rank") or "C")
            severity = Severity.HIGH if complexity >= 35 else Severity.MEDIUM
            evidence = read_line_evidence(workdir, rel_file, line_start)
            findings.append(
                build_scanner_finding(
                    scanner="radon",
                    rule_id=f"RADON:CC-{rank}",
                    category="complexity",
                    severity=severity,
                    file_path=rel_file,
                    line_start=line_start,
                    line_end=line_end,
                    evidence=evidence,
                    message=(
                        f"Cyclomatic complexity of `{name}` is {complexity} (rank {rank}, "
                        f"threshold {threshold}); consider decomposing helper branches."
                    ),
                    suggested_fix="Extract cohesive helper functions to reduce branch depth.",
                    confidence=0.9,
                )
            )
    return findings, has_errors
