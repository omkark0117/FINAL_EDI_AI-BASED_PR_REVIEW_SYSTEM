"""Optional bounded Clang-Tidy / Clang Static Analyzer wrapper for C and C++ files."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from reflexiguard.analysis.scanners import (
    ScannerContext,
    ScannerRunResult,
    ScannerStatus,
    build_scanner_finding,
    normalize_scanner_path,
    read_line_evidence,
    run_subprocess_bounded,
)
from reflexiguard.analysis.scanners.cppcheck_scanner import is_c_cpp_path
from reflexiguard.core.models import Finding, ScanResult, Severity

_DEFAULT_CLANG_TIDY_CHECKS = (
    "-*,clang-analyzer-core.DivideZero,clang-analyzer-cplusplus.NewDelete,"
    "clang-analyzer-cplusplus.NewDeleteLeaks,clang-analyzer-security.*,"
    "cppcoreguidelines-virtual-class-destructor,bugprone-branch-clone,"
    "performance-unnecessary-value-param"
)

_DIAG_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+"
    r"(?P<level>warning|error|fatal error):\s+(?P<msg>.+?)\s+\[(?P<check>[^\]]+)\]\s*$"
)


def _classify_clang_tidy_rule(check_name: str, level: str) -> tuple[str, Severity, str | None]:
    low = check_name.strip().lower()
    if "security" in low or "newdeleteleaks" in low:
        return "security", (Severity.HIGH if level == "error" else Severity.MEDIUM), None
    if "dividezero" in low:
        return "logic", Severity.HIGH, "CWE-369"
    if "virtual-class-destructor" in low or "delete-non-virtual-dtor" in low:
        return "logic", Severity.HIGH, "CWE-404"
    if "performance-" in low:
        return "performance", Severity.LOW, None
    if low.startswith(("bugprone-", "clang-analyzer-")):
        return "logic", Severity.MEDIUM, None
    return "lint", Severity.LOW, None


def parse_clang_tidy_output(output_text: str, *, workdir: Path) -> list[Finding]:
    """Parse bounded Clang-Tidy diagnostic lines safely without shell execution."""
    findings: list[Finding] = []
    for raw_line in output_text.splitlines():
        m = _DIAG_RE.match(raw_line.strip())
        if m is None:
            continue
        raw_file = m.group("file").strip()
        try:
            line_no = max(1, int(m.group("line")))
        except ValueError:
            line_no = 1
        level = m.group("level").strip().lower()
        msg = m.group("msg").strip()
        check = m.group("check").strip()
        if check == "clang-diagnostic-error" and "file not found" in msg.lower():
            continue

        rel_path = normalize_scanner_path(raw_file, workdir)
        evidence = read_line_evidence(workdir, rel_path, line_no) or msg[:200]
        cat, sev, cwe = _classify_clang_tidy_rule(check, level)
        findings.append(
            build_scanner_finding(
                scanner="clang-tidy",
                rule_id=f"CLANG_TIDY:{check}",
                category=cat,
                severity=sev,
                file_path=rel_path,
                line_start=line_no,
                line_end=line_no,
                evidence=evidence,
                message=msg,
                cwe=cwe,
                confidence=0.86 if level in {"error", "warning"} else 0.72,
            )
        )
    return findings


class ClangTidyScanner:
    """Safe optional wrapper for Clang-Tidy & Clang Static Analyzer checks."""

    name = "clang-tidy"
    version = "optional"
    ruleset_version = "clang-tidy-v1"

    def __init__(
        self,
        executable_path: str | None = None,
        *,
        checks: str = _DEFAULT_CLANG_TIDY_CHECKS,
    ) -> None:
        self._executable = executable_path
        self._checks = checks

    def _resolve_binary(self) -> str | None:
        if self._executable is not None:
            return self._executable or None
        return shutil.which("clang-tidy")

    def _empty_result(
        self,
        *,
        status: ScannerStatus,
        reason: str,
        duration_sec: float = 0.0,
        timed_out: bool = False,
        error: str | None = None,
    ) -> ScannerRunResult:
        return ScannerRunResult(
            scanner=self.name,
            status=status,
            scan=ScanResult(
                scanner=self.name,
                scanner_version=self.version,
                ruleset_version=self.ruleset_version,
                duration_sec=duration_sec,
                timed_out=timed_out,
                error=error,
            ),
            reason=reason,
        )

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        targets = [
            f for f in context.target_files if is_c_cpp_path(f) and (context.workdir / f).is_file()
        ]
        if not targets:
            return self._empty_result(status=ScannerStatus.SKIPPED, reason="no_c_cpp_targets")

        exe = self._resolve_binary()
        if not exe:
            return self._empty_result(
                status=ScannerStatus.PARTIAL,
                reason="missing_clang_tidy_binary",
                error=(
                    "clang-tidy is not installed or not on PATH. Install LLVM/Clang "
                    "(clang-tidy) to enable Clang Static Analyzer & CppCoreGuidelines checks."
                ),
            )

        if context.resources is not None:
            adm = context.resources.admission("scanner", est_memory_gib=0.35)
            if adm.decision.value == "DENY":
                return self._empty_result(
                    status=ScannerStatus.PARTIAL,
                    reason="resource_admission_denied",
                    error=adm.reason,
                )

        timeout_sec = context.timeouts.scanner_timeout(self.name)
        cmd = [
            exe,
            f"--checks={self._checks}",
            "--quiet",
            *targets,
            "--",
            "-fsyntax-only",
            "-std=c++17",
        ]
        out = await run_subprocess_bounded(
            cmd,
            cwd=context.workdir,
            timeout_sec=timeout_sec,
            deadline=context.deadline,
        )
        if out.timed_out:
            return self._empty_result(
                status=ScannerStatus.TIMEOUT,
                reason="scanner_timeout",
                duration_sec=out.duration_sec,
                timed_out=True,
                error="clang-tidy exceeded timeout.",
            )

        combined = "\n".join(part for part in (out.stdout, out.stderr) if part)
        findings = parse_clang_tidy_output(combined, workdir=context.workdir)
        if out.returncode not in (0, 1) and not findings:
            return self._empty_result(
                status=ScannerStatus.FAILED,
                reason="scanner_exit_error",
                duration_sec=out.duration_sec,
                error=(out.stderr or out.stdout or f"exit {out.returncode}")[:400],
            )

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


__all__ = ["ClangTidyScanner", "parse_clang_tidy_output"]
