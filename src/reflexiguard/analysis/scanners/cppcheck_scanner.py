"""Deterministic Cppcheck static analyzer wrapper for C and C++ files."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as DefusedET  # type: ignore[import-untyped]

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

C_CPP_EXTENSIONS = frozenset(
    {".c", ".h", ".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++"}
)

_SECURITY_CWE_IDS = frozenset(
    {
        "14",
        "78",
        "119",
        "120",
        "121",
        "122",
        "125",
        "131",
        "134",
        "242",
        "362",
        "377",
        "401",
        "415",
        "416",
        "457",
        "590",
        "676",
        "762",
        "787",
        "805",
    }
)

_SECURITY_RULE_IDS = frozenset(
    {
        "getsCalled",
        "bufferAccessOutOfBounds",
        "memleak",
        "memleakOnRealloc",
        "doubleFree",
        "useAfterFree",
        "resourceLeak",
        "uninitvar",
        "formatString",
        "returnAddressOfAutoVar",
        "autovarInvalidDeallocation",
    }
)

_BUG_RULE_IDS = frozenset(
    {
        "zerodiv",
        "zerodivcond",
        "arrayIndexOutOfBounds",
        "arrayIndexOutOfBoundsCond",
        "negativeIndex",
        "nullPointer",
        "nullPointerRedundantCheck",
        "virtualDestructor",
        "integerOverflow",
        "signedIntegerOverflow",
        "shiftTooManyBits",
        "outOfBounds",
        "eraseDereference",
        "invalidIterator",
        "danglingLifetime",
        "returnDanglingLifetime",
        "uninitMemberVar",
        "uninitStructMember",
    }
)

_PERFORMANCE_RULE_IDS = frozenset(
    {
        "passedByValue",
        "postfixOperator",
        "stlSize",
        "redundantCopy",
        "constParameterReference",
    }
)


def is_c_cpp_path(path: str) -> bool:
    """Return True if path has a recognized C or C++ source/header extension."""
    lower = path.replace("\\", "/").lower()
    if "." not in lower:
        return False
    ext = "." + lower.rsplit(".", 1)[-1]
    return ext in C_CPP_EXTENSIONS


def _map_cppcheck_severity(raw: str, *, err_id: str, category: str) -> Severity:
    val = raw.strip().lower()
    if category == "security":
        if val == "error" or err_id in {
            "getsCalled",
            "bufferAccessOutOfBounds",
            "doubleFree",
            "useAfterFree",
        }:
            return Severity.HIGH
        return Severity.MEDIUM
    if category == "logic":
        if val == "error" or err_id in {"zerodiv", "virtualDestructor", "arrayIndexOutOfBounds"}:
            return Severity.HIGH
        return Severity.MEDIUM
    if val in {"warning", "portability"}:
        return Severity.MEDIUM
    return Severity.LOW


def _categorize_cppcheck(raw_sev: str, err_id: str, cwe_id: str | None) -> str:
    sev_lc = raw_sev.strip().lower()
    if err_id in _BUG_RULE_IDS:
        return "logic"
    if err_id in _PERFORMANCE_RULE_IDS or sev_lc == "performance":
        return "performance"
    if err_id in _SECURITY_RULE_IDS:
        return "security"
    if cwe_id in _SECURITY_CWE_IDS and sev_lc not in {"style", "information", "performance"}:
        return "security"
    if sev_lc in {"warning", "error"}:
        return "logic"
    return "lint"


def _parse_cppcheck_xml(xml_text: str, *, workdir: Path) -> list[Finding]:
    """Parse Cppcheck XML v2 output safely using defusedxml."""
    stripped = xml_text.strip()
    start_idx = stripped.find("<results")
    if start_idx == -1:
        return []
    xml_fragment = stripped[start_idx:]
    root = DefusedET.fromstring(xml_fragment)
    findings: list[Finding] = []
    errors_node = root.find("errors")
    if errors_node is None:
        return []

    for err in errors_node.findall("error"):
        err_id = str(err.attrib.get("id") or "unknown").strip()
        if err_id in {
            "missingInclude",
            "missingIncludeSystem",
            "noValidConfiguration",
            "checkersReport",
            "toomanyconfigs",
        }:
            continue
        raw_sev = str(err.attrib.get("severity") or "style")
        msg = str(err.attrib.get("msg") or err.attrib.get("verbose") or err_id)
        raw_cwe = str(err.attrib.get("cwe") or "").strip()
        cwe_num = raw_cwe if raw_cwe.isdigit() else None
        locs = err.findall("location")
        if not locs:
            continue
        loc = locs[0]
        raw_file = str(loc.attrib.get("file") or "")
        if not raw_file:
            continue
        try:
            line_no = max(1, int(loc.attrib.get("line") or 1))
        except ValueError:
            line_no = 1

        # Preserve secondary trace proof notes (e.g., interprocedural call-site or assignment lines)
        trace_notes: list[str] = []
        for extra_loc in locs[1:4]:
            info = str(extra_loc.attrib.get("info") or "").strip()
            extra_ln = str(extra_loc.attrib.get("line") or "").strip()
            if info:
                trace_notes.append(f"line {extra_ln}: {info}" if extra_ln else info)
        full_msg = f"{msg} ({'; '.join(trace_notes)})" if trace_notes else msg

        rel_path = normalize_scanner_path(raw_file, workdir)
        evidence = read_line_evidence(workdir, rel_path, line_no) or msg[:200]
        cat = _categorize_cppcheck(raw_sev, err_id, cwe_num)
        sev = _map_cppcheck_severity(raw_sev, err_id=err_id, category=cat)
        applicable_cwe = f"CWE-{cwe_num}" if cwe_num and cat in {"security", "logic"} else None
        findings.append(
            build_scanner_finding(
                scanner="cppcheck",
                rule_id=f"CPPCHECK:{err_id}",
                category=cat,
                severity=sev,
                file_path=rel_path,
                line_start=line_no,
                line_end=line_no,
                evidence=evidence,
                message=full_msg,
                cwe=applicable_cwe,
                confidence=0.88 if raw_sev.lower() in {"error", "warning"} else 0.72,
            )
        )
    return findings


class CppcheckScanner:
    """Bounded read-only wrapper invoking `cppcheck --xml --xml-version=2`."""

    name = "cppcheck"
    version = "2.22.0"
    ruleset_version = "cppcheck-static-v2"

    def __init__(self, executable_path: str | None = None) -> None:
        self._executable = executable_path

    def _resolve_binary(self) -> str | None:
        if self._executable is not None:
            return self._executable
        return shutil.which("cppcheck")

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
                reason="missing_cppcheck_binary",
                error="cppcheck executable not found on PATH.",
            )

        timeout_sec = context.timeouts.scanner_timeout(self.name)
        cmd = [
            exe,
            "--enable=warning,style,performance,portability",
            "--xml",
            "--xml-version=2",
            "--quiet",
            *targets,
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
                error="Cppcheck exceeded timeout.",
            )
        if out.returncode not in (0, 1):
            return self._empty_result(
                status=ScannerStatus.FAILED,
                reason="scanner_exit_error",
                duration_sec=out.duration_sec,
                error=(out.stderr or out.stdout or f"exit {out.returncode}")[:400],
            )

        xml_payload = out.stderr if "<results" in out.stderr else out.stdout
        try:
            findings: list[Any] = _parse_cppcheck_xml(xml_payload, workdir=context.workdir)
        except Exception as exc:
            return self._empty_result(
                status=ScannerStatus.FAILED,
                reason="invalid_xml_output",
                duration_sec=out.duration_sec,
                error=f"Invalid XML from cppcheck: {exc}",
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
