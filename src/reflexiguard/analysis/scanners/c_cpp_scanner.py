"""Zero-execution deterministic security & complexity analyzer for C and C++."""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from reflexiguard.analysis.clike_parsing import extract_clike_units
from reflexiguard.analysis.scanners import (
    ScannerContext,
    ScannerRunResult,
    ScannerStatus,
    build_scanner_finding,
    read_line_evidence,
)
from reflexiguard.analysis.scanners.cpp_checks import (
    detect_cpp_division_by_zero,
    detect_cpp_missing_virtual_destructors,
)
from reflexiguard.analysis.scanners.cppcheck_scanner import is_c_cpp_path
from reflexiguard.cache.keys import normalize_newlines
from reflexiguard.core.models import Finding, ScanResult, Severity


@dataclass(frozen=True, slots=True)
class _RuleSpec:
    rule_id: str
    category: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    suggested_fix: str
    cwe: str
    confidence: float


_RULES: tuple[_RuleSpec, ...] = (
    _RuleSpec(
        rule_id="CCPP:UNSAFE_GETS",
        category="security",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bgets\s*\("),
        message="Unbounded gets() call can overflow the destination stack/heap buffer.",
        suggested_fix="Replace gets() with fgets(buf, sizeof(buf), stdin) or std::getline().",
        cwe="CWE-242",
        confidence=0.98,
    ),
    _RuleSpec(
        rule_id="CCPP:UNSAFE_MEM_FUNC",
        category="security",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat)\s*\("
            r"|\b[fs]?scanf\s*\([^)]*%s"
        ),
        message="Unbounded C string/buffer function may write past the destination buffer.",
        suggested_fix=(
            "Use bounded alternatives (snprintf, strncpy_s, strncat, std::string) "
            "with explicit size limits."
        ),
        cwe="CWE-120",
        confidence=0.92,
    ),
    _RuleSpec(
        rule_id="CCPP:COMMAND_INJECTION",
        category="security",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(?:system|popen|_popen|ShellExecute[AW]?)\s*\("),
        message=(
            "External OS command execution in C/C++ risks shell command injection "
            "if input reaches arguments."
        ),
        suggested_fix=(
            "Avoid shell wrappers; use execve/CreateProcess with fixed argument arrays "
            "and strict input allowlists."
        ),
        cwe="CWE-78",
        confidence=0.86,
    ),
    _RuleSpec(
        rule_id="CCPP:FORMAT_STRING",
        category="security",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:printf|wprintf)\s*\(\s*[A-Za-z_][A-Za-z0-9_.\->\[\]]*\s*\)"
            r"|\b(?:fprintf|dprintf|syslog)\s*\([^,()]+,\s*[A-Za-z_][A-Za-z0-9_.\->\[\]]*\s*\)"
            r"|\b(?:snprintf|vsnprintf)\s*\([^,()]+,[^,()]+,\s*[A-Za-z_][A-Za-z0-9_.\->\[\]]*\s*\)"
        ),
        message=(
            "Non-literal format string passed to printf-family function allows "
            "format-string attacks."
        ),
        suggested_fix=(
            'Pass a constant format literal such as "%s" and supply the string '
            "as a separate argument."
        ),
        cwe="CWE-134",
        confidence=0.90,
    ),
    _RuleSpec(
        rule_id="CCPP:INSECURE_TEMP",
        category="security",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\b(?:mktemp|tmpnam|tempnam)\s*\("),
        message=(
            "Predictable temporary filename generator is vulnerable to "
            "symlink/TOCTOU race conditions."
        ),
        suggested_fix=(
            "Use mkstemp() or std::filesystem with secure restrictive permissions (0600)."
        ),
        cwe="CWE-377",
        confidence=0.88,
    ),
    _RuleSpec(
        rule_id="CCPP:INSECURE_RANDOM",
        category="security",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\brand\s*\(\s*\)"),
        message=(
            "Standard rand() is predictable and unsuitable for tokens, keys, or security nonces."
        ),
        suggested_fix=(
            "Use a CSPRNG (getrandom, BCryptGenRandom, OpenSSL RAND_bytes, or "
            "std::random_device where backed securely)."
        ),
        cwe="CWE-338",
        confidence=0.72,
    ),
)

_FREE_CALL_RE = re.compile(r"\bfree\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*;")
_BRANCH_RE = re.compile(r"\b(?:if|for|while|case|catch)\b|&&|\|\||\?")


def strip_clike_comments_preserve_lines(source_text: str) -> list[str]:
    """Strip // and /* */ comments while keeping 1-based line indices aligned."""
    cleaned = normalize_newlines(source_text.lstrip("\ufeff"))
    chars = list(cleaned)
    i = 0
    n = len(chars)
    in_quote: str | None = None
    while i < n:
        ch = chars[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            i += 1
        elif ch == "/" and i + 1 < n and chars[i + 1] == "/":
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
        elif ch == "/" and i + 1 < n and chars[i + 1] == "*":
            chars[i] = " "
            chars[i + 1] = " "
            i += 2
            while i < n:
                if chars[i] == "*" and i + 1 < n and chars[i + 1] == "/":
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
        else:
            i += 1
    return "".join(chars).split("\n")


def _detect_use_after_free_in_unit(
    *,
    rel_path: str,
    workdir: Path,
    stripped_lines: Sequence[str],
    line_start: int,
    line_end: int,
) -> list[Finding]:
    """Detect straightforward intra-unit use of `ptr` after `free(ptr);` without nulling."""
    freed_vars: dict[str, int] = {}
    findings: list[Finding] = []
    reported: set[tuple[str, int]] = set()

    for ln in range(max(1, line_start), min(len(stripped_lines), line_end) + 1):
        code = stripped_lines[ln - 1]
        for var, freed_line in list(freed_vars.items()):
            # Clear tracking only on direct variable reassignment (not `*p = ...` or `p == ...`)
            if re.search(rf"(?<![*A-Za-z0-9_.>])\b{re.escape(var)}\s*=\s*[^=]", code):
                del freed_vars[var]
                continue
            if re.search(r"\breturn\b", code):
                continue
            uaf_pat = (
                rf"(?:\*\s*{re.escape(var)}\b|\b{re.escape(var)}\s*(?:->|\[)"
                rf"|\b\w+\s*\([^)]*\b{re.escape(var)}\b)"
            )
            if (var, ln) not in reported and re.search(uaf_pat, code):
                reported.add((var, ln))
                ev = read_line_evidence(workdir, rel_path, ln) or code.strip()[:200]
                findings.append(
                    build_scanner_finding(
                        scanner="ccpp-static",
                        rule_id="CCPP:USE_AFTER_FREE",
                        category="security",
                        severity=Severity.HIGH,
                        file_path=rel_path,
                        line_start=ln,
                        line_end=ln,
                        evidence=ev,
                        message=(
                            f"Pointer `{var}` freed on line {freed_line} may be dereferenced "
                            "or passed again without reassignment."
                        ),
                        suggested_fix=(
                            f"Set `{var} = NULL;` immediately after `free({var});` "
                            "and guard subsequent uses."
                        ),
                        cwe="CWE-416",
                        confidence=0.84,
                    )
                )
        for m in _FREE_CALL_RE.finditer(code):
            freed_vars[m.group(1)] = ln
    return findings


def _scan_single_ccpp_file(
    *,
    rel_path: str,
    workdir: Path,
    complexity_threshold: int,
) -> list[Finding]:
    raw_bytes = (workdir / rel_path).read_bytes()
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    stripped_lines = strip_clike_comments_preserve_lines(text)
    findings: list[Finding] = []

    for ln, line_txt in enumerate(stripped_lines, start=1):
        for spec in _RULES:
            if spec.pattern.search(line_txt):
                ev = read_line_evidence(workdir, rel_path, ln) or line_txt.strip()[:200]
                findings.append(
                    build_scanner_finding(
                        scanner="ccpp-static",
                        rule_id=spec.rule_id,
                        category=spec.category,
                        severity=spec.severity,
                        file_path=rel_path,
                        line_start=ln,
                        line_end=ln,
                        evidence=ev,
                        message=spec.message,
                        suggested_fix=spec.suggested_fix,
                        cwe=spec.cwe,
                        confidence=spec.confidence,
                    )
                )

    lang = (
        "cpp" if rel_path.lower().endswith((".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")) else "c"
    )
    units = extract_clike_units(
        rel_path, raw_bytes, language=lang, changed_set=set(), patch_text=""
    )
    for unit in units:
        if unit.symbol_kind not in {"function", "method", "constructor"} or not unit.symbol_name:
            continue
        findings.extend(
            _detect_use_after_free_in_unit(
                rel_path=rel_path,
                workdir=workdir,
                stripped_lines=stripped_lines,
                line_start=unit.line_start,
                line_end=unit.line_end,
            )
        )
        body = "\n".join(stripped_lines[unit.line_start - 1 : unit.line_end])
        cc = 1 + len(_BRANCH_RE.findall(body))
        if cc > complexity_threshold:
            sev = Severity.HIGH if cc >= 20 else Severity.MEDIUM
            ev = read_line_evidence(workdir, rel_path, unit.line_start) or unit.symbol_name
            findings.append(
                build_scanner_finding(
                    scanner="ccpp-static",
                    rule_id=f"CCPP:CC-{unit.symbol_name}",
                    category="complexity",
                    severity=sev,
                    file_path=rel_path,
                    line_start=unit.line_start,
                    line_end=unit.line_end,
                    evidence=ev,
                    message=(
                        f"Cyclomatic complexity of `{unit.symbol_name}` is {cc} "
                        f"(threshold {complexity_threshold}); consider extracting smaller helpers."
                    ),
                    suggested_fix="Refactor deeply nested branches into focused helper functions.",
                    confidence=0.88,
                )
            )
    findings.extend(
        detect_cpp_division_by_zero(
            rel_path=rel_path,
            workdir=workdir,
            source_text=text,
        )
    )
    findings.extend(
        detect_cpp_missing_virtual_destructors(
            rel_path=rel_path,
            workdir=workdir,
            source_text=text,
        )
    )
    return findings


class CCppStaticScanner:
    """Built-in deterministic security and complexity scanner for C and C++."""

    name = "ccpp-static"
    version = "1.1.0"
    ruleset_version = "ccpp-static-v2"

    def __init__(self, *, complexity_threshold: int = 10) -> None:
        self._threshold = max(2, complexity_threshold)

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        targets = [
            f for f in context.target_files if is_c_cpp_path(f) and (context.workdir / f).is_file()
        ]
        if not targets:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.SKIPPED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=0.0,
                ),
                reason="no_c_cpp_targets",
            )

        start = time.monotonic()
        all_findings: list[Finding] = []
        for path in targets:
            all_findings.extend(
                _scan_single_ccpp_file(
                    rel_path=path,
                    workdir=context.workdir,
                    complexity_threshold=self._threshold,
                )
            )
        elapsed = max(0.0, time.monotonic() - start)
        return ScannerRunResult(
            scanner=self.name,
            status=ScannerStatus.SUCCESS,
            scan=ScanResult(
                scanner=self.name,
                scanner_version=self.version,
                ruleset_version=self.ruleset_version,
                findings=tuple(all_findings),
                duration_sec=elapsed,
            ),
        )
