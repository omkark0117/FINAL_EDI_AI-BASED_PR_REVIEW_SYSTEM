"""Zero-execution deterministic security & complexity analyzer for Java source files."""

from __future__ import annotations

import re
import time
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
from reflexiguard.analysis.scanners.c_cpp_scanner import strip_clike_comments_preserve_lines
from reflexiguard.core.models import Finding, ScanResult, Severity


@dataclass(frozen=True, slots=True)
class _JavaRuleSpec:
    rule_id: str
    category: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    suggested_fix: str
    cwe: str
    confidence: float


_JAVA_LINE_RULES: tuple[_JavaRuleSpec, ...] = (
    _JavaRuleSpec(
        rule_id="JAVA:SQL_INJECTION",
        category="security",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\.(?:executeQuery|executeUpdate|execute|prepareCall)\s*\([^;]*\+"
            r"|\bcreateStatement\s*\(\s*\)"
        ),
        message=(
            "Potential SQL injection via dynamic string concatenation "
            "or non-parameterized Statement."
        ),
        suggested_fix=(
            "Use PreparedStatement with `?` bind parameters instead of "
            "concatenating variables into SQL."
        ),
        cwe="CWE-89",
        confidence=0.90,
    ),
    _JavaRuleSpec(
        rule_id="JAVA:COMMAND_INJECTION",
        category="security",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\("
            r"|\bnew\s+ProcessBuilder\s*\("
        ),
        message=(
            "Process execution in Java can allow command injection if arguments "
            "include unvalidated input."
        ),
        suggested_fix=(
            "Avoid shell wrappers (`sh -c`/`cmd /c`), pass fixed commands, "
            "and validate arguments strictly."
        ),
        cwe="CWE-78",
        confidence=0.87,
    ),
    _JavaRuleSpec(
        rule_id="JAVA:UNSAFE_DESERIALIZATION",
        category="security",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\bnew\s+ObjectInputStream\s*\(|\.\s*read(?:Unshared|Object)\s*\(\s*\)"
            r"|\bnew\s+XMLDecoder\s*\("
        ),
        message=(
            "Java binary/XML deserialization on untrusted streams can trigger "
            "remote code execution."
        ),
        suggested_fix=(
            "Replace ObjectInputStream/XMLDecoder with JSON/schema-validated DTOs "
            "or enforce strict ObjectInputFilter."
        ),
        cwe="CWE-502",
        confidence=0.90,
    ),
    _JavaRuleSpec(
        rule_id="JAVA:WEAK_CRYPTO",
        category="security",
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r'MessageDigest\s*\.\s*getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)'
            r'|Cipher\s*\.\s*getInstance\s*\(\s*"(?:DES|RC4|AES/ECB)[^"]*"\s*\)'
        ),
        message=(
            "Weak or broken cryptographic digest/cipher algorithm detected "
            "(MD5, SHA-1, DES, RC4, or AES/ECB)."
        ),
        suggested_fix=(
            "Use SHA-256/SHA-512 for digests and AES/GCM/NoPadding "
            "(or ChaCha20-Poly1305) for symmetric encryption."
        ),
        cwe="CWE-327",
        confidence=0.94,
    ),
    _JavaRuleSpec(
        rule_id="JAVA:PATH_TRAVERSAL",
        category="security",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?:\bnew\s+File|\bPaths\s*\.\s*get|\bPath\s*\.\s*of)\s*\([^;\n]*\+"),
        message=(
            "Constructing filesystem paths via string concatenation risks "
            "directory traversal (../)."
        ),
        suggested_fix=(
            "Resolve paths with Path.normalize() and verify result.startsWith(allowedBaseDir)."
        ),
        cwe="CWE-22",
        confidence=0.82,
    ),
    _JavaRuleSpec(
        rule_id="JAVA:TLS_BYPASS",
        category="security",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:AllowAllHostnameVerifier|NoopHostnameVerifier)\b"
            r"|setHostnameVerifier\s*\([^)]*->\s*true\b"
        ),
        message=(
            "TLS certificate/hostname verification appears disabled, exposing "
            "connections to MitM attacks."
        ),
        suggested_fix=(
            "Remove permissive TrustManager/HostnameVerifier overrides and "
            "validate against trusted CAs."
        ),
        cwe="CWE-295",
        confidence=0.93,
    ),
    _JavaRuleSpec(
        rule_id="JAVA:INSECURE_RANDOM",
        category="security",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\bnew\s+(?:java\s*\.\s*util\s*\.\s*)?Random\s*\("),
        message=(
            "java.util.Random is predictable and unsafe for tokens, passwords, "
            "or cryptographic salts."
        ),
        suggested_fix="Use java.security.SecureRandom for security-sensitive randomness.",
        cwe="CWE-338",
        confidence=0.76,
    ),
)

_XXE_FACTORY_RE = re.compile(
    r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory"
    r"|TransformerFactory)\s*\.\s*newInstance\s*\("
)
_BRANCH_RE = re.compile(r"\b(?:if|for|while|case|catch)\b|&&|\|\||\?")


def _check_java_xxe(
    *,
    rel_path: str,
    workdir: Path,
    stripped_lines: list[str],
    full_stripped_text: str,
) -> list[Finding]:
    has_xxe_hardening = (
        "disallow-doctype-decl" in full_stripped_text
        or "FEATURE_SECURE_PROCESSING" in full_stripped_text
        or "IS_SUPPORTING_EXTERNAL_ENTITIES" in full_stripped_text
    )
    if has_xxe_hardening:
        return []

    findings: list[Finding] = []
    for ln, line_txt in enumerate(stripped_lines, start=1):
        if _XXE_FACTORY_RE.search(line_txt):
            ev = read_line_evidence(workdir, rel_path, ln) or line_txt.strip()[:200]
            findings.append(
                build_scanner_finding(
                    scanner="java-static",
                    rule_id="JAVA:XXE",
                    category="security",
                    severity=Severity.HIGH,
                    file_path=rel_path,
                    line_start=ln,
                    line_end=ln,
                    evidence=ev,
                    message=(
                        "XML parser factory instantiated without disabling external "
                        "entity (XXE) processing."
                    ),
                    suggested_fix=(
                        "Configure `http://apache.org/xml/features/disallow-doctype-decl` or "
                        "`XMLConstants.FEATURE_SECURE_PROCESSING` on the factory."
                    ),
                    cwe="CWE-611",
                    confidence=0.87,
                )
            )
    return findings


def _scan_single_java_file(
    *,
    rel_path: str,
    workdir: Path,
    complexity_threshold: int,
) -> list[Finding]:
    raw_bytes = (workdir / rel_path).read_bytes()
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    stripped_lines = strip_clike_comments_preserve_lines(text)
    full_stripped = "\n".join(stripped_lines)
    findings: list[Finding] = []

    for ln, line_txt in enumerate(stripped_lines, start=1):
        for spec in _JAVA_LINE_RULES:
            if spec.pattern.search(line_txt):
                ev = read_line_evidence(workdir, rel_path, ln) or line_txt.strip()[:200]
                findings.append(
                    build_scanner_finding(
                        scanner="java-static",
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

    findings.extend(
        _check_java_xxe(
            rel_path=rel_path,
            workdir=workdir,
            stripped_lines=stripped_lines,
            full_stripped_text=full_stripped,
        )
    )

    units = extract_clike_units(
        rel_path, raw_bytes, language="java", changed_set=set(), patch_text=""
    )
    for unit in units:
        if unit.symbol_kind not in {"method", "constructor", "function"} or not unit.symbol_name:
            continue
        body = "\n".join(stripped_lines[unit.line_start - 1 : unit.line_end])
        cc = 1 + len(_BRANCH_RE.findall(body))
        if cc > complexity_threshold:
            sev = Severity.HIGH if cc >= 20 else Severity.MEDIUM
            ev = read_line_evidence(workdir, rel_path, unit.line_start) or unit.symbol_name
            findings.append(
                build_scanner_finding(
                    scanner="java-static",
                    rule_id=f"JAVA:CC-{unit.symbol_name}",
                    category="complexity",
                    severity=sev,
                    file_path=rel_path,
                    line_start=unit.line_start,
                    line_end=unit.line_end,
                    evidence=ev,
                    message=(
                        f"Cyclomatic complexity of `{unit.symbol_name}` is {cc} "
                        f"(threshold {complexity_threshold}); consider splitting complex branches."
                    ),
                    suggested_fix="Decompose complex branches into focused helper methods.",
                    confidence=0.88,
                )
            )
    return findings


class JavaStaticScanner:
    """Built-in deterministic security and complexity scanner for Java."""

    name = "java-static"
    version = "1.0.0"
    ruleset_version = "java-static-v1"

    def __init__(self, *, complexity_threshold: int = 10) -> None:
        self._threshold = max(2, complexity_threshold)

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        targets = [
            f
            for f in context.target_files
            if f.lower().endswith(".java") and (context.workdir / f).is_file()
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
                reason="no_java_targets",
            )

        start = time.monotonic()
        all_findings: list[Finding] = []
        for path in targets:
            all_findings.extend(
                _scan_single_java_file(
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
