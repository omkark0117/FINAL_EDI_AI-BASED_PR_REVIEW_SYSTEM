"""Non-resolving static dependency vulnerability scanner wrapper."""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from reflexiguard.analysis.incremental import is_dependency_manifest
from reflexiguard.analysis.scanners import (
    ScannerContext,
    ScannerRunResult,
    ScannerStatus,
    build_scanner_finding,
    run_subprocess_bounded,
)
from reflexiguard.core.models import Finding, ScanResult, Severity

_PINNED_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)\s*(?:;.*)?$"
)


def _extract_pinned_requirements(text: str) -> tuple[list[tuple[str, str, int]], bool]:
    """Extract strictly pinned `pkg==ver` specs without invoking pip or setup.py.

    Returns `(pinned_items, has_unpinned_or_dynamic)` where each item is
    `(package_name, version, line_number)`.
    """
    pinned: list[tuple[str, str, int]] = []
    has_unpinned = False
    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        # Reject option lines, URL/VCS installs, local editable paths
        if stripped.startswith("-") or "://" in stripped or stripped.startswith((".", "/")):
            has_unpinned = True
            continue
        # Strip environment markers after ';' only inside regex match
        match = _PINNED_REQ_RE.match(stripped)
        if match:
            pinned.append((match.group(1), match.group(2), line_no))
        else:
            has_unpinned = True
    return pinned, has_unpinned


def _is_requirements_txt(path: str) -> bool:
    name = path.replace("\\", "/").lower().rsplit("/", 1)[-1]
    return name == "constraints.txt" or (name.startswith("requirements") and name.endswith(".txt"))


class DependencyScanner:
    """Static, non-resolving dependency analyzer using `pip-audit --no-deps --disable-pip`.

    Never installs PR dependencies or executes setup.py/build scripts.
    Unsupported manifest formats or unpinned specs mark status PARTIAL/UNSUPPORTED cleanly.
    """

    name = "pip-audit"
    version = "2.10.1"
    ruleset_version = "osv-static-v1"

    def __init__(
        self,
        *,
        python_executable: str | None = None,
        enable_audit: bool = True,
    ) -> None:
        self._python = python_executable or sys.executable
        self._enable_audit = enable_audit

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        manifests = [
            f
            for f in context.target_files
            if is_dependency_manifest(f) and (context.workdir / f).is_file()
        ]
        if not manifests:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.SKIPPED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=0.0,
                ),
                reason="no_dependency_manifests",
            )

        req_files = [m for m in manifests if _is_requirements_txt(m)]
        unsupported_manifests = [m for m in manifests if not _is_requirements_txt(m)]

        if not req_files:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.UNSUPPORTED,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=0.0,
                    error=(
                        "Static non-resolving audit supports pinned requirements*.txt; "
                        f"unsupported manifests: {', '.join(unsupported_manifests)}"
                    ),
                ),
                reason="unsupported_dependency_manifest_format",
            )

        if not self._enable_audit:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.PARTIAL,
                scan=ScanResult(
                    scanner=self.name,
                    scanner_version=self.version,
                    ruleset_version=self.ruleset_version,
                    duration_sec=0.0,
                    error="Dependency OSV audit disabled in configuration.",
                ),
                reason="dependency_audit_disabled",
            )

        all_findings: list[Finding] = []
        partial_reasons: list[str] = []
        if unsupported_manifests:
            partial_reasons.append(f"unsupported_manifests:{','.join(unsupported_manifests)}")

        total_duration = 0.0
        timeout_sec = context.timeouts.scanner_timeout(self.name)

        for req_rel in req_files:
            req_path = (context.workdir / req_rel).resolve()
            content = req_path.read_text(encoding="utf-8", errors="replace")
            pinned, has_unpinned = _extract_pinned_requirements(content)
            if has_unpinned:
                partial_reasons.append(f"unpinned_or_dynamic_lines:{req_rel}")
            if not pinned:
                partial_reasons.append(f"no_strict_pins:{req_rel}")
                continue

            line_by_pkg = {pkg.lower(): (pkg, ver, ln) for pkg, ver, ln in pinned}

            with tempfile.TemporaryDirectory(prefix="rg_pip_audit_") as tmp_dir:
                sanitized_req = Path(tmp_dir) / "pinned.txt"
                sanitized_req.write_text(
                    "".join(f"{pkg}=={ver}\n" for pkg, ver, _ in pinned),
                    encoding="utf-8",
                )

                cmd = [
                    self._python,
                    "-m",
                    "pip_audit",
                    "-r",
                    str(sanitized_req),
                    "--no-deps",
                    "--disable-pip",
                    "-f",
                    "json",
                    "--progress-spinner=off",
                ]
                out = await run_subprocess_bounded(
                    cmd,
                    cwd=context.workdir,
                    timeout_sec=timeout_sec,
                    deadline=context.deadline,
                )

            total_duration += out.duration_sec
            if out.timed_out:
                return ScannerRunResult(
                    scanner=self.name,
                    status=ScannerStatus.TIMEOUT,
                    scan=ScanResult(
                        scanner=self.name,
                        scanner_version=self.version,
                        ruleset_version=self.ruleset_version,
                        findings=tuple(all_findings),
                        duration_sec=total_duration,
                        timed_out=True,
                        error=f"pip-audit timed out on {req_rel}.",
                    ),
                    reason="scanner_timeout",
                )

            if out.returncode not in (0, 1):
                partial_reasons.append(f"pip_audit_unavailable:{req_rel}")
                continue

            try:
                payload: dict[str, Any] = json.loads(out.stdout or "{}")
            except json.JSONDecodeError:
                partial_reasons.append(f"pip_audit_invalid_json:{req_rel}")
                continue

            all_findings.extend(_parse_pip_audit_payload(payload, req_rel, line_by_pkg))

        status = ScannerStatus.PARTIAL if partial_reasons else ScannerStatus.SUCCESS
        reason = "; ".join(partial_reasons) if partial_reasons else None
        return ScannerRunResult(
            scanner=self.name,
            status=status,
            scan=ScanResult(
                scanner=self.name,
                scanner_version=self.version,
                ruleset_version=self.ruleset_version,
                findings=tuple(all_findings),
                duration_sec=total_duration,
                error=reason,
            ),
            reason=reason,
        )


def _parse_pip_audit_payload(
    payload: dict[str, Any],
    req_rel: str,
    line_by_pkg: dict[str, tuple[str, str, int]],
) -> list[Finding]:
    findings: list[Finding] = []
    for dep in payload.get("dependencies") or []:
        pkg_name = str(dep.get("name") or "")
        pkg_ver = str(dep.get("version") or "")
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        pkg_meta = line_by_pkg.get(pkg_name.lower())
        line_no = pkg_meta[2] if pkg_meta else 1
        for vuln in vulns:
            vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
            fix_versions = vuln.get("fix_versions") or []
            desc = str(
                vuln.get("description") or f"Vulnerability {vuln_id} in {pkg_name}=={pkg_ver}"
            )
            fix_msg = (
                f"Upgrade {pkg_name} to {', '.join(map(str, fix_versions))}"
                if fix_versions
                else "Upgrade dependency or apply vendor mitigation."
            )
            findings.append(
                build_scanner_finding(
                    scanner="pip-audit",
                    rule_id=f"DEP:{vuln_id}",
                    category="dependency_vulnerability",
                    severity=Severity.HIGH,
                    file_path=req_rel,
                    line_start=line_no,
                    line_end=line_no,
                    evidence=f"{pkg_name}=={pkg_ver}",
                    message=desc[:2000],
                    suggested_fix=fix_msg,
                    cwe="CWE-1395",
                    confidence=0.95,
                )
            )
    return findings
