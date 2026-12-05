"""Tests for bounded static scanners, timeout tree kills, and partial resilience."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import psutil
import pytest

from reflexiguard.analysis.incremental import SafeWorkdir
from reflexiguard.analysis.scanners import (
    ScannerContext,
    ScannerRunResult,
    ScannerStatus,
    SubprocessOutput,
    run_scanners_parallel,
    run_subprocess_bounded,
)
from reflexiguard.analysis.scanners.bandit_scanner import BanditScanner
from reflexiguard.analysis.scanners.deps_scanner import DependencyScanner
from reflexiguard.analysis.scanners.radon_scanner import RadonScanner
from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
from reflexiguard.analysis.scanners.secrets_scanner import SecretsScanner
from reflexiguard.config.settings import TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import AdmissionDecision, ScanResult, Severity
from reflexiguard.resources.manager import AdmissionResult, ResourceManager


@pytest.mark.asyncio
async def test_run_subprocess_bounded_kills_process_tree_on_timeout(tmp_path: Path) -> None:
    pid_file = tmp_path / "child_pid.txt"
    script = (
        "import subprocess, sys, time, pathlib\n"
        f"pfile = pathlib.Path(r'{pid_file}')\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "pfile.write_text(str(child.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    )
    out = await run_subprocess_bounded(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        timeout_sec=0.8,
        deadline=Deadline.start(5.0),
    )
    assert out.timed_out is True
    # Give OS a moment if child was spawned before termination
    await asyncio.sleep(0.1)
    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert not psutil.pid_exists(child_pid)


@pytest.mark.asyncio
async def test_ruff_bandit_secrets_and_radon_on_real_code() -> None:
    synthetic_token = "ghp_" + ("a1b2" * 9)
    complex_branches = "\n".join(f"    if x == {i}:\n        total += {i}" for i in range(1, 14))
    sample_py = (
        "import os\n"
        f'TOKEN = "{synthetic_token}"\n\n'
        "def risky(x: int, query: str) -> int:\n"
        "    total = eval(query)\n"
        f"{complex_branches}\n"
        "    return total\n"
    ).encode()

    with SafeWorkdir() as wd:
        wd.write_file("app/bad.py", sample_py)
        ctx = ScannerContext(
            workdir=wd.root,
            target_files=("app/bad.py",),
            deadline=Deadline.start(25.0),
            timeouts=TimeoutProfile(),
            resources=ResourceManager(),
        )
        results = await run_scanners_parallel(
            [
                RuffScanner(),
                BanditScanner(),
                SecretsScanner(),
                RadonScanner(complexity_threshold=10),
            ],
            ctx,
            max_workers=2,
        )

    by_name = {r.scanner: r for r in results}
    assert by_name["ruff"].status == ScannerStatus.SUCCESS
    assert len(by_name["ruff"].scan.findings) >= 1

    assert by_name["bandit"].status in (ScannerStatus.SUCCESS, ScannerStatus.PARTIAL)
    assert any("B307" in f.rule_id for f in by_name["bandit"].scan.findings)

    assert by_name["detect-secrets"].status == ScannerStatus.SUCCESS
    secret_findings = by_name["detect-secrets"].scan.findings
    assert len(secret_findings) >= 1
    assert secret_findings[0].severity == Severity.CRITICAL
    # Never expose raw secret in evidence or message
    assert synthetic_token not in secret_findings[0].evidence
    assert synthetic_token not in secret_findings[0].message

    assert by_name["radon"].status == ScannerStatus.SUCCESS
    assert any(f.category == "complexity" for f in by_name["radon"].scan.findings)


@pytest.mark.asyncio
async def test_deps_scanner_static_only_and_partial_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    with SafeWorkdir() as wd:
        # Unsupported manifest only -> UNSUPPORTED
        wd.write_file("package.json", b'{"name": "demo"}')
        res_unsup = await DependencyScanner().scan(
            ScannerContext(workdir=wd.root, target_files=("package.json",))
        )
        assert res_unsup.status == ScannerStatus.UNSUPPORTED

        # Mixed requirements + unpinned + mocked pip-audit vulnerability response
        wd.write_file(
            "requirements.txt",
            b"requests==2.19.0\nflask>=2.0\n-e git+https://example.com/repo.git#egg=evil\n",
        )

        async def _fake_subproc(*args: object, **kwargs: object) -> SubprocessOutput:
            payload = {
                "dependencies": [
                    {
                        "name": "requests",
                        "version": "2.19.0",
                        "vulns": [
                            {
                                "id": "GHSA-test-1234",
                                "fix_versions": ["2.32.4"],
                                "description": "Test vulnerability in requests",
                            }
                        ],
                    }
                ]
            }
            return SubprocessOutput(
                returncode=1,
                stdout=json.dumps(payload),
                stderr="",
                timed_out=False,
                duration_sec=0.05,
            )

        monkeypatch.setattr(
            "reflexiguard.analysis.scanners.deps_scanner.run_subprocess_bounded",
            _fake_subproc,
        )
        res_partial = await DependencyScanner().scan(
            ScannerContext(
                workdir=wd.root,
                target_files=("requirements.txt", "package.json"),
                deadline=Deadline.start(10.0),
            )
        )
        assert res_partial.status == ScannerStatus.PARTIAL
        assert len(res_partial.scan.findings) == 1
        assert res_partial.scan.findings[0].line_start == 1
        assert res_partial.scan.findings[0].rule_id == "DEP:GHSA-test-1234"


@pytest.mark.asyncio
async def test_parallel_scanners_preserve_partial_results_on_failure_and_denial() -> None:
    class FailingScanner:
        name = "broken"
        version = "0"
        ruleset_version = "v0"

        async def scan(self, context: ScannerContext) -> ScannerRunResult:
            raise RuntimeError("boom")

    class GoodScanner:
        name = "good"
        version = "1"
        ruleset_version = "v1"

        async def scan(self, context: ScannerContext) -> ScannerRunResult:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.SUCCESS,
                scan=ScanResult(scanner=self.name, duration_sec=0.0),
            )

    class DenyResources(ResourceManager):
        def admission(
            self,
            task_class: str,
            est_memory_gib: float = 0.0,
            *,
            model_resident: bool = False,
        ) -> AdmissionResult:
            return AdmissionResult(
                decision=AdmissionDecision.DENY,
                available_ram_gib=0.5,
                cpu_high_sustained=False,
                recommended_scanners=0,
                reason="test_deny",
            )

    with SafeWorkdir() as wd:
        wd.write_file("a.py", b"x = 1\n")
        results = await run_scanners_parallel(
            [FailingScanner(), GoodScanner()],
            ScannerContext(workdir=wd.root, target_files=("a.py",), deadline=Deadline.start(5.0)),
        )
        assert [r.status for r in results] == [ScannerStatus.FAILED, ScannerStatus.SUCCESS]

        denied = await run_scanners_parallel(
            [GoodScanner()],
            ScannerContext(
                workdir=wd.root,
                target_files=("a.py",),
                deadline=Deadline.start(5.0),
                resources=DenyResources(),
            ),
        )
        assert denied[0].status == ScannerStatus.SKIPPED
        assert denied[0].reason == "resource_admission_denied"


@pytest.mark.asyncio
async def test_bandit_safe_subprocess_vs_unsafe_shell_classification() -> None:
    """Safe list-arg subprocess.run(shell=False) emits LOW warnings; shell=True is HIGH."""
    safe_py = (
        b"import subprocess\n\n"
        b"def lookup_host(host: str) -> subprocess.CompletedProcess[str]:\n"
        b"    return subprocess.run(\n"
        b"        ['nslookup', host],\n"
        b"        shell=False,\n"
        b"        capture_output=True,\n"
        b"        text=True,\n"
        b"        check=True,\n"
        b"    )\n"
    )
    unsafe_py = (
        b"import os\n"
        b"import subprocess\n\n"
        b"def bad_shell(cmd: str) -> object:\n"
        b"    return subprocess.run(cmd, shell=True)\n\n"
        b"def bad_untrusted(cmd: list[str]) -> object:\n"
        b"    return subprocess.run(cmd, shell=False)\n\n"
        b"def bad_system(cmd: str) -> int:\n"
        b"    return os.system(cmd)\n"
    )

    with SafeWorkdir() as wd:
        wd.write_file("safe_subproc.py", safe_py)
        wd.write_file("unsafe_subproc.py", unsafe_py)
        res = await run_scanners_parallel(
            [RuffScanner(), BanditScanner(), SecretsScanner(), RadonScanner()],
            ScannerContext(
                workdir=wd.root,
                target_files=("safe_subproc.py", "unsafe_subproc.py"),
                deadline=Deadline.start(25.0),
                timeouts=TimeoutProfile(),
                resources=ResourceManager(),
            ),
            max_workers=2,
        )

    bandit = next(r for r in res if r.scanner == "bandit")
    assert bandit.status == ScannerStatus.SUCCESS

    safe_findings = [f for f in bandit.scan.findings if f.file == "safe_subproc.py"]
    assert {f.rule_id for f in safe_findings} >= {"BANDIT:B404", "BANDIT:B603", "BANDIT:B607"}
    assert all(f.severity == Severity.LOW for f in safe_findings)
    assert all(f.trace.stage == "bandit" and f.evidence for f in safe_findings)

    unsafe_findings = [f for f in bandit.scan.findings if f.file == "unsafe_subproc.py"]
    by_rule = {f.rule_id: f for f in unsafe_findings}
    assert by_rule["BANDIT:B602"].severity == Severity.HIGH
    assert by_rule["BANDIT:B605"].severity == Severity.HIGH
    assert "BANDIT:B603" in by_rule
