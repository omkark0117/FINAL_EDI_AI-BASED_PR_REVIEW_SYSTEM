"""Shared bounded async scanner runner, process-tree cleanup, and contracts."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import psutil

from reflexiguard.config.settings import TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    AdmissionDecision,
    Finding,
    FindingSource,
    FindingTrace,
    ScanResult,
    Severity,
)

if TYPE_CHECKING:
    from reflexiguard.analysis.incremental import FileClassification
    from reflexiguard.resources.manager import ResourceManager


class ScannerStatus(StrEnum):
    """Explicit outcome status for a deterministic scanner execution."""

    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    TIMEOUT = "TIMEOUT"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass(frozen=True, slots=True)
class ScannerRunResult:
    """Scanner output paired with an explicit execution status."""

    scanner: str
    status: ScannerStatus
    scan: ScanResult
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ScannerContext:
    """Execution inputs passed to each deterministic scanner."""

    workdir: Path
    target_files: tuple[str, ...]
    classifications: tuple[FileClassification, ...] = ()
    deadline: Deadline | None = None
    timeouts: TimeoutProfile = TimeoutProfile()
    resources: ResourceManager | None = None


@dataclass(frozen=True, slots=True)
class SubprocessOutput:
    """Result from a bounded shell=False subprocess execution."""

    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_sec: float


class DeterministicScanner(Protocol):
    """Protocol implemented by every static scanner wrapper."""

    name: str
    version: str
    ruleset_version: str

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        """Run deterministic scan over `context.workdir` within `context.deadline`."""


def kill_process_tree(pid: int, *, grace_sec: float = 0.25) -> None:
    """Terminate a process and all recursive descendants cleanly using psutil."""
    try:
        parent = psutil.Process(pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return

    children: list[psutil.Process] = []
    try:
        children = parent.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        children = []

    targets = [*children, parent]
    for proc in targets:
        with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
            proc.terminate()

    _, alive = psutil.wait_procs(targets, timeout=grace_sec)
    for proc in alive:
        with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
            proc.kill()
    if alive:
        psutil.wait_procs(alive, timeout=0.5)


def _sanitized_env() -> dict[str, str]:
    """Build subprocess env removing credential tokens to avoid accidental leakage."""
    blocked = {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    }
    return {k: v for k, v in os.environ.items() if k.upper() not in blocked}


async def run_subprocess_bounded(
    cmd: Sequence[str],
    *,
    cwd: Path,
    timeout_sec: float,
    deadline: Deadline | None = None,
) -> SubprocessOutput:
    """Execute a subprocess with shell=False, Deadline budget, and tree kill on timeout."""
    start = time.monotonic()
    effective_timeout = max(0.05, timeout_sec)
    if deadline is not None:
        if deadline.is_expired():
            return SubprocessOutput(
                returncode=None,
                stdout="",
                stderr="Shared deadline already expired before scanner start.",
                timed_out=True,
                duration_sec=0.0,
            )
        effective_timeout = min(effective_timeout, max(0.05, deadline.remaining()))

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_sanitized_env(),
    )

    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=effective_timeout,
        )
        elapsed = max(0.0, time.monotonic() - start)
        return SubprocessOutput(
            returncode=proc.returncode,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            timed_out=False,
            duration_sec=elapsed,
        )
    except TimeoutError:
        kill_process_tree(proc.pid)
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=1.0)
        except Exception:
            stdout_b, stderr_b = b"", b""
        elapsed = max(0.0, time.monotonic() - start)
        return SubprocessOutput(
            returncode=proc.returncode,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            timed_out=True,
            duration_sec=elapsed,
        )
    except asyncio.CancelledError:
        kill_process_tree(proc.pid)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.communicate(), timeout=0.5)
        raise


def normalize_scanner_path(raw_path: str, workdir: Path) -> str:
    """Convert absolute or Windows scanner output paths to repo-relative POSIX paths."""
    if not raw_path:
        return "unknown"
    candidate = Path(raw_path)
    if candidate.is_absolute():
        try:
            rel = candidate.resolve().relative_to(workdir.resolve())
            return rel.as_posix()
        except ValueError:
            pass
    cleaned = raw_path.replace("\\", "/").lstrip("./")
    workdir_posix = workdir.resolve().as_posix().rstrip("/") + "/"
    if cleaned.startswith(workdir_posix):
        cleaned = cleaned[len(workdir_posix) :]
    return cleaned or "unknown"


def read_line_evidence(workdir: Path, rel_path: str, line_number: int, max_chars: int = 200) -> str:
    """Read bounded normalized single-line evidence from workdir without executing code."""
    target = (workdir / rel_path).resolve()
    if not target.is_relative_to(workdir.resolve()) or not target.is_file():
        return ""
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if 1 <= line_number <= len(lines):
        normalized = " ".join(lines[line_number - 1].strip().split())
        return normalized[:max_chars]
    return ""


def make_provisional_fingerprint(
    scanner: str,
    rule_id: str,
    file_path: str,
    line_start: int,
    evidence: str,
) -> str:
    """Compute provisional deterministic fingerprint refined later in validation."""
    raw = f"{scanner}|{rule_id}|{file_path}|{line_start}|{evidence}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_scanner_finding(
    *,
    scanner: str,
    rule_id: str,
    category: str,
    severity: Severity,
    file_path: str,
    line_start: int,
    line_end: int | None,
    evidence: str,
    message: str,
    suggested_fix: str = "",
    cwe: str | None = None,
    confidence: float = 0.9,
) -> Finding:
    """Construct a validated immutable Finding from deterministic scanner output."""
    start_ln = max(1, line_start)
    end_ln = max(start_ln, line_end or start_ln)
    trimmed_evidence = " ".join(evidence.split())[:200]
    trimmed_message = (message.strip() or f"{scanner} rule {rule_id}")[:2000]
    return Finding(
        fingerprint=make_provisional_fingerprint(
            scanner,
            rule_id,
            file_path,
            start_ln,
            trimmed_evidence,
        ),
        source=FindingSource.SCANNER,
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        file=file_path,
        line_start=start_ln,
        line_end=end_ln,
        evidence=trimmed_evidence,
        message=trimmed_message,
        suggested_fix=suggested_fix[:4000],
        cwe=cwe,
        trace=FindingTrace(stage=scanner, cache_hit=False),
    )


async def run_scanners_parallel(
    scanners: Sequence[DeterministicScanner],
    context: ScannerContext,
    *,
    max_workers: int | None = None,
) -> list[ScannerRunResult]:
    """Execute enabled scanners in parallel bounded by ResourceManager and Semaphore."""
    workers = max_workers
    if workers is None:
        workers = (
            context.resources.recommended_scanner_workers() if context.resources is not None else 2
        )
    semaphore = asyncio.Semaphore(max(1, workers))

    async def _run_one(scanner: DeterministicScanner) -> ScannerRunResult:
        if context.deadline is not None and not context.deadline.has_useful_budget(0.2):
            return ScannerRunResult(
                scanner=scanner.name,
                status=ScannerStatus.SKIPPED,
                scan=ScanResult(
                    scanner=scanner.name,
                    scanner_version=scanner.version,
                    ruleset_version=scanner.ruleset_version,
                    duration_sec=0.0,
                    timed_out=True,
                    error="Insufficient remaining deadline budget.",
                ),
                reason="deadline_budget_exhausted",
            )

        if context.resources is not None:
            adm = context.resources.admission("scanner", est_memory_gib=0.15)
            if adm.decision == AdmissionDecision.DENY:
                return ScannerRunResult(
                    scanner=scanner.name,
                    status=ScannerStatus.SKIPPED,
                    scan=ScanResult(
                        scanner=scanner.name,
                        scanner_version=scanner.version,
                        ruleset_version=scanner.ruleset_version,
                        duration_sec=0.0,
                        error="Denied by ResourceManager memory/pressure policy.",
                    ),
                    reason="resource_admission_denied",
                )

        async with semaphore:
            runner: Callable[[ScannerContext], Awaitable[ScannerRunResult]] = scanner.scan
            try:
                return await runner(context)
            except Exception as exc:
                return ScannerRunResult(
                    scanner=scanner.name,
                    status=ScannerStatus.FAILED,
                    scan=ScanResult(
                        scanner=scanner.name,
                        scanner_version=scanner.version,
                        ruleset_version=scanner.ruleset_version,
                        duration_sec=0.0,
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                    reason="unexpected_scanner_exception",
                )

    return list(await asyncio.gather(*(_run_one(s) for s in scanners)))
