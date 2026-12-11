"""Push gate and guarded commit/push runner for ReflexiGuard V2.

Default behavior validates all gates and reports readiness WITHOUT committing
or pushing. Committing or pushing requires explicit opt-in flags
(--confirm-commit / --confirm-push) and never bypasses hooks or pushes to main.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FAILURE_REPORT = REPO_ROOT / "reports" / "ship_failure.md"
SECRETS_BASELINE = REPO_ROOT / ".secrets.baseline"
ALLOWED_BRANCH = "v2/dev"
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
CONVENTIONAL_COMMIT_RE = re.compile(
    r"^(feat|fix|docs|chore|refactor|test|build|ci|perf)(\([a-z0-9_.-]+\))?!?: .{3,120}$"
)
SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)
TEXT_EXTS = {
    ".py",
    ".md",
    ".toml",
    ".json",
    ".yml",
    ".yaml",
    ".txt",
    ".ini",
    ".diff",
    ".example",
    ".sh",
    ".baseline",
    ".ts",
    ".tsx",
    ".js",
    ".mjs",
    ".cjs",
    ".css",
    ".html",
    ".svg",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".java",
}
ALLOWED_EXTENSIONLESS_FILES = {"README.md", ".gitignore", "pre-push"}


def _resolve_tool(exe: str) -> str | None:
    """Prefer binaries inside the active Python environment before PATH."""
    bin_dir = Path(sys.executable).resolve().parent
    for candidate_name in (f"{exe}.exe", exe):
        candidate = bin_dir / candidate_name
        if candidate.is_file():
            return str(candidate)
    return shutil.which(exe)


@dataclass(frozen=True)
class GateResult:
    name: str
    passed: bool
    detail: str


def _run_cmd(cmd: list[str], *, env: dict[str, str] | None = None) -> tuple[int, str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=merged_env,
        check=False,
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode, out


def check_branch() -> GateResult:
    code, out = _run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"])
    if code != 0:
        return GateResult("1. Branch", False, f"git branch check failed: {out}")
    branch = out.strip()
    if branch == "main" or branch != ALLOWED_BRANCH:
        return GateResult("1. Branch", False, f"Active branch {branch!r} != {ALLOWED_BRANCH!r}")
    return GateResult("1. Branch", True, f"On allowed branch {branch}")


def check_tool_command(name: str, exe: str, args: list[str]) -> GateResult:
    resolved = _resolve_tool(exe)
    if resolved is None:
        return GateResult(name, False, f"Required tool {exe!r} is not installed on PATH.")
    code, out = _run_cmd([resolved, *args])
    return GateResult(name, code == 0, out[:600] if out else f"exit={code}")


def check_pytest_and_coverage() -> tuple[GateResult, GateResult]:
    has_cov = False
    try:
        import pytest_cov  # noqa: F401

        has_cov = True
    except ImportError:
        has_cov = False

    cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-m", "not real_model"]
    if has_cov:
        cmd.extend(["--cov=src/reflexiguard", "--cov-report=term-missing", "--cov-fail-under=80"])
    code, out = _run_cmd(cmd)
    pytest_gate = GateResult("5. Pytest (unit+integration)", code == 0, out[-800:])
    if not has_cov:
        cov_gate = GateResult("6. Coverage >=80%", False, "pytest-cov is not installed.")
    else:
        cov_gate = GateResult("6. Coverage >=80%", code == 0, "Verified >=80% via pytest-cov.")
    return pytest_gate, cov_gate


def _list_repo_candidate_paths() -> list[Path]:
    code_ls, out_ls = _run_cmd(["git", "ls-files", "--cached", "--others", "--exclude-standard"])
    if code_ls == 0 and out_ls.strip():
        return [REPO_ROOT / line.strip() for line in out_ls.splitlines() if line.strip()]
    ignored_dirs = {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
    return [
        p
        for p in REPO_ROOT.rglob("*")
        if p.is_file() and not any(part in ignored_dirs for part in p.parts)
    ]


def _scan_files_and_regex(candidate_paths: list[Path]) -> tuple[list[str], list[str]]:
    large_or_bin: list[str] = []
    secret_hits: list[str] = []
    for path in candidate_paths:
        if not path.is_file():
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            large_or_bin.append(f"{rel} ({size} bytes)")
        if path.suffix.lower() not in TEXT_EXTS and path.name not in ALLOWED_EXTENSIONLESS_FILES:
            large_or_bin.append(f"{rel} (non-text extension {path.suffix or 'none'})")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            large_or_bin.append(f"{rel} (binary/non-UTF8)")
            continue
        for pat in SECRET_PATTERNS:
            if pat.search(text):
                secret_hits.append(f"{rel} matched {pat.pattern}")
    return large_or_bin, secret_hits


def _run_detect_secrets_gate(secret_hits: list[str]) -> GateResult:
    if secret_hits:
        return GateResult("7. Secret scan", False, "; ".join(secret_hits))
    ds_exe = _resolve_tool("detect-secrets")
    if ds_exe is None:
        return GateResult(
            "7. Secret scan",
            False,
            "Regex scan clean, but 'detect-secrets' CLI is not installed.",
        )
    if not SECRETS_BASELINE.is_file():
        return GateResult(
            "7. Secret scan",
            False,
            f"Missing audited secrets baseline: {SECRETS_BASELINE.name}",
        )
    excl = (
        r"(\.venv|\.git|\.mypy_cache|\.pytest_cache|\.ruff_cache|"
        r"frontend[/\\]node_modules|"
        r"__pycache__|reports[/\\]ship_failure\.md|\.secrets\.baseline)"
    )
    code, out = _run_cmd([ds_exe, "scan", "--all-files", "--exclude-files", excl])
    if code != 0:
        return GateResult("7. Secret scan", False, out[:400])
    try:
        ds_results = json.loads(out).get("results", {})
        base_results = json.loads(SECRETS_BASELINE.read_text(encoding="utf-8")).get("results", {})
    except json.JSONDecodeError as exc:
        return GateResult("7. Secret scan", False, f"Invalid secrets JSON: {exc}")

    baseline_pairs = {
        (fname.replace("\\", "/"), item.get("hashed_secret"))
        for fname, items in base_results.items()
        for item in items
    }
    unbaselined = sorted(
        f"{fname.replace(chr(92), '/')}:{item.get('line_number')}"
        for fname, items in ds_results.items()
        for item in items
        if (fname.replace("\\", "/"), item.get("hashed_secret")) not in baseline_pairs
    )
    if unbaselined:
        return GateResult(
            "7. Secret scan",
            False,
            f"Unbaselined detect-secrets hits: {', '.join(unbaselined)}",
        )
    return GateResult(
        "7. Secret scan",
        True,
        "detect-secrets + regex scan passed (0 unbaselined hits)",
    )


def check_secrets_and_files() -> tuple[GateResult, GateResult]:
    candidate_paths = _list_repo_candidate_paths()
    large_or_bin, secret_hits = _scan_files_and_regex(candidate_paths)
    sec_gate = _run_detect_secrets_gate(secret_hits)
    file_gate = GateResult(
        "11. File-size & binary check",
        len(large_or_bin) == 0,
        "No oversized/binary files" if not large_or_bin else "; ".join(large_or_bin),
    )
    return sec_gate, file_gate


def check_pip_audit() -> GateResult:
    pa_exe = _resolve_tool("pip-audit")
    if pa_exe is None:
        return GateResult("8. pip-audit", False, "Required tool 'pip-audit' is not installed.")
    code, out = _run_cmd([pa_exe, "--progress-spinner=off"])
    return GateResult("8. pip-audit", code == 0, out[:600])


def check_self_review_a1() -> GateResult:
    """Run deterministic Arm A1 dry-run self-review over pending repo diff."""
    code, out = _run_cmd(
        [
            sys.executable,
            "-m",
            "reflexiguard.adapters.cli",
            "self-review",
            "--repo-root",
            str(REPO_ROOT),
            "--arm",
            "A1",
            "--fail-on-high",
            "--json",
        ]
    )
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        return GateResult("9. Self-review A1", code == 0, out[:600] or "No JSON output.")

    findings = payload.get("findings") or []
    high_crit = [f for f in findings if str(f.get("severity", "")).lower() in ("high", "critical")]
    if code == 0 and not high_crit:
        return GateResult(
            "9. Self-review A1",
            True,
            f"status={payload.get('status')} findings={len(findings)} (0 HIGH/CRITICAL).",
        )
    summary_lines = [
        f"[{str(f.get('severity', '')).upper()}] {f.get('file')}:{f.get('line_start')} "
        f"{f.get('rule_id')} evidence={f.get('evidence')!r} — {f.get('message')}"
        for f in high_crit[:5]
    ]
    detail = "; ".join(summary_lines) if summary_lines else out[:600]
    return GateResult("9. Self-review A1", False, detail)


def check_benchmark_smoke() -> GateResult:
    code, out = _run_cmd([sys.executable, "-m", "benchmarks.replay", "--smoke"])
    return GateResult("10. Benchmark smoke", code == 0, out[:600])


def check_commit_message(message: str | None) -> GateResult:
    if not message:
        return GateResult(
            "12. Conventional Commit", False, "No commit message provided (--message)."
        )
    ok = bool(CONVENTIONAL_COMMIT_RE.match(message.strip()))
    return GateResult(
        "12. Conventional Commit",
        ok,
        f"Valid: {message}" if ok else f"Invalid Conventional Commit: {message!r}",
    )


def check_adrs_and_handoff() -> tuple[GateResult, GateResult]:
    adrs = sorted((REPO_ROOT / "docs" / "adr").glob("ADR-*.md"))
    adr_gate = GateResult("13. ADR check", len(adrs) > 0, f"{len(adrs)} ADR(s) present.")
    code, out = _run_cmd([sys.executable, "scripts/make_handoff.py", "--check"])
    detail = "Handoff files verified." if code == 0 else f"Run scripts/make_handoff.py first: {out}"
    handoff_gate = GateResult("14. Handoff check", code == 0, detail)
    return adr_gate, handoff_gate


def run_all_gates(commit_message: str | None, *, phase: int = 1) -> list[GateResult]:
    results: list[GateResult] = [
        check_branch(),
        check_tool_command(
            "2. ruff format --check",
            "ruff",
            ["format", "--check", "src", "tests", "scripts", "benchmarks"],
        ),
        check_tool_command(
            "3. ruff check",
            "ruff",
            ["check", "src", "tests", "scripts", "benchmarks"],
        ),
        check_tool_command(
            "4. mypy (core/cache/validation/policy)",
            "mypy",
            [
                "src/reflexiguard/core",
                "src/reflexiguard/cache",
                "src/reflexiguard/validation",
                "src/reflexiguard/policy",
            ],
        ),
    ]
    pytest_gate, cov_gate = check_pytest_and_coverage()
    results.extend([pytest_gate, cov_gate])
    sec_gate, file_gate = check_secrets_and_files()
    results.append(sec_gate)
    results.append(check_pip_audit())
    if phase >= 3:
        results.append(check_self_review_a1())
    else:
        results.append(GateResult("9. Self-review A1", True, "Exempt before Phase 3 (per §8.9)."))
    results.append(check_benchmark_smoke())
    results.append(file_gate)
    results.append(check_commit_message(commit_message))
    adr_gate, handoff_gate = check_adrs_and_handoff()
    results.extend([adr_gate, handoff_gate])
    return results


def write_failure_report(results: list[GateResult]) -> None:
    FAILURE_REPORT.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Ship Gate Failure Report", ""]
    for r in results:
        mark = "PASS" if r.passed else "FAIL"
        lines.append(f"- **[{mark}] {r.name}**: {r.detail}")
    FAILURE_REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="ReflexiGuard V2 gated ship tool")
    parser.add_argument("--message", "-m", default=None, help="Conventional Commit message")
    parser.add_argument("--phase", type=int, default=1, help="Current project phase")
    parser.add_argument("--pre-push", action="store_true", help="Invoked by git pre-push hook")
    parser.add_argument("--confirm-commit", action="store_true", help="Explicitly allow git commit")
    parser.add_argument("--confirm-push", action="store_true", help="Explicitly allow git push")
    args = parser.parse_args()

    msg = args.message or ("chore(gate): pre-push verification" if args.pre_push else None)
    results = run_all_gates(msg, phase=args.phase)
    all_passed = all(r.passed for r in results)

    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        print(f"[{tag}] {r.name}: {r.detail.splitlines()[0] if r.detail else ''}")

    if not all_passed:
        write_failure_report(results)
        print(f"Gate FAILED. Details written to {FAILURE_REPORT}", file=sys.stderr)
        raise SystemExit(1)

    if FAILURE_REPORT.exists():
        FAILURE_REPORT.unlink()

    if args.pre_push:
        return

    if not args.confirm_commit and not args.confirm_push:
        print(
            "Validation PASSED (dry-run mode: no commit or push executed "
            "without --confirm-commit / --confirm-push)."
        )
        return

    if args.confirm_commit:
        _run_cmd(["git", "add", "-A"])
        code, out = _run_cmd(["git", "commit", "-m", str(msg)])
        if code != 0:
            print(f"git commit failed: {out}", file=sys.stderr)
            raise SystemExit(code)
        print("Committed on v2/dev.")

    if args.confirm_push:
        code, out = _run_cmd(
            ["git", "push", "-u", "origin", ALLOWED_BRANCH],
            env={"REFLEXIGUARD_SHIP_VERIFIED": "1"},
        )
        if code != 0:
            print(f"git push failed: {out}", file=sys.stderr)
            raise SystemExit(code)
        print(f"Pushed to origin/{ALLOWED_BRANCH}.")


if __name__ == "__main__":
    main()
