"""Generate deterministic handoff artifacts for ReflexiGuard V2.

Generates ``docs/handoff/DECISIONS.md`` from ``docs/adr/ADR-*.md`` and refreshes
the deterministic repository/git/tree block inside ``docs/handoff/STATE.md``.
"""

from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ADR_DIR = REPO_ROOT / "docs" / "adr"
HANDOFF_DIR = REPO_ROOT / "docs" / "handoff"
STATE_PATH = HANDOFF_DIR / "STATE.md"
DECISIONS_PATH = HANDOFF_DIR / "DECISIONS.md"

_AUTO_START = "<!-- AUTO-GENERATED:START -->"
_AUTO_END = "<!-- AUTO-GENERATED:END -->"


def _run_git(args: list[str]) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else f"(git error: {res.stderr.strip()})"


def collect_adrs(adr_dir: Path = ADR_DIR) -> list[dict[str, str]]:
    """Parse ADR markdown files into sorted index records."""
    records: list[dict[str, str]] = []
    if not adr_dir.is_dir():
        return records
    for path in sorted(adr_dir.glob("ADR-*.md")):
        lines = path.read_text(encoding="utf-8").splitlines()
        title = path.stem
        status = "Unknown"
        date = "Unknown"
        for line in lines[:20]:
            if line.startswith("# "):
                title = line[2:].strip()
            elif line.lower().startswith("- **status:**"):
                status = line.split(":**", 1)[1].strip()
            elif line.lower().startswith("- **date:**"):
                date = line.split(":**", 1)[1].strip()
        records.append(
            {
                "file": path.name,
                "title": title,
                "status": status,
                "date": date,
            }
        )
    return records


def render_decisions_md(adr_dir: Path = ADR_DIR) -> str:
    """Render docs/handoff/DECISIONS.md from Binding Decisions + ADR files."""
    adrs = collect_adrs(adr_dir)
    lines = [
        "# ReflexiGuard V2 — Decisions & ADR Index",
        "",
        "## Binding Decisions Summary (D1–D11)",
        (
            "- **D1 (amended by ADR-002):** Build V2 on `v2/dev` in "
            "`FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM`; keep `C:\\Users\\DELL\\ReflexiCode-Guard` "
            "untouched as external read-only V1 reference (no `v1-baseline` tag, no `legacy/`)."
        ),
        "- **D2:** Package `src/reflexiguard/`, CLI `reflexiguard`.",
        "- **D3:** Hard-rule guardrails + learned cost-aware VOI policy (`A0..A4`).",
        "- **D4:** Cost = wall-clock seconds + memory-pressure / (hosted) dollar penalties.",
        "- **D5:** Never execute PR code or generated tests on host.",
        (
            "- **D6:** Python full; JS/TS [V1.1]; scanners Ruff, Bandit, "
            "detect-secrets, Radon, pip-audit/OSV."
        ),
        "- **D7:** CLI first; local webhook [V1.1] replying HTTP 202 within 2 s.",
        "- **D8:** Pre-quantized Ollama tags only; never mutate system-wide env vars.",
        (
            "- **D9:** Human escalation = `needs-human-review` label + "
            "review request + summary comment."
        ),
        "- **D10:** Read-only FastAPI dashboard [V1.1].",
        (
            "- **D11:** Minimal runtime deps; `numpy`/`scikit-learn` dev-only; "
            "runtime policy is pure-Python JSON."
        ),
        "",
        "## Architecture Decision Records (`docs/adr/`)",
        "",
        "| ADR | Status | Date | Summary |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for rec in adrs:
        row = (
            f"| [{rec['file']}](../adr/{rec['file']}) | {rec['status']} "
            f"| {rec['date']} | {rec['title']} |"
        )
        lines.append(row)
    lines.append("")
    return "\n".join(lines)


def render_state_deterministic_block() -> str:
    """Build deterministic git + tree snapshot for STATE.md."""
    branch = _run_git(["rev-parse", "--abbrev-ref", "HEAD"])
    head_sha = _run_git(["rev-parse", "--short", "HEAD"])
    log_lines = _run_git(["log", "-5", "--oneline"])
    status_short = _run_git(["status", "-sb"])

    src_modules = sorted(
        p.relative_to(REPO_ROOT).as_posix()
        for p in (REPO_ROOT / "src").rglob("*.py")
        if "__pycache__" not in p.parts
    )
    adr_count = len(collect_adrs())
    lines = [
        _AUTO_START,
        f"- **Branch / HEAD:** `{branch}` @ `{head_sha}`",
        f"- **ADRs Recorded:** {adr_count}",
        f"- **Python Modules in `src/`:** {len(src_modules)}",
        "- **Recent Commits:**",
        "```text",
        log_lines,
        "```",
        "- **Working Tree (`git status -sb`):**",
        "```text",
        status_short,
        "```",
        _AUTO_END,
    ]
    return "\n".join(lines)


def update_handoff_files(*, check_only: bool = False) -> bool:
    """Write or verify DECISIONS.md and deterministic block in STATE.md."""
    HANDOFF_DIR.mkdir(parents=True, exist_ok=True)
    decisions_text = render_decisions_md()
    det_block = render_state_deterministic_block()

    if check_only:
        if (
            not DECISIONS_PATH.is_file()
            or DECISIONS_PATH.read_text(encoding="utf-8") != decisions_text
        ):
            return False
        if not STATE_PATH.is_file():
            return False
        state_existing = STATE_PATH.read_text(encoding="utf-8")
        return _AUTO_START in state_existing and _AUTO_END in state_existing

    DECISIONS_PATH.write_text(decisions_text, encoding="utf-8")
    if STATE_PATH.is_file():
        existing = STATE_PATH.read_text(encoding="utf-8")
        if _AUTO_START in existing and _AUTO_END in existing:
            pattern = re.compile(
                re.escape(_AUTO_START) + r".*?" + re.escape(_AUTO_END),
                re.DOTALL,
            )
            updated = pattern.sub(det_block, existing, count=1)
        else:
            updated = existing.rstrip() + "\n\n## Deterministic Repo Snapshot\n" + det_block + "\n"
        STATE_PATH.write_text(updated, encoding="utf-8")
    else:
        STATE_PATH.write_text(
            "# ReflexiGuard V2 — State\n\n## Deterministic Repo Snapshot\n" + det_block + "\n",
            encoding="utf-8",
        )
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh ReflexiGuard handoff files")
    parser.add_argument("--check", action="store_true", help="Verify handoff files without writing")
    args = parser.parse_args()
    ok = update_handoff_files(check_only=args.check)
    if args.check and not ok:
        raise SystemExit(1)
    print("Handoff files up to date." if args.check else "Handoff files refreshed.")


if __name__ == "__main__":
    main()
