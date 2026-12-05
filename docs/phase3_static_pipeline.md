# ReflexiGuard V2 — Phase 3 Static Review Pipeline & CLI Reference

## 1. CLI Commands (`reflexiguard`)

Installed console entrypoint: `reflexiguard` (`reflexiguard.adapters.cli:main`).

- `reflexiguard config validate [--config PATH]` — Load and validate TOML + `REFLEXIGUARD_*` settings.
- `reflexiguard github auth-check [--config PATH] [--token TOKEN]` — Verify GitHub authentication and rate-limit status without exposing credentials.
- `reflexiguard github pr <owner> <repo> <pr_number> [--json]` — Inspect PR metadata and changed files (read-only).
- `reflexiguard review <owner> <repo> <pr_number> [--arm A0|A1] [--publish|--dry-run] [--fail-on-high] [--json]` — Execute static PR review (defaults to `--dry-run`; requires explicit `--publish` to post comments).
- `reflexiguard cache inspect [--db PATH] [--json]` — Inspect SQLite cache schema version and table counts.
- `reflexiguard self-review [--repo-root .] [--base HEAD] [--arm A1] [--fail-on-high] [--json]` — Run deterministic Arm A1 dry-run self-review over local git diff and untracked source files.

## 2. Deterministic Scanner Suite & Coverage Semantics

- **Ruff (`ruff`):** Style, bug-risk, and security lint (`S*` -> HIGH, `F/B/E9` -> MEDIUM, others -> LOW) on Python files.
- **Bandit (`bandit`):** Python AST security checks mapped to CWE IDs and severity/confidence levels. Conservative hygiene warnings (e.g., `B404` `import subprocess`, `B603` / `B607` with literal argument lists and `shell=False`) preserve their original rule IDs, exact evidence, and `LOW` severity so they remain distinguishable from confirmed `HIGH`/`CRITICAL` vulnerabilities (such as `B602` `shell=True`, `B608` SQL injection, or `B301` unsafe deserialization) and never trigger critical escalation or `--fail-on-high`.
- **detect-secrets (`detect-secrets`):** Secret detection across text files with strict redaction (`[REDACTED <type>] hash=...`); raw secret lines are never stored or posted.
- **Radon (`radon`):** Cyclomatic complexity analysis for Python functions/methods (`>=10` -> MEDIUM, `>=35` -> HIGH).
- **Dependency Scanner (`pip-audit`):** Static, non-resolving analysis (`--no-deps --disable-pip`) on strictly pinned `requirements*.txt` specs only. Unpinned specs, editable/VCS installs, or non-requirements manifests (`package.json`, `poetry.lock`, `pyproject.toml`, `go.mod`, `Cargo.toml`) are reported as `PARTIAL` or `UNSUPPORTED` without executing package scripts or installing PR code.

## 3. Security & Reliability Boundaries

- **Zero Host Execution:** PR code, `setup.py`, build hooks, and generated tests are never imported or executed on the host.
- **Bounded Subprocesses:** Every scanner runs via `asyncio.create_subprocess_exec` (`shell=False`) under the shared `Deadline`, `ResourceManager` concurrency limits, and recursive `psutil` process-tree kill on timeout/cancellation.
- **Safe Workdir:** Relative paths only; absolute paths, Windows drive letters, `..` traversal, and symlinks are rejected before file writes.
- **Idempotent Publishing:** Inline comments embed `<!-- reflexiguard:fp=<sha256> -->` markers invariant to line shifts and renames; PR summary comments reuse `<!-- reflexiguard:summary:pr=<n> -->` via in-place updates rather than duplicates.
