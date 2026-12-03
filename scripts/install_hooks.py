"""Install tracked git hooks from scripts/hooks/ into .git/hooks/."""

from __future__ import annotations

import shutil
import stat
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_HOOKS_DIR = REPO_ROOT / "scripts" / "hooks"
GIT_HOOKS_DIR = REPO_ROOT / ".git" / "hooks"


def install_hooks(*, repo_root: Path = REPO_ROOT) -> list[Path]:
    """Copy all tracked hook scripts into .git/hooks/ and ensure executable bit."""
    src_dir = repo_root / "scripts" / "hooks"
    dst_dir = repo_root / ".git" / "hooks"
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Tracked hooks directory not found: {src_dir}")
    if not (repo_root / ".git").is_dir():
        raise FileNotFoundError(f"Git directory not found under: {repo_root}")

    dst_dir.mkdir(parents=True, exist_ok=True)
    installed: list[Path] = []
    for src in sorted(src_dir.iterdir()):
        if not src.is_file():
            continue
        dst = dst_dir / src.name
        shutil.copy2(src, dst)
        mode = dst.stat().st_mode
        dst.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        installed.append(dst)
    return installed


def main() -> None:
    installed = install_hooks()
    for path in installed:
        print(f"Installed hook: {path}")


if __name__ == "__main__":
    main()
