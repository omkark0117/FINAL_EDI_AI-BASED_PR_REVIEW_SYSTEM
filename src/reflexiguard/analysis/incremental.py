"""Incremental PR file classification, priority ordering, and safe temp workdir."""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import TracebackType

from reflexiguard.cache.keys import normalize_newlines, sha256_text
from reflexiguard.config.settings import BudgetSettings
from reflexiguard.core.errors import ValidationFailureError
from reflexiguard.core.models import ChangedFile, FileChangeStatus
from reflexiguard.github.diff import infer_language

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

_BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".svgz",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".egg",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyd",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".sqlite",
        ".db",
    }
)

_DEPENDENCY_MANIFEST_NAMES = frozenset(
    {
        "requirements.txt",
        "requirements-dev.txt",
        "requirements-prod.txt",
        "dev-requirements.txt",
        "constraints.txt",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "pipfile",
        "pipfile.lock",
        "setup.cfg",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "cargo.lock",
        "gemfile",
        "gemfile.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "cmakelists.txt",
    }
)

_LOCKFILE_ONLY_NAMES = frozenset(
    {
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
        "cargo.lock",
        "gemfile.lock",
    }
)

_GENERATED_DIR_PARTS = frozenset(
    {
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
    }
)

_SECURITY_KEYWORDS = (
    "auth",
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "cred",
    "crypto",
    "cipher",
    "jwt",
    "oauth",
    "session",
    "rbac",
    "permission",
    "acl",
    "sql",
    "query",
    "subprocess",
    "exec",
    "security",
    "webhook",
    "signature",
)


def validate_relative_repo_path(raw_path: str) -> str:
    """Validate and normalize a relative repository path, rejecting traversal/escapes."""
    if not raw_path or "\x00" in raw_path:
        raise ValidationFailureError(
            f"Invalid empty or NUL repository path: {raw_path!r}",
            code="UNSAFE_PATH",
        )
    if _DRIVE_PREFIX_RE.match(raw_path):
        raise ValidationFailureError(
            f"Windows drive-qualified path rejected: {raw_path!r}",
            code="UNSAFE_PATH",
        )
    if raw_path.startswith(("/", "\\")):
        raise ValidationFailureError(
            f"Absolute or UNC repository path rejected: {raw_path!r}",
            code="UNSAFE_PATH",
        )

    normalized = raw_path.replace("\\", "/")
    parts = normalized.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValidationFailureError(
            f"Path traversal or empty segment rejected: {raw_path!r}",
            code="UNSAFE_PATH",
        )

    return str(PurePosixPath(*parts))


def is_probably_binary(path: str, content: bytes | None = None) -> bool:
    """Detect binary files by extension or NUL bytes in content without executing them."""
    lower = path.lower()
    if "." in lower:
        ext = "." + lower.rsplit(".", 1)[-1]
        if ext in _BINARY_EXTENSIONS:
            return True
    if content is not None:
        sample = content[:8192]
        if b"\x00" in sample:
            return True
    return False


def is_dependency_manifest(path: str) -> bool:
    """Return True if path matches a known dependency manifest or lockfile."""
    norm = path.replace("\\", "/").lower()
    name = norm.rsplit("/", 1)[-1]
    if name in _DEPENDENCY_MANIFEST_NAMES:
        return True
    return name.startswith("requirements") and name.endswith(".txt")


def is_generated_or_vendor(path: str) -> bool:
    """Return True for generated artifacts, minified bundles, or vendor directories."""
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    if any(part in _GENERATED_DIR_PARTS for part in parts[:-1]):
        return True
    name = parts[-1]
    if name.endswith((".min.js", ".min.css", "_pb2.py", "_pb2_grpc.py", ".generated.py")):
        return True
    return ".generated." in name or name in _LOCKFILE_ONLY_NAMES


def is_security_sensitive_path(path: str) -> bool:
    """Heuristic priority boost for auth, crypto, workflow, or dependency paths."""
    norm = path.replace("\\", "/").lower()
    if ".github/workflows/" in norm or norm.endswith(("dockerfile", "containerfile")):
        return True
    return any(kw in norm for kw in _SECURITY_KEYWORDS)


def compute_content_sha256(data: bytes) -> str:
    """Compute stable SHA-256 normalizing CRLF/LF for UTF-8 text files."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return hashlib.sha256(data).hexdigest()
    return sha256_text(normalize_newlines(text))


@dataclass(frozen=True, slots=True)
class FileClassification:
    """Incremental analysis classification for a single PR file."""

    file: ChangedFile
    priority_score: int
    is_dependency_manifest: bool = False
    is_security_sensitive: bool = False
    should_scan_code: bool = False
    should_scan_deps: bool = False
    skip_reason: str | None = None


def classify_changed_files(
    files: Sequence[ChangedFile],
    *,
    budget: BudgetSettings | None = None,
) -> list[FileClassification]:
    """Classify and prioritize changed files while enforcing PR budgets."""
    cfg = budget or BudgetSettings()
    classified: list[FileClassification] = []

    for item in files:
        try:
            safe_path = validate_relative_repo_path(item.path)
        except ValidationFailureError:
            updated = item.model_copy(update={"skip_reason": "unsafe_path"})
            classified.append(
                FileClassification(
                    file=updated,
                    priority_score=-100,
                    skip_reason="unsafe_path",
                )
            )
            continue

        language = item.language if item.language != "unknown" else infer_language(safe_path)
        dep_manifest = is_dependency_manifest(safe_path)
        sec_sensitive = is_security_sensitive_path(safe_path)

        if item.status == FileChangeStatus.DELETED:
            updated = item.model_copy(
                update={
                    "path": safe_path,
                    "language": language,
                    "skip_reason": "deleted_file",
                }
            )
            classified.append(
                FileClassification(
                    file=updated,
                    priority_score=0,
                    is_dependency_manifest=dep_manifest,
                    is_security_sensitive=sec_sensitive,
                    skip_reason="deleted_file",
                )
            )
            continue

        if item.status == FileChangeStatus.BINARY or is_probably_binary(safe_path):
            updated = item.model_copy(
                update={
                    "path": safe_path,
                    "status": FileChangeStatus.BINARY,
                    "language": "binary",
                    "skip_reason": "binary_file",
                }
            )
            classified.append(
                FileClassification(
                    file=updated,
                    priority_score=0,
                    skip_reason="binary_file",
                )
            )
            continue

        if item.bytes_size > cfg.max_bytes_per_file:
            updated = item.model_copy(
                update={
                    "path": safe_path,
                    "language": language,
                    "skip_reason": "file_too_large",
                }
            )
            classified.append(
                FileClassification(
                    file=updated,
                    priority_score=1,
                    is_dependency_manifest=dep_manifest,
                    is_security_sensitive=sec_sensitive,
                    skip_reason="file_too_large",
                )
            )
            continue

        if item.status == FileChangeStatus.GENERATED or is_generated_or_vendor(safe_path):
            skip_reason = None if dep_manifest else "generated_or_vendor"
            updated = item.model_copy(
                update={
                    "path": safe_path,
                    "status": FileChangeStatus.GENERATED,
                    "language": language,
                    "skip_reason": skip_reason,
                }
            )
            classified.append(
                FileClassification(
                    file=updated,
                    priority_score=30 if dep_manifest else 0,
                    is_dependency_manifest=dep_manifest,
                    is_security_sensitive=sec_sensitive,
                    should_scan_code=False,
                    should_scan_deps=dep_manifest,
                    skip_reason=skip_reason,
                )
            )
            continue

        priority = 10
        if sec_sensitive:
            priority += 50
        if dep_manifest:
            priority += 40
        if language == "python":
            priority += 25
        elif language in {"c", "cpp", "java"}:
            priority += 20
        elif language != "unknown":
            priority += 10
        if item.added_lines:
            priority += 10

        updated = item.model_copy(
            update={"path": safe_path, "language": language, "skip_reason": None}
        )
        classified.append(
            FileClassification(
                file=updated,
                priority_score=priority,
                is_dependency_manifest=dep_manifest,
                is_security_sensitive=sec_sensitive,
                should_scan_code=True,
                should_scan_deps=dep_manifest,
                skip_reason=None,
            )
        )

    # Sort descending by priority while preserving path determinism on ties
    classified.sort(key=lambda c: (-c.priority_score, c.file.path))

    active_count = 0
    budgeted: list[FileClassification] = []
    for entry in classified:
        if entry.skip_reason is None and (entry.should_scan_code or entry.should_scan_deps):
            if active_count >= cfg.max_files_per_pr:
                updated_file = entry.file.model_copy(
                    update={"skip_reason": "pr_file_budget_exceeded"}
                )
                budgeted.append(
                    FileClassification(
                        file=updated_file,
                        priority_score=entry.priority_score,
                        is_dependency_manifest=entry.is_dependency_manifest,
                        is_security_sensitive=entry.is_security_sensitive,
                        should_scan_code=False,
                        should_scan_deps=False,
                        skip_reason="pr_file_budget_exceeded",
                    )
                )
                continue
            active_count += 1
        budgeted.append(entry)

    return budgeted


class SafeWorkdir:
    """Isolated temporary directory rejecting traversal, absolute paths, and symlinks."""

    def __init__(self, *, prefix: str = "reflexiguard_pr_") -> None:
        self._temp_dir = tempfile.TemporaryDirectory(prefix=prefix)
        self.root = Path(self._temp_dir.name).resolve()
        self._closed = False
        self._files: dict[str, Path] = {}

    def __enter__(self) -> SafeWorkdir:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        """Delete temporary workdir immediately."""
        if not self._closed:
            self._closed = True
            self._temp_dir.cleanup()

    @property
    def files(self) -> dict[str, Path]:
        """Mapping from validated relative POSIX paths to materialized Paths."""
        return dict(self._files)

    def _safe_target_path(self, rel_path: str) -> tuple[str, Path]:
        safe_rel = validate_relative_repo_path(rel_path)
        parts = safe_rel.split("/")

        cursor = self.root
        for part in parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValidationFailureError(
                    f"Symlink component detected inside workdir: {safe_rel}",
                    code="UNSAFE_SYMLINK",
                )

        parent_resolved = cursor.parent.resolve()
        if not parent_resolved.is_relative_to(self.root):
            raise ValidationFailureError(
                f"Target escapes workdir root: {safe_rel}",
                code="PATH_ESCAPE",
            )
        return safe_rel, cursor

    def write_file(self, rel_path: str, content: bytes) -> Path:
        """Write raw bytes cleanly into isolated workdir without executing anything."""
        if self._closed:
            raise ValidationFailureError("SafeWorkdir is already closed.", code="WORKDIR_CLOSED")
        safe_rel, target = self._safe_target_path(rel_path)
        if target.exists() and target.is_symlink():
            raise ValidationFailureError(
                f"Refusing to write through symlink: {safe_rel}",
                code="UNSAFE_SYMLINK",
            )

        # Normalize text newlines and strip leading UTF-8 BOM for scanners on Windows
        payload = content
        if not is_probably_binary(safe_rel, content):
            try:
                text = content.decode("utf-8-sig")
                payload = normalize_newlines(text).encode("utf-8")
            except UnicodeDecodeError:
                payload = content

        target.parent.mkdir(parents=True, exist_ok=True)
        # Re-check parent chain post-mkdir against symlink races
        cursor = self.root
        for part in safe_rel.split("/")[:-1]:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValidationFailureError(
                    f"Symlink directory detected: {safe_rel}",
                    code="UNSAFE_SYMLINK",
                )

        target.write_bytes(payload)
        self._files[safe_rel] = target
        return target

    def resolve_existing(self, rel_path: str) -> Path | None:
        """Return safe Path if already materialized inside workdir."""
        safe_rel = validate_relative_repo_path(rel_path)
        candidate = self._files.get(safe_rel)
        if candidate is None or candidate.is_symlink() or not candidate.is_file():
            return None
        resolved = candidate.resolve()
        if not resolved.is_relative_to(self.root):
            raise ValidationFailureError(
                f"Resolved file escapes workdir: {safe_rel}",
                code="PATH_ESCAPE",
            )
        return resolved

    def materialize_from_local(
        self,
        repo_root: Path,
        rel_paths: Sequence[str],
        *,
        max_bytes: int = 500_000,
    ) -> dict[str, Path]:
        """Safely copy bounded files from a local repository without following symlinks."""
        root_resolved = repo_root.resolve()
        copied: dict[str, Path] = {}
        for rel in rel_paths:
            safe_rel = validate_relative_repo_path(rel)
            cursor = root_resolved
            skip = False
            for part in safe_rel.split("/"):
                cursor = cursor / part
                if cursor.is_symlink():
                    raise ValidationFailureError(
                        f"Symlink rejected in source repo: {safe_rel}",
                        code="UNSAFE_SYMLINK",
                    )
            if not cursor.exists() or not cursor.is_file():
                skip = True
            if skip:
                continue
            resolved_src = cursor.resolve()
            if not resolved_src.is_relative_to(root_resolved):
                raise ValidationFailureError(
                    f"Source file escapes repo root: {safe_rel}",
                    code="PATH_ESCAPE",
                )
            size = resolved_src.stat().st_size
            if size > max_bytes:
                continue
            copied[safe_rel] = self.write_file(safe_rel, resolved_src.read_bytes())
        return copied

    def copy_tree_clean(self) -> None:
        """Explicit alias to remove workdir contents."""
        if self.root.exists():
            for child in self.root.iterdir():
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
        self._files.clear()
