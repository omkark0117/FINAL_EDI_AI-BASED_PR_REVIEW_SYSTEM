"""Unified diff parser for PR patches and full unified diffs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from reflexiguard.core.models import ChangedFile, FileChangeStatus

_DIFF_GIT_RE = re.compile(r"^diff --git (?P<a>.+) (?P<b>.+)$")
_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@(?P<context>.*)$"
)
_SIMILARITY_RE = re.compile(r"^similarity index (\d+)%$")
_BINARY_FILES_RE = re.compile(r"^Binary files (.+) and (.+) differ$")

_LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".json": "json",
    ".toml": "toml",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".md": "markdown",
    ".txt": "text",
    ".sh": "shell",
    ".ps1": "powershell",
    ".sql": "sql",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".c++": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".h++": "cpp",
}


@dataclass(frozen=True, slots=True)
class ParsedHunk:
    """Single unified diff hunk with exact old/new line spans and changed lines."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str = ""
    added_lines: tuple[int, ...] = ()
    deleted_lines: tuple[int, ...] = ()
    raw_lines: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ParsedFileDiff:
    """Parsed diff details for one file within a pull request."""

    path: str
    previous_path: str | None = None
    status: FileChangeStatus = FileChangeStatus.MODIFIED
    rename_similarity: float | None = None
    is_binary: bool = False
    hunks: tuple[ParsedHunk, ...] = ()
    added_lines: tuple[int, ...] = ()
    deleted_lines: tuple[int, ...] = ()
    patch_text: str = ""

    def to_changed_file(
        self,
        *,
        bytes_size: int = 0,
        content_sha256: str | None = None,
        skip_reason: str | None = None,
    ) -> ChangedFile:
        """Convert parsed diff metadata to the immutable ChangedFile contract."""
        return ChangedFile(
            path=self.path,
            previous_path=self.previous_path,
            status=self.status,
            language=infer_language(self.path),
            rename_similarity=self.rename_similarity,
            bytes_size=bytes_size,
            added_lines=self.added_lines,
            deleted_lines=self.deleted_lines,
            content_sha256=content_sha256,
            skip_reason=skip_reason,
        )


@dataclass(frozen=True, slots=True)
class ParsedDiff:
    """Result of parsing a complete unified diff payload."""

    files: tuple[ParsedFileDiff, ...] = ()
    warnings: tuple[str, ...] = ()
    truncated: bool = False


def infer_language(path: str) -> str:
    """Infer normalized language tag from file extension or filename."""
    lower = path.replace("\\", "/").lower()
    basename = lower.rsplit("/", 1)[-1]
    if basename in {"dockerfile", "containerfile"}:
        return "dockerfile"
    if "." in basename:
        ext = "." + basename.rsplit(".", 1)[-1]
        if ext in _LANGUAGE_BY_EXT:
            return _LANGUAGE_BY_EXT[ext]
    return "unknown"


def _unquote_git_path(token: str) -> str:
    """Decode git C-quoted paths (e.g. unicode or spaces) and normalize slashes."""
    token = token.strip()
    if token == "/dev/null":
        return token
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner = token[1:-1]
        out = bytearray()
        i = 0
        escapes = {
            "a": 7,
            "b": 8,
            "f": 12,
            "n": 10,
            "r": 13,
            "t": 9,
            "v": 11,
            "\\": ord("\\"),
            '"': ord('"'),
        }
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in escapes:
                    out.append(escapes[nxt])
                    i += 2
                    continue
                if i + 3 < len(inner) and all(c in "01234567" for c in inner[i + 1 : i + 4]):
                    out.append(int(inner[i + 1 : i + 4], 8))
                    i += 4
                    continue
            out.extend(ch.encode("utf-8"))
            i += 1
        token = out.decode("utf-8", errors="replace")
    if token.startswith("a/") or token.startswith("b/"):
        token = token[2:]
    return token.replace("\\", "/")


def _split_diff_git_paths(line: str) -> tuple[str, str] | None:
    """Split a `diff --git a/... b/...` header even when paths contain spaces/quotes."""
    rest = line[len("diff --git ") :].strip()
    if not rest:
        return None
    if rest.startswith('"'):
        # Parse first quoted token
        i = 1
        escaped = False
        while i < len(rest):
            c = rest[i]
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                first = rest[: i + 1]
                second = rest[i + 1 :].strip()
                return _unquote_git_path(first), _unquote_git_path(second)
            i += 1
        return None

    marker = " b/"
    idx = rest.find(marker)
    if idx != -1 and rest.startswith("a/"):
        left = rest[:idx]
        right = rest[idx + 1 :]
        return _unquote_git_path(left), _unquote_git_path(right)

    parts = rest.split(" ", 1)
    if len(parts) == 2:
        return _unquote_git_path(parts[0]), _unquote_git_path(parts[1])
    return None


def parse_hunks(patch_text: str) -> tuple[tuple[ParsedHunk, ...], tuple[str, ...]]:
    """Parse unified diff hunks from either a standalone PR file patch or diff block."""
    normalized = patch_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    hunks: list[ParsedHunk] = []
    warnings: list[str] = []

    current_match: re.Match[str] | None = None
    old_line = 0
    new_line = 0
    added: list[int] = []
    deleted: list[int] = []
    raw: list[str] = []

    def _flush() -> None:
        nonlocal current_match, added, deleted, raw
        if current_match is None:
            return
        old_count_str = current_match.group("old_count")
        new_count_str = current_match.group("new_count")
        hunks.append(
            ParsedHunk(
                old_start=int(current_match.group("old_start")),
                old_count=int(old_count_str) if old_count_str is not None else 1,
                new_start=int(current_match.group("new_start")),
                new_count=int(new_count_str) if new_count_str is not None else 1,
                header=current_match.group("context").strip(),
                added_lines=tuple(added),
                deleted_lines=tuple(deleted),
                raw_lines=tuple(raw),
            )
        )
        current_match = None
        added = []
        deleted = []
        raw = []

    for idx, line in enumerate(lines, start=1):
        match = _HUNK_HEADER_RE.match(line)
        if match:
            _flush()
            current_match = match
            old_line = int(match.group("old_start"))
            new_line = int(match.group("new_start"))
            continue

        if current_match is None:
            if line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
                warnings.append(f"Line {idx}: diff content outside hunk header.")
            continue

        if line.startswith("+"):
            added.append(new_line)
            raw.append(line)
            new_line += 1
        elif line.startswith("-"):
            deleted.append(old_line)
            raw.append(line)
            old_line += 1
        elif line.startswith(" "):
            raw.append(line)
            old_line += 1
            new_line += 1
        elif line.startswith("\\ No newline at end of file"):
            raw.append(line)
        elif line == "":
            # Empty line inside truncated/normalized hunk acts as context
            raw.append(line)
            old_line += 1
            new_line += 1
        else:
            warnings.append(f"Line {idx}: unexpected hunk line prefix {line[:1]!r}.")
            _flush()

    _flush()
    return tuple(hunks), tuple(warnings)


def parse_unified_diff(diff_text: str) -> ParsedDiff:
    """Parse a full git unified diff string into per-file diffs safely."""
    if not diff_text or not diff_text.strip():
        return ParsedDiff()

    normalized = diff_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")

    blocks: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if line.startswith("diff --git "):
            if current:
                blocks.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append(current)

    if not blocks:
        return ParsedDiff(warnings=("No diff --git headers found in diff payload.",))

    parsed_files: list[ParsedFileDiff] = []
    warnings: list[str] = []
    truncated = False

    for block in blocks:
        header_paths = _split_diff_git_paths(block[0])
        if header_paths is None:
            warnings.append(f"Malformed diff header: {block[0][:120]}")
            continue
        old_path, new_path = header_paths

        status = FileChangeStatus.MODIFIED
        previous_path: str | None = None
        rename_similarity: float | None = None
        is_binary = False
        hunk_start_idx = len(block)

        for i, line in enumerate(block[1:], start=1):
            if line.startswith("@@ "):
                hunk_start_idx = i
                break
            if line.startswith("new file mode "):
                status = FileChangeStatus.ADDED
            elif line.startswith("deleted file mode "):
                status = FileChangeStatus.DELETED
            elif line.startswith("rename from "):
                status = FileChangeStatus.RENAMED
                previous_path = _unquote_git_path(line[len("rename from ") :])
            elif line.startswith("rename to "):
                status = FileChangeStatus.RENAMED
                new_path = _unquote_git_path(line[len("rename to ") :])
            elif (sim_match := _SIMILARITY_RE.match(line)) is not None:
                rename_similarity = round(int(sim_match.group(1)) / 100.0, 4)
            elif line == "GIT binary patch" or _BINARY_FILES_RE.match(line):
                is_binary = True
                status = FileChangeStatus.BINARY
            elif line.startswith("--- "):
                src = _unquote_git_path(line[4:])
                if src == "/dev/null":
                    status = FileChangeStatus.ADDED
                elif previous_path is None and status == FileChangeStatus.RENAMED:
                    previous_path = src
            elif line.startswith("+++ "):
                dst = _unquote_git_path(line[4:])
                if dst == "/dev/null":
                    status = FileChangeStatus.DELETED
                elif dst != "/dev/null":
                    new_path = dst

        target_path = old_path if status == FileChangeStatus.DELETED else new_path
        if is_binary:
            parsed_files.append(
                ParsedFileDiff(
                    path=target_path,
                    previous_path=previous_path,
                    status=FileChangeStatus.BINARY,
                    rename_similarity=rename_similarity,
                    is_binary=True,
                )
            )
            continue

        patch_body = "\n".join(block[hunk_start_idx:])
        hunks, hunk_warnings = parse_hunks(patch_body)
        if hunk_warnings:
            warnings.extend(f"{target_path}: {w}" for w in hunk_warnings)

        all_added: list[int] = []
        all_deleted: list[int] = []
        for hunk in hunks:
            all_added.extend(hunk.added_lines)
            all_deleted.extend(hunk.deleted_lines)

        parsed_files.append(
            ParsedFileDiff(
                path=target_path,
                previous_path=previous_path,
                status=status,
                rename_similarity=rename_similarity,
                is_binary=False,
                hunks=hunks,
                added_lines=tuple(all_added),
                deleted_lines=tuple(all_deleted),
                patch_text=patch_body,
            )
        )

    if diff_text.rstrip().endswith("...diff truncated..."):
        truncated = True

    return ParsedDiff(
        files=tuple(parsed_files),
        warnings=tuple(warnings),
        truncated=truncated,
    )


@dataclass(slots=True)
class PatchSummary:
    """Lightweight summary derived from a single GitHub PR file patch."""

    added_lines: tuple[int, ...] = field(default_factory=tuple)
    deleted_lines: tuple[int, ...] = field(default_factory=tuple)
    hunks: tuple[ParsedHunk, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)


def summarize_file_patch(patch_text: str | None) -> PatchSummary:
    """Parse a per-file `patch` string returned by GitHub's PR files endpoint."""
    if not patch_text:
        return PatchSummary()
    hunks, warnings = parse_hunks(patch_text)
    added: list[int] = []
    deleted: list[int] = []
    for hunk in hunks:
        added.extend(hunk.added_lines)
        deleted.extend(hunk.deleted_lines)
    return PatchSummary(
        added_lines=tuple(added),
        deleted_lines=tuple(deleted),
        hunks=hunks,
        warnings=warnings,
    )
