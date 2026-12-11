"""Deterministic zero-execution C, C++, and Java lexical/brace-scope unit extractor."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from reflexiguard.cache.keys import normalize_newlines, sha256_text
from reflexiguard.core.models import ChangedUnit

_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "synchronized",
        "do",
        "sizeof",
        "alignof",
        "typeof",
        "decltype",
        "static_assert",
        "requires",
        "try",
        "finally",
    }
)

_CONTAINER_KEYWORDS = frozenset({"class", "interface", "enum", "record", "struct", "namespace"})
_QUALIFIER_TAIL_KEYWORDS = frozenset(
    {"const", "volatile", "noexcept", "override", "final", "throws", "mutable"}
)


@dataclass(frozen=True, slots=True)
class ClikeToken:
    """Single source token preserving 1-based line number."""

    kind: str  # "ident", "num", "str", "op", "preproc"
    text: str
    line: int


@dataclass(frozen=True, slots=True)
class _OpenScope:
    symbol_name: str | None
    symbol_kind: str | None
    start_line: int
    start_tok: int
    is_container: bool
    container_name: str | None = None


@dataclass(frozen=True, slots=True)
class _RawClikeUnit:
    symbol_name: str
    symbol_kind: str
    line_start: int
    line_end: int
    start_tok: int
    end_tok: int


def _scan_string_or_char(text: str, pos: int, line: int) -> tuple[int, int, str]:
    quote = text[pos]
    end = pos + 1
    n = len(text)
    while end < n:
        ch = text[end]
        if ch == "\\":
            end += 2
            continue
        if ch == "\n":
            line += 1
        if ch == quote:
            end += 1
            break
        end += 1
    return end, line, text[pos:end]


def _scan_block_comment(text: str, pos: int, line: int) -> tuple[int, int]:
    end = pos + 2
    n = len(text)
    while end < n:
        if text[end] == "\n":
            line += 1
        elif text[end] == "*" and end + 1 < n and text[end + 1] == "/":
            return end + 2, line
        end += 1
    return n, line


def _scan_preprocessor(text: str, pos: int, line: int) -> tuple[int, int, str]:
    end = pos
    n = len(text)
    while end < n:
        ch = text[end]
        if ch == "\n":
            prev_bs = end > pos and text[end - 1] == "\\"
            line += 1
            end += 1
            if not prev_bs:
                break
            continue
        end += 1
    return end, line, text[pos:end].strip()


def tokenize_clike(source_text: str) -> list[ClikeToken]:
    """Tokenize C, C++, or Java source ignoring whitespace and comments."""
    cleaned = normalize_newlines(source_text.lstrip("\ufeff"))
    tokens: list[ClikeToken] = []
    pos = 0
    line = 1
    n = len(cleaned)

    while pos < n:
        ch = cleaned[pos]
        if ch in (" ", "\t", "\r"):
            pos += 1
        elif ch == "\n":
            line += 1
            pos += 1
        elif ch == "/" and pos + 1 < n and cleaned[pos + 1] == "/":
            nl = cleaned.find("\n", pos + 2)
            pos = n if nl == -1 else nl
        elif ch == "/" and pos + 1 < n and cleaned[pos + 1] == "*":
            pos, line = _scan_block_comment(cleaned, pos, line)
        elif ch in ('"', "'"):
            start_line = line
            pos, line, lit = _scan_string_or_char(cleaned, pos, line)
            tokens.append(ClikeToken("str", lit, start_line))
        elif ch == "#" and (
            pos == 0 or cleaned[pos - 1] == "\n" or not tokens or tokens[-1].line < line
        ):
            start_line = line
            pos, line, dir_text = _scan_preprocessor(cleaned, pos, line)
            tokens.append(ClikeToken("preproc", dir_text, start_line))
        elif ch.isalpha() or ch == "_":
            end = pos + 1
            while end < n and (cleaned[end].isalnum() or cleaned[end] == "_"):
                end += 1
            tokens.append(ClikeToken("ident", cleaned[pos:end], line))
            pos = end
        elif ch.isdigit():
            end = pos + 1
            while end < n and (cleaned[end].isalnum() or cleaned[end] in (".", "_", "'")):
                end += 1
            tokens.append(ClikeToken("num", cleaned[pos:end], line))
            pos = end
        else:
            tokens.append(ClikeToken("op", ch, line))
            pos += 1
    return tokens


def tokens_ast_sha256(tokens: Sequence[ClikeToken]) -> str:
    """Compute a comment- and formatting-insensitive token fingerprint."""
    parts = [f"{tok.kind}:{tok.text}" for tok in tokens]
    return sha256_text("|".join(parts))


def _find_matching_open_paren(tokens: Sequence[ClikeToken], close_idx: int) -> int | None:
    depth = 0
    idx = close_idx
    while idx >= 0:
        t = tokens[idx].text
        if t == ")":
            depth += 1
        elif t == "(":
            depth -= 1
            if depth == 0:
                return idx
        idx -= 1
    return None


def _strip_callable_suffix(
    tokens: Sequence[ClikeToken], header_start: int, open_brace_idx: int
) -> int | None:
    """Walk backwards from `{` over qualifiers/throws/member-initializers to find `)`."""
    idx = open_brace_idx - 1
    while idx >= header_start:
        tok = tokens[idx]
        if tok.text == ")":
            return idx
        if tok.text == ">":
            return None
        if tok.kind == "op" and tok.text not in {":", ",", "."}:
            return None
        if tok.kind == "ident" and tok.text not in _QUALIFIER_TAIL_KEYWORDS:
            # Allow `throws Ex1, Ex2` or C++ `: field(val)` initializer lists
            if ":" in {tokens[j].text for j in range(header_start, idx)}:
                idx -= 1
                continue
            if "throws" in {tokens[j].text for j in range(header_start, idx)}:
                idx -= 1
                continue
            return None
        idx -= 1
    return None


def _detect_container(
    tokens: Sequence[ClikeToken],
    stmt_start: int,
    open_brace_idx: int,
) -> tuple[str, str] | None:
    """Return `(kind, name)` when header declares a container scope."""
    for idx in range(stmt_start, open_brace_idx):
        tok = tokens[idx]
        if tok.kind == "op" and tok.text in {"=", "("}:
            return None
        if tok.kind == "ident" and tok.text in _CONTAINER_KEYWORDS:
            kind = tok.text
            look = idx + 1
            if (
                kind == "enum"
                and look < open_brace_idx
                and tokens[look].text in {"class", "struct"}
            ):
                look += 1
            if look < open_brace_idx and tokens[look].kind == "ident":
                return kind, tokens[look].text
            return kind, f"<anonymous_{kind}>"
    return None


def _has_top_level_equals(tokens: Sequence[ClikeToken], start: int, end: int) -> bool:
    paren = 0
    for idx in range(start, end):
        t = tokens[idx].text
        if t == "(":
            paren += 1
        elif t == ")":
            paren = max(0, paren - 1)
        elif t == "=" and paren == 0:
            return True
    return False


def _detect_callable(
    tokens: Sequence[ClikeToken],
    stmt_start: int,
    open_brace_idx: int,
    container_stack: Sequence[str],
) -> tuple[str, str] | None:
    """Return `(symbol_name, kind)` if header before `{` is a C/C++/Java function or method."""
    if open_brace_idx <= stmt_start:
        return None
    if _has_top_level_equals(tokens, stmt_start, open_brace_idx):
        return None

    close_paren = _strip_callable_suffix(tokens, stmt_start, open_brace_idx)
    if close_paren is None:
        return None
    open_paren = _find_matching_open_paren(tokens, close_paren)
    if open_paren is None or open_paren <= stmt_start:
        return None

    name_tok = tokens[open_paren - 1]
    if name_tok.kind != "ident" or name_tok.text in _CONTROL_KEYWORDS:
        return None

    raw_name = name_tok.text
    is_destructor = open_paren - 2 >= stmt_start and tokens[open_paren - 2].text == "~"
    if is_destructor:
        raw_name = f"~{raw_name}"

    qual_prefix: list[str] = []
    if (
        open_paren - 4 >= stmt_start
        and tokens[open_paren - 2].text == ":"
        and tokens[open_paren - 3].text == ":"
        and tokens[open_paren - 4].kind == "ident"
    ):
        qual_prefix.append(tokens[open_paren - 4].text)

    if qual_prefix:
        full_name = ".".join([*container_stack, *qual_prefix, raw_name])
        return full_name, "method"
    if container_stack:
        innermost = container_stack[-1]
        kind = "constructor" if raw_name in {innermost, f"~{innermost}"} else "method"
        return ".".join([*container_stack, raw_name]), kind
    return raw_name, "function"


def _classify_open_scope(
    tokens: Sequence[ClikeToken],
    stmt_start: int,
    open_brace_idx: int,
    container_stack: Sequence[str],
) -> _OpenScope:
    header_line = (
        tokens[stmt_start].line if stmt_start < len(tokens) else tokens[open_brace_idx].line
    )
    container = _detect_container(tokens, stmt_start, open_brace_idx)
    if container is not None:
        kind, cname = container
        qualified = ".".join([*container_stack, cname])
        return _OpenScope(
            symbol_name=qualified,
            symbol_kind=kind,
            start_line=header_line,
            start_tok=stmt_start,
            is_container=True,
            container_name=cname,
        )

    callable_info = _detect_callable(tokens, stmt_start, open_brace_idx, container_stack)
    if callable_info is not None:
        fname, fkind = callable_info
        return _OpenScope(
            symbol_name=fname,
            symbol_kind=fkind,
            start_line=header_line,
            start_tok=stmt_start,
            is_container=False,
        )

    return _OpenScope(
        symbol_name=None,
        symbol_kind=None,
        start_line=tokens[open_brace_idx].line,
        start_tok=open_brace_idx,
        is_container=False,
    )


def _find_raw_clike_units(tokens: Sequence[ClikeToken]) -> list[_RawClikeUnit]:
    """Walk tokens once and extract balanced container and callable units."""
    raw_units: list[_RawClikeUnit] = []
    scope_stack: list[_OpenScope] = []
    container_stack: list[str] = []
    stmt_start = 0

    for idx, tok in enumerate(tokens):
        if tok.kind == "preproc":
            stmt_start = idx + 1
            continue
        if tok.text == ";":
            stmt_start = idx + 1
            continue
        if tok.text == "{":
            # Strip leading visibility/annotation noise only when starting fresh statement
            scope = _classify_open_scope(tokens, min(stmt_start, idx), idx, container_stack)
            scope_stack.append(scope)
            if scope.is_container and scope.container_name:
                container_stack.append(scope.container_name)
            stmt_start = idx + 1
            continue
        if tok.text == "}":
            if scope_stack:
                closed = scope_stack.pop()
                if closed.is_container and container_stack:
                    container_stack.pop()
                if closed.symbol_name and closed.symbol_kind:
                    raw_units.append(
                        _RawClikeUnit(
                            symbol_name=closed.symbol_name,
                            symbol_kind=closed.symbol_kind,
                            line_start=closed.start_line,
                            line_end=max(closed.start_line, tok.line),
                            start_tok=closed.start_tok,
                            end_tok=idx,
                        )
                    )
            stmt_start = idx + 1

    raw_units.sort(key=lambda u: (u.line_start, u.line_end, u.symbol_name))
    return raw_units


def _uncovered_block_units(
    *,
    file_path: str,
    language: str,
    text_lines: Sequence[str],
    changed_set: set[int],
    covered_units: Sequence[ChangedUnit],
    patch_text: str,
    file_ast_hash: str,
) -> list[ChangedUnit]:
    covered_lines = {ln for u in covered_units for ln in u.changed_lines}
    covered_spans = sorted((u.line_start, u.line_end) for u in covered_units)
    uncovered = [
        ln
        for ln in sorted(changed_set - covered_lines)
        if 1 <= ln <= len(text_lines) and text_lines[ln - 1].strip()
    ]
    if not uncovered:
        return []

    groups: list[list[int]] = [[uncovered[0]]]
    for ln in uncovered[1:]:
        prev = groups[-1][-1]
        if any(prev < s and e < ln for s, e in covered_spans):
            groups.append([ln])
        else:
            groups[-1].append(ln)

    extra: list[ChangedUnit] = []
    for group in groups:
        ls, le = group[0], group[-1]
        snippet = "\n".join(text_lines[ls - 1 : le])
        extra.append(
            ChangedUnit(
                unit_id=sha256_text(f"{file_path}:file_scope:{ls}:{le}")[:16],
                file_path=file_path,
                language=language,
                symbol_name=None,
                symbol_kind="module",
                line_start=ls,
                line_end=le,
                changed_lines=tuple(group),
                hunk_diff=patch_text,
                ast_sha256=file_ast_hash,
                content_sha256=sha256_text(normalize_newlines(snippet)),
            )
        )
    return extra


def extract_clike_units(
    file_path: str,
    source_bytes: bytes,
    *,
    language: str,
    changed_set: set[int],
    patch_text: str,
) -> list[ChangedUnit]:
    """Extract structural C, C++, or Java ChangedUnit records from source bytes."""
    normalized = normalize_newlines(source_bytes.decode("utf-8-sig", errors="replace"))
    if not normalized.strip():
        return []
    text_lines = normalized.split("\n")
    tokens = tokenize_clike(normalized)
    raw_units = _find_raw_clike_units(tokens)

    units: list[ChangedUnit] = []
    for raw in raw_units:
        intersecting = tuple(
            sorted(ln for ln in changed_set if raw.line_start <= ln <= raw.line_end)
        )
        if changed_set and not intersecting:
            continue
        snippet = "\n".join(text_lines[raw.line_start - 1 : raw.line_end])
        sub_tokens = tokens[raw.start_tok : raw.end_tok + 1]
        units.append(
            ChangedUnit(
                unit_id=sha256_text(
                    f"{file_path}:{raw.symbol_name}:{raw.line_start}:{raw.line_end}"
                )[:16],
                file_path=file_path,
                language=language,
                symbol_name=raw.symbol_name,
                symbol_kind=raw.symbol_kind,
                line_start=raw.line_start,
                line_end=raw.line_end,
                changed_lines=intersecting,
                hunk_diff=patch_text if intersecting else "",
                ast_sha256=tokens_ast_sha256(sub_tokens),
                content_sha256=sha256_text(normalize_newlines(snippet)),
            )
        )

    if changed_set:
        units.extend(
            _uncovered_block_units(
                file_path=file_path,
                language=language,
                text_lines=text_lines,
                changed_set=changed_set,
                covered_units=units,
                patch_text=patch_text,
                file_ast_hash=tokens_ast_sha256(tokens),
            )
        )
    return units
