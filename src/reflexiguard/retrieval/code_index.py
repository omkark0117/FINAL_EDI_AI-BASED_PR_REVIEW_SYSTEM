"""Deterministic lightweight code context retrieval (callers, callees, tests)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from reflexiguard.analysis.incremental import (
    is_dependency_manifest,
    is_generated_or_vendor,
    is_probably_binary,
    is_security_sensitive_path,
)
from reflexiguard.analysis.symbols import SymbolEntry, SymbolIndex
from reflexiguard.cache.keys import sha256_text
from reflexiguard.core.models import ChangedFile, ChangedUnit
from reflexiguard.llm.estimator import estimate_tokens, truncate_to_token_budget
from reflexiguard.llm.prompts import (
    RetrievalSnippet,
    format_numbered_lines,
    sanitize_untrusted_text,
)

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\b")
_CALL_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
_PY_STOPWORDS = frozenset(
    {
        "self",
        "cls",
        "None",
        "True",
        "False",
        "return",
        "import",
        "from",
        "class",
        "def",
        "async",
        "await",
        "with",
        "for",
        "while",
        "elif",
        "else",
        "try",
        "except",
        "finally",
        "raise",
        "assert",
        "pass",
        "break",
        "continue",
        "lambda",
        "yield",
        "global",
        "nonlocal",
        "not",
        "and",
        "str",
        "int",
        "float",
        "bool",
        "list",
        "dict",
        "set",
        "tuple",
        "len",
        "range",
        "print",
        "isinstance",
        "ValueError",
        "TypeError",
        "RuntimeError",
        "KeyError",
        "Exception",
        # C / C++ / Java common keywords & built-ins
        "public",
        "private",
        "protected",
        "static",
        "final",
        "void",
        "boolean",
        "byte",
        "short",
        "long",
        "double",
        "char",
        "unsigned",
        "signed",
        "const",
        "volatile",
        "struct",
        "enum",
        "interface",
        "implements",
        "extends",
        "package",
        "throws",
        "throw",
        "catch",
        "switch",
        "case",
        "default",
        "sizeof",
        "typedef",
        "namespace",
        "using",
        "nullptr",
        "null",
        "new",
        "delete",
        "this",
        "super",
        "String",
        "Object",
        "System",
    }
)


@dataclass(frozen=True, slots=True)
class _CandidatePassage:
    priority: int
    file_path: str
    line_start: int
    line_end: int
    label: str
    content: str


@dataclass(frozen=True, slots=True)
class CodeContextBundle:
    """Bounded code & test context snippets plus hash for cache invalidation."""

    code_snippets: tuple[RetrievalSnippet, ...]
    test_snippets: tuple[RetrievalSnippet, ...]
    context_hash: str


def _is_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    name = parts[-1]
    return (
        "tests" in parts[:-1]
        or "test" in parts[:-1]
        or name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
    )


def _is_eligible_text_file(path: str) -> bool:
    return not (
        is_probably_binary(path) or is_generated_or_vendor(path) or is_dependency_manifest(path)
    )


def extract_candidate_identifiers(text: str, *, limit: int = 16) -> tuple[str, ...]:
    """Extract likely callee/type identifiers ordered with call targets first."""
    seen: list[str] = []
    seen_set: set[str] = set()
    for pattern in (_CALL_IDENT_RE, _IDENT_RE):
        for match in pattern.finditer(text):
            ident = match.group(1)
            if ident in _PY_STOPWORDS or ident in seen_set:
                continue
            seen_set.add(ident)
            seen.append(ident)
            if len(seen) >= limit:
                return tuple(seen)
    return tuple(seen)


class CodeContextRetriever:
    """Retrieves callers, callees, related PR changes, and test snippets within budgets."""

    def __init__(
        self,
        *,
        file_lines_by_path: Mapping[str, Sequence[str]],
        symbol_index: SymbolIndex | None = None,
        units_by_file: Mapping[str, Sequence[ChangedUnit]] | None = None,
        changed_files: Mapping[str, ChangedFile] | None = None,
    ) -> None:
        self._lines = {
            p.replace("\\", "/").lstrip("./"): lines
            for p, lines in file_lines_by_path.items()
            if _is_eligible_text_file(p)
        }
        self._symbol_index = symbol_index
        self._units_by_file = units_by_file or {}
        self._changed_files = changed_files or {}

    def _overlaps_target(self, unit: ChangedUnit, path: str, start: int, end: int) -> bool:
        if path != unit.file_path:
            return False
        return not (end < unit.line_start or start > unit.line_end)

    def _collect_all_symbols(self) -> list[SymbolEntry]:
        entries: list[SymbolEntry] = []
        seen_keys: set[tuple[str, str, int]] = set()
        if self._symbol_index is not None:
            for path in sorted(self._lines):
                for entry in self._symbol_index.find_by_file(path):
                    key = (entry.file_path, entry.symbol_name, entry.line_start)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        entries.append(entry)
        for path, units in sorted(self._units_by_file.items()):
            for unit in units:
                if not unit.symbol_name:
                    continue
                key = (path, unit.symbol_name, unit.line_start)
                if key not in seen_keys:
                    seen_keys.add(key)
                    entries.append(
                        SymbolEntry(
                            file_path=path,
                            symbol_name=unit.symbol_name,
                            symbol_kind=unit.symbol_kind or "symbol",
                            language=unit.language,
                            line_start=unit.line_start,
                            line_end=unit.line_end,
                            ast_sha256=unit.ast_sha256,
                            content_sha256=unit.content_sha256,
                        )
                    )
        return entries

    def _format_span(self, file_path: str, start_line: int, end_line: int) -> str:
        lines = self._lines.get(file_path)
        if not lines:
            return ""
        lo = max(1, start_line)
        hi = min(len(lines), max(lo, end_line), lo + 28)
        snippet = format_numbered_lines(lines, lo, hi)
        return sanitize_untrusted_text(snippet)

    def retrieve_for_unit(
        self,
        unit: ChangedUnit,
        *,
        max_passages: int = 3,
        max_tokens: int = 700,
        include_tests: bool = True,
        max_test_passages: int = 2,
        max_test_tokens: int = 400,
    ) -> CodeContextBundle:
        """Gather bounded, deduplicated, secret-redacted code and test context."""
        unit_lines = self._lines.get(unit.file_path, ())
        unit_text = "\n".join(
            unit_lines[max(0, unit.line_start - 1) : min(len(unit_lines), unit.line_end)]
        )
        identifiers = extract_candidate_identifiers(unit_text)
        candidates: list[_CandidatePassage] = []
        all_symbols = self._collect_all_symbols()

        # 1. Callees / referenced symbols in repo
        by_leaf: dict[str, list[SymbolEntry]] = {}
        for entry in all_symbols:
            leaf = entry.symbol_name.split(".")[-1]
            by_leaf.setdefault(leaf, []).append(entry)

        for ident in identifiers:
            for entry in by_leaf.get(ident, ()):
                if self._overlaps_target(unit, entry.file_path, entry.line_start, entry.line_end):
                    continue
                if _is_test_path(entry.file_path):
                    continue
                body = self._format_span(entry.file_path, entry.line_start, entry.line_end)
                if body:
                    candidates.append(
                        _CandidatePassage(
                            priority=100,
                            file_path=entry.file_path,
                            line_start=entry.line_start,
                            line_end=entry.line_end,
                            label=f"callee {entry.file_path}:{entry.symbol_name}",
                            content=body,
                        )
                    )

        # 2. Callers referencing the reviewed unit symbol
        if unit.symbol_name:
            leaf_name = unit.symbol_name.split(".")[-1]
            if leaf_name not in _PY_STOPWORDS and len(leaf_name) >= 3:
                caller_re = re.compile(rf"\b{re.escape(leaf_name)}\b")
                for path, lines in sorted(self._lines.items()):
                    if _is_test_path(path):
                        continue
                    for idx, line in enumerate(lines, start=1):
                        if self._overlaps_target(unit, path, idx, idx):
                            continue
                        if caller_re.search(line):
                            lo = max(1, idx - 3)
                            hi = min(len(lines), idx + 4)
                            body = self._format_span(path, lo, hi)
                            if body:
                                prio = 95 if path != unit.file_path else 80
                                candidates.append(
                                    _CandidatePassage(
                                        priority=prio,
                                        file_path=path,
                                        line_start=lo,
                                        line_end=hi,
                                        label=f"caller {path}:{lo}-{hi}",
                                        content=body,
                                    )
                                )
                            break

        # 3. Related changed files in the same PR
        for cf_path in sorted(self._changed_files):
            if cf_path == unit.file_path or _is_test_path(cf_path) or cf_path not in self._lines:
                continue
            cf = self._changed_files[cf_path]
            anchor = cf.added_lines[0] if cf.added_lines else 1
            lo = max(1, anchor - 2)
            hi = min(len(self._lines[cf_path]), anchor + 14)
            body = self._format_span(cf_path, lo, hi)
            if body:
                prio = 70 if is_security_sensitive_path(cf_path) else 50
                candidates.append(
                    _CandidatePassage(
                        priority=prio,
                        file_path=cf_path,
                        line_start=lo,
                        line_end=hi,
                        label=f"related {cf_path}:{lo}-{hi}",
                        content=body,
                    )
                )

        selected_code = self._select_within_budget(
            candidates,
            max_passages=max_passages,
            max_tokens=max_tokens,
        )

        selected_tests: tuple[RetrievalSnippet, ...] = ()
        if include_tests:
            selected_tests = self._retrieve_tests(
                unit,
                max_passages=max_test_passages,
                max_tokens=max_test_tokens,
            )

        hash_input = "\n".join(
            [f"{s.label}|{s.content}" for s in (*selected_code, *selected_tests)]
        )
        return CodeContextBundle(
            code_snippets=selected_code,
            test_snippets=selected_tests,
            context_hash=sha256_text(hash_input),
        )

    def _retrieve_tests(
        self,
        unit: ChangedUnit,
        *,
        max_passages: int,
        max_tokens: int,
    ) -> tuple[RetrievalSnippet, ...]:
        stem = unit.file_path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        leaf = unit.symbol_name.split(".")[-1] if unit.symbol_name else ""
        candidates: list[_CandidatePassage] = []

        for path, lines in sorted(self._lines.items()):
            if not _is_test_path(path):
                continue
            match_line: int | None = None
            score = 0
            if leaf and len(leaf) >= 3:
                leaf_re = re.compile(rf"\b{re.escape(leaf)}\b")
                for idx, ln in enumerate(lines, start=1):
                    if leaf_re.search(ln):
                        match_line = idx
                        score = 100
                        break
            if match_line is None and stem and stem in path.lower():
                match_line = 1
                score = 60
            if match_line is not None:
                lo = max(1, match_line - 3)
                hi = min(len(lines), match_line + 18)
                body = self._format_span(path, lo, hi)
                if body:
                    candidates.append(
                        _CandidatePassage(
                            priority=score,
                            file_path=path,
                            line_start=lo,
                            line_end=hi,
                            label=f"test {path}:{lo}-{hi}",
                            content=body,
                        )
                    )

        return self._select_within_budget(
            candidates,
            max_passages=max_passages,
            max_tokens=max_tokens,
        )

    def _select_within_budget(
        self,
        candidates: Sequence[_CandidatePassage],
        *,
        max_passages: int,
        max_tokens: int,
    ) -> tuple[RetrievalSnippet, ...]:
        ranked = sorted(
            candidates,
            key=lambda c: (-c.priority, c.file_path, c.line_start, c.line_end),
        )
        selected: list[RetrievalSnippet] = []
        seen_spans: list[tuple[str, int, int]] = []
        used_tokens = 0

        for cand in ranked:
            if len(selected) >= max_passages or used_tokens >= max_tokens:
                break
            overlaps = any(
                sp_path == cand.file_path
                and not (cand.line_end < sp_start or cand.line_start > sp_end)
                for sp_path, sp_start, sp_end in seen_spans
            )
            if overlaps:
                continue

            remaining = max_tokens - used_tokens
            clipped = truncate_to_token_budget(cand.content, remaining)
            if not clipped:
                continue
            cost = estimate_tokens(clipped)
            selected.append(RetrievalSnippet(label=cand.label, content=clipped))
            seen_spans.append((cand.file_path, cand.line_start, cand.line_end))
            used_tokens += cost

        return tuple(selected)


__all__ = [
    "CodeContextBundle",
    "CodeContextRetriever",
    "extract_candidate_identifiers",
]
