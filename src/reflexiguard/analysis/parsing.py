"""Extensible Tree-sitter parser for changed symbol unit extraction."""

from __future__ import annotations

import importlib
from collections.abc import Sequence

import tree_sitter
import tree_sitter_python

from reflexiguard.analysis.clike_parsing import extract_clike_units
from reflexiguard.cache.keys import normalize_newlines, sha256_text
from reflexiguard.core.models import ChangedUnit
from reflexiguard.github.diff import infer_language


def _load_optional_language(module_name: str) -> tree_sitter.Language | None:
    try:
        mod = importlib.import_module(module_name)
        lang_fn = getattr(mod, "language", None)
        if callable(lang_fn):
            return tree_sitter.Language(lang_fn())
    except Exception:
        return None
    return None


class LanguageRegistry:
    """Registry mapping normalized language names to Tree-sitter Language objects."""

    def __init__(self) -> None:
        self._languages: dict[str, tree_sitter.Language] = {
            "python": tree_sitter.Language(tree_sitter_python.language()),
        }
        for lang_name, mod_name in (
            ("c", "tree_sitter_c"),
            ("cpp", "tree_sitter_cpp"),
            ("java", "tree_sitter_java"),
        ):
            loaded = _load_optional_language(mod_name)
            if loaded is not None:
                self._languages[lang_name] = loaded

    def register(self, name: str, language: tree_sitter.Language) -> None:
        """Register or override a Tree-sitter Language for a language name."""
        self._languages[name.lower()] = language

    def supports(self, language: str) -> bool:
        """Return True if a Tree-sitter grammar is registered for `language`."""
        return language.lower() in self._languages

    def get(self, language: str) -> tree_sitter.Language | None:
        """Fetch registered Language or None if unsupported."""
        return self._languages.get(language.lower())


DEFAULT_LANGUAGE_REGISTRY = LanguageRegistry()


def _node_text(node: tree_sitter.Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _ast_fingerprint(node: tree_sitter.Node, source_bytes: bytes) -> str:
    """Compute a whitespace- and comment-insensitive AST hash for a node subtree."""
    tokens: list[str] = []
    stack: list[tree_sitter.Node] = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "comment":
            continue
        if cur.child_count == 0:
            if cur.type in {"identifier", "string", "integer", "float", "true", "false", "none"}:
                tokens.append(f"{cur.type}:{_node_text(cur, source_bytes)}")
            else:
                tokens.append(cur.type)
        else:
            tokens.append(cur.type)
            for child in reversed(cur.children):
                stack.append(child)
    return sha256_text("|".join(tokens))


def _python_identifier_name(node: tree_sitter.Node, source_bytes: bytes) -> str | None:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _node_text(name_node, source_bytes)
    for child in node.children:
        if child.type == "identifier":
            return _node_text(child, source_bytes)
    return None


def _extract_python_units(
    file_path: str,
    source_bytes: bytes,
    changed_set: set[int],
    patch_text: str,
) -> list[ChangedUnit]:
    language = DEFAULT_LANGUAGE_REGISTRY.get("python")
    if language is None:
        return []
    parser = tree_sitter.Parser(language)
    tree = parser.parse(source_bytes)
    text_lines = normalize_newlines(source_bytes.decode("utf-8", errors="replace")).split("\n")

    raw_defs: list[tuple[str, str, int, int, tree_sitter.Node]] = []

    def _visit(node: tree_sitter.Node, class_stack: list[str]) -> None:
        target = node
        if node.type == "decorated_definition":
            definition = node.child_by_field_name("definition")
            if definition is None:
                for child in node.children:
                    if child.type in {"class_definition", "function_definition"}:
                        definition = child
                        break
            if definition is not None:
                target = definition

        if target.type == "class_definition":
            cls_name = _python_identifier_name(target, source_bytes) or "<anonymous_class>"
            qualified = ".".join([*class_stack, cls_name])
            line_start = node.start_point[0] + 1
            line_end = max(line_start, node.end_point[0] + 1)
            raw_defs.append((qualified, "class", line_start, line_end, node))
            for child in target.children:
                _visit(child, [*class_stack, cls_name])
            return

        if target.type == "function_definition":
            fn_name = _python_identifier_name(target, source_bytes) or "<anonymous_fn>"
            qualified = ".".join([*class_stack, fn_name])
            kind = "method" if class_stack else "function"
            line_start = node.start_point[0] + 1
            line_end = max(line_start, node.end_point[0] + 1)
            raw_defs.append((qualified, kind, line_start, line_end, node))
            for child in target.children:
                _visit(child, class_stack)
            return

        for child in node.children:
            _visit(child, class_stack)

    _visit(tree.root_node, [])

    units: list[ChangedUnit] = []
    for symbol_name, symbol_kind, line_start, line_end, node in raw_defs:
        intersecting = tuple(sorted(ln for ln in changed_set if line_start <= ln <= line_end))
        if changed_set and not intersecting:
            continue
        snippet = "\n".join(text_lines[line_start - 1 : line_end])
        content_hash = sha256_text(normalize_newlines(snippet))
        ast_hash = _ast_fingerprint(node, source_bytes)
        unit_id = sha256_text(f"{file_path}:{symbol_name}:{line_start}:{line_end}")[:16]
        units.append(
            ChangedUnit(
                unit_id=unit_id,
                file_path=file_path,
                language="python",
                symbol_name=symbol_name,
                symbol_kind=symbol_kind,
                line_start=line_start,
                line_end=line_end,
                changed_lines=intersecting,
                hunk_diff=patch_text if intersecting else "",
                ast_sha256=ast_hash,
                content_sha256=content_hash,
            )
        )

    # Fallback module-level unit(s) if non-blank changed lines lie outside defs (constants/imports)
    if changed_set:
        covered_lines = {ln for u in units for ln in u.changed_lines}
        covered_spans = sorted((u.line_start, u.line_end) for u in units)
        uncovered = [
            ln
            for ln in sorted(changed_set - covered_lines)
            if 1 <= ln <= len(text_lines) and text_lines[ln - 1].strip()
        ]
        if uncovered:
            groups: list[list[int]] = [[uncovered[0]]]
            for ln in uncovered[1:]:
                prev = groups[-1][-1]
                # Split separate module-level blocks only when an extracted AST unit lies between
                split_across_def = any(prev < s and e < ln for s, e in covered_spans)
                if split_across_def:
                    groups.append([ln])
                else:
                    groups[-1].append(ln)

            module_ast_hash = (
                _ast_fingerprint(tree.root_node, source_bytes)
                if not tree.root_node.has_error
                else None
            )
            for group in groups:
                line_start = group[0]
                line_end = group[-1]
                snippet = "\n".join(text_lines[line_start - 1 : line_end])
                units.append(
                    ChangedUnit(
                        unit_id=sha256_text(f"{file_path}:module:{line_start}:{line_end}")[:16],
                        file_path=file_path,
                        language="python",
                        symbol_name=None,
                        symbol_kind="module",
                        line_start=line_start,
                        line_end=line_end,
                        changed_lines=tuple(group),
                        hunk_diff=patch_text,
                        ast_sha256=module_ast_hash,
                        content_sha256=sha256_text(normalize_newlines(snippet)),
                    )
                )
    return units


def parse_source_units(
    file_path: str,
    source_bytes: bytes,
    *,
    language: str | None = None,
    changed_lines: Sequence[int] = (),
    patch_text: str = "",
    registry: LanguageRegistry | None = None,
) -> list[ChangedUnit]:
    """Extract structural ChangedUnit entries using Tree-sitter or hunk fallback."""
    resolved_lang = (language or infer_language(file_path)).lower()
    active_registry = registry or DEFAULT_LANGUAGE_REGISTRY
    changed_set = {ln for ln in changed_lines if ln >= 1}

    if resolved_lang == "python" and active_registry.supports("python"):
        units = _extract_python_units(file_path, source_bytes, changed_set, patch_text)
        if units:
            return units

    if resolved_lang in {"c", "cpp", "java"}:
        units = extract_clike_units(
            file_path,
            source_bytes,
            language=resolved_lang,
            changed_set=changed_set,
            patch_text=patch_text,
        )
        if units:
            return units

    normalized_text = normalize_newlines(source_bytes.decode("utf-8", errors="replace"))
    lines = normalized_text.split("\n")
    total_lines = max(1, len(lines))

    if changed_set:
        line_start = max(1, min(changed_set))
        line_end = min(total_lines, max(changed_set))
        line_end = max(line_start, line_end)
        snippet = "\n".join(lines[line_start - 1 : line_end])
        return [
            ChangedUnit(
                unit_id=sha256_text(f"{file_path}:hunk:{line_start}:{line_end}")[:16],
                file_path=file_path,
                language=resolved_lang,
                symbol_name=None,
                symbol_kind="file_hunk",
                line_start=line_start,
                line_end=line_end,
                changed_lines=tuple(sorted(changed_set)),
                hunk_diff=patch_text,
                ast_sha256=None,
                content_sha256=sha256_text(snippet),
            )
        ]

    if not normalized_text.strip():
        return []

    return [
        ChangedUnit(
            unit_id=sha256_text(f"{file_path}:file:1:{total_lines}")[:16],
            file_path=file_path,
            language=resolved_lang,
            symbol_name=None,
            symbol_kind="file",
            line_start=1,
            line_end=total_lines,
            changed_lines=(),
            hunk_diff="",
            ast_sha256=None,
            content_sha256=sha256_text(normalized_text),
        )
    ]


def enclosing_symbol_for_line(units: Sequence[ChangedUnit], line: int) -> str | None:
    """Return the innermost named symbol enclosing `line`, if any."""
    candidates = [
        unit for unit in units if unit.symbol_name and unit.line_start <= line <= unit.line_end
    ]
    if not candidates:
        return None
    best = min(candidates, key=lambda u: (u.line_end - u.line_start, u.line_start))
    return best.symbol_name
