"""AST-backed evidence context extraction and strict subprocess guard verification for RID."""

from __future__ import annotations

import ast
import textwrap
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

from reflexiguard.analysis.clike_parsing import extract_clike_units
from reflexiguard.core.models import Finding
from reflexiguard.github.diff import infer_language

_SUBPROCESS_CALL_METHODS = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
)
_UNSAFE_SHELL_METHODS = frozenset({"getoutput", "getstatusoutput"})
_SHELL_INTERPRETERS = frozenset(
    {"sh", "bash", "dash", "zsh", "ash", "cmd", "cmd.exe", "powershell", "pwsh"}
)


@dataclass(frozen=True, slots=True)
class EvidenceScopeContext:
    """Expanded source context covering finding lines, enclosing function, and call sites."""

    enclosing_symbol: str | None
    related_symbols: tuple[str, ...]
    context_text: str
    is_subprocess_import: bool = False


@dataclass(frozen=True, slots=True)
class SubprocessSafetyReport:
    """Result of strict Python AST inspection over in-scope subprocess calls."""

    safe: bool
    call_count: int
    call_functions: tuple[str, ...]
    reasons: tuple[str, ...]


def _parse_python_source(
    *,
    file_lines: Sequence[str] | None,
    fallback_evidence: str = "",
) -> tuple[ast.Module | None, list[str]]:
    if file_lines:
        clean_lines = [
            str(ln).lstrip("\ufeff") if i == 0 else str(ln) for i, ln in enumerate(file_lines)
        ]
        raw_src = "\n".join(clean_lines)
        try:
            return ast.parse(raw_src), clean_lines
        except SyntaxError:
            dedented = textwrap.dedent(raw_src)
            try:
                return ast.parse(dedented), clean_lines
            except SyntaxError:
                return None, clean_lines

    ev = fallback_evidence.strip()
    if ev:
        try:
            return ast.parse(textwrap.dedent(ev)), ev.splitlines()
        except SyntaxError:
            return None, ev.splitlines()
    return None, []


def _collect_subprocess_aliases(tree: ast.Module) -> tuple[set[str], dict[str, str]]:
    """Collect module aliases and direct fn imports (`from subprocess import run`)."""
    mod_aliases: set[str] = set()
    direct_fns: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    mod_aliases.add(alias.asname or "subprocess")
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name in _SUBPROCESS_CALL_METHODS:
                    direct_fns[alias.asname or alias.name] = alias.name
    # Handle snippet-only inputs like `subprocess.run(...)` without an import header
    if not mod_aliases and not direct_fns:
        mod_aliases.add("subprocess")
    return mod_aliases, direct_fns


def _subprocess_method_name(
    call: ast.Call,
    mod_aliases: set[str],
    direct_fns: dict[str, str],
) -> str | None:
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id in mod_aliases and func.attr in _SUBPROCESS_CALL_METHODS:
            return func.attr
    elif isinstance(func, ast.Name) and func.id in direct_fns:
        return direct_fns[func.id]
    return None


def _function_spans(tree: ast.Module) -> list[tuple[str, int, int, ast.AST]]:
    spans: list[tuple[str, int, int, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", None) or start
            spans.append((node.name, start, end, node))
    spans.sort(key=lambda item: (item[2] - item[1], item[1]))
    return spans


def resolve_enclosing_symbol(
    file_lines: Sequence[str] | None,
    line_start: int,
    *,
    file_path: str = "snippet.py",
) -> str | None:
    """Return innermost function/method enclosing `line_start` across Python/C/C++/Java."""
    lang = infer_language(file_path).lower()
    if lang in {"c", "cpp", "java"} and file_lines:
        src = "\n".join(str(ln) for ln in file_lines).encode("utf-8", errors="replace")
        units = extract_clike_units(
            file_path,
            src,
            language=lang,
            changed_set=set(),
            patch_text="",
        )
        matches = [
            u
            for u in units
            if u.symbol_kind in {"function", "method"}
            and u.symbol_name
            and u.line_start <= line_start <= u.line_end
        ]
        if matches:
            return min(matches, key=lambda u: (u.line_end - u.line_start, u.line_start)).symbol_name
        return None

    tree, _ = _parse_python_source(file_lines=file_lines)
    if tree is None:
        return None
    for name, start, end, _ in _function_spans(tree):
        if start <= line_start <= end:
            return name
    return None


def _is_subprocess_import_finding(finding: Finding, file_lines: Sequence[str] | None) -> bool:
    rule_up = finding.rule_id.upper()
    if rule_up == "BANDIT:B404" or rule_up.endswith(":B404"):
        return True
    ev_low = finding.evidence.lower()
    if "import subprocess" in ev_low:
        return True
    if file_lines and 1 <= finding.line_start <= len(file_lines):
        line_low = str(file_lines[finding.line_start - 1]).lower()
        return "import subprocess" in line_low or (
            "from subprocess" in line_low and "import" in line_low
        )
    return False


def collect_evidence_context(
    *,
    file_lines: Sequence[str] | None,
    finding: Finding,
    window: int = 12,
) -> EvidenceScopeContext:
    """Collect narrow window + enclosing function + subprocess call-site context."""
    parts: list[str] = []
    if finding.evidence:
        parts.append(finding.evidence)

    tree, clean_lines = _parse_python_source(
        file_lines=file_lines,
        fallback_evidence=finding.evidence,
    )
    if clean_lines:
        lo = max(1, finding.line_start - window)
        hi = min(len(clean_lines), max(finding.line_end, finding.line_start) + window)
        parts.extend(clean_lines[lo - 1 : hi])

    lang = infer_language(finding.file).lower()
    is_sub_import = _is_subprocess_import_finding(finding, clean_lines if file_lines else None)
    enclosing_sym: str | None = None
    related_syms: list[str] = []

    if lang in {"c", "cpp", "java"} and file_lines:
        src = "\n".join(str(ln) for ln in file_lines)
        units = extract_clike_units(
            finding.file,
            src.encode("utf-8", errors="replace"),
            language=lang,
            changed_set=set(),
            patch_text="",
        )
        fn_matches = [
            u
            for u in units
            if u.symbol_kind in {"function", "method"}
            and u.symbol_name
            and u.line_start <= finding.line_start <= u.line_end
        ]
        if fn_matches:
            inner = min(fn_matches, key=lambda u: (u.line_end - u.line_start, u.line_start))
            enclosing_sym = inner.symbol_name
            parts.extend(
                str(ln) for ln in file_lines[max(0, inner.line_start - 1) : inner.line_end]
            )
        return EvidenceScopeContext(
            enclosing_symbol=enclosing_sym,
            related_symbols=(),
            context_text="\n".join(parts),
            is_subprocess_import=False,
        )

    if tree is not None and clean_lines:
        spans = _function_spans(tree)
        for name, start, end, _ in spans:
            if start <= finding.line_start <= end:
                enclosing_sym = name
                parts.extend(clean_lines[start - 1 : end])
                break

        if is_sub_import or enclosing_sym is None:
            mod_aliases, direct_fns = _collect_subprocess_aliases(tree)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if _subprocess_method_name(node, mod_aliases, direct_fns) is None:
                    continue
                c_start = node.lineno
                c_end = getattr(node, "end_lineno", None) or c_start
                parts.extend(clean_lines[max(0, c_start - 1) : c_end])
                for name, f_start, f_end, _ in spans:
                    if f_start <= c_start <= f_end:
                        if name not in related_syms:
                            related_syms.append(name)
                        parts.extend(clean_lines[f_start - 1 : f_end])
                        break

    return EvidenceScopeContext(
        enclosing_symbol=enclosing_sym,
        related_symbols=tuple(related_syms),
        context_text="\n".join(parts),
        is_subprocess_import=is_sub_import,
    )


def _extract_cmd_arg(call: ast.Call) -> ast.expr | None:
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg == "args":
            return kw.value
    return None


def _is_const_str_sequence(expr: ast.expr | None) -> tuple[bool, list[str], str | None]:
    if expr is None:
        return False, [], "Missing subprocess command argument."
    if not isinstance(expr, (ast.List, ast.Tuple)):
        return (
            False,
            [],
            (
                "Subprocess command argument must be a constant list/tuple, "
                f"got {type(expr).__name__}."
            ),
        )
    if not expr.elts:
        return False, [], "Subprocess command argument list cannot be empty."
    values: list[str] = []
    for elt in expr.elts:
        if isinstance(elt, ast.Starred):
            return False, [], "Starred unpacking inside subprocess command list is not constant."
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value):
            return (
                False,
                [],
                (
                    "Subprocess argument list contains non-constant or potentially "
                    "user-controlled input."
                ),
            )
        values.append(elt.value)

    exe_name = PurePosixPath(values[0].replace("\\", "/")).name.lower()
    if exe_name in _SHELL_INTERPRETERS and any(
        flag in values[1:3] for flag in ("-c", "/c", "-command", "/command")
    ):
        return False, values, f"Subprocess invokes nested shell interpreter `{exe_name}`."
    return True, values, None


def _check_single_subprocess_call(
    call: ast.Call,
    *,
    method_name: str,
) -> str | None:
    if method_name in _UNSAFE_SHELL_METHODS:
        return f"`subprocess.{method_name}` always executes via a system shell."

    shell_kw = next((kw for kw in call.keywords if kw.arg == "shell"), None)
    if shell_kw is None:
        return (
            f"`subprocess.{method_name}` at line {call.lineno} must explicitly set `shell=False`."
        )
    if not (isinstance(shell_kw.value, ast.Constant) and shell_kw.value.value is False):
        return (
            f"`subprocess.{method_name}` at line {call.lineno} does not use literal `shell=False`."
        )

    exec_kw = next((kw for kw in call.keywords if kw.arg == "executable"), None)
    if exec_kw is not None and not (
        isinstance(exec_kw.value, ast.Constant) and isinstance(exec_kw.value.value, str)
    ):
        return f"`executable=` at line {call.lineno} must be a constant string."

    cmd_ok, _, cmd_err = _is_const_str_sequence(_extract_cmd_arg(call))
    if not cmd_ok:
        return f"Line {call.lineno}: {cmd_err}"
    return None


def inspect_subprocess_safety(
    *,
    file_lines: Sequence[str] | None,
    finding: Finding,
    symbol_pattern: str | None = None,
) -> SubprocessSafetyReport:
    """Verify via Python AST that in-scope subprocess calls use const args and shell=False."""
    tree, _ = _parse_python_source(file_lines=file_lines, fallback_evidence=finding.evidence)
    if tree is None:
        return SubprocessSafetyReport(
            safe=False,
            call_count=0,
            call_functions=(),
            reasons=("Could not parse Python AST to verify subprocess guard.",),
        )

    mod_aliases, direct_fns = _collect_subprocess_aliases(tree)
    spans = _function_spans(tree)
    target_span: tuple[str, int, int] | None = None

    if file_lines:
        for name, start, end, _ in spans:
            if symbol_pattern and name == symbol_pattern:
                target_span = (name, start, end)
                break
            if not symbol_pattern and start <= finding.line_start <= end:
                target_span = (name, start, end)
                break
        if symbol_pattern and target_span is None:
            return SubprocessSafetyReport(
                safe=False,
                call_count=0,
                call_functions=(),
                reasons=(f"Target function `{symbol_pattern}` was not found in source lines.",),
            )

    calls_checked = 0
    call_funcs: list[str] = []
    errors: list[str] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        method = _subprocess_method_name(node, mod_aliases, direct_fns)
        if method is None:
            continue
        if target_span is not None and not (target_span[1] <= node.lineno <= target_span[2]):
            continue

        calls_checked += 1
        fn_owner = next(
            (name for name, s, e, _ in spans if s <= node.lineno <= e),
            "<module>",
        )
        if fn_owner not in call_funcs:
            call_funcs.append(fn_owner)
        err = _check_single_subprocess_call(node, method_name=method)
        if err is not None:
            errors.append(err)

    if calls_checked == 0:
        return SubprocessSafetyReport(
            safe=False,
            call_count=0,
            call_functions=(),
            reasons=(
                "No concrete subprocess invocation was found in the finding or function scope.",
            ),
        )
    if errors:
        return SubprocessSafetyReport(
            safe=False,
            call_count=calls_checked,
            call_functions=tuple(call_funcs),
            reasons=tuple(errors),
        )
    return SubprocessSafetyReport(
        safe=True,
        call_count=calls_checked,
        call_functions=tuple(call_funcs),
        reasons=(
            "Verified constant string argument list with explicit shell=False via Python AST.",
        ),
    )


__all__ = [
    "EvidenceScopeContext",
    "SubprocessSafetyReport",
    "collect_evidence_context",
    "inspect_subprocess_safety",
    "resolve_enclosing_symbol",
]
