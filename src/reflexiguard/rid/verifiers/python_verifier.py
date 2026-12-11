"""Deterministic Python AST evidence verifier for EVPI predicates (C1-C3)."""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence

from reflexiguard.rid.evidence import (
    _function_spans,
    _parse_python_source,
    inspect_subprocess_safety,
    resolve_enclosing_symbol,
)
from reflexiguard.rid.models import (
    EvidenceLocation,
    EvidenceVerificationResult,
    PredicateType,
    VerificationOutcome,
)
from reflexiguard.rid.verifiers import (
    VerificationRequest,
    build_verification_result,
    extract_snippet,
)

_SQL_CALL_NAMES = frozenset({"execute", "executemany", "executescript", "raw", "text"})
_PLACEHOLDER_RE = re.compile(
    r"(?:%s|\?|%\([A-Za-z_][A-Za-z0-9_]*\)s|:[A-Za-z_][A-Za-z0-9_]*|\$\d+)"
)
_PATH_CANON_FUNCS = frozenset({"realpath", "abspath", "resolve", "safe_join"})
_PATH_CONTAINMENT_CALLS = frozenset({"commonpath", "commonprefix", "is_relative_to", "startswith"})
_FILE_IO_CALLS = frozenset(
    {
        "open",
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "unlink",
        "mkdir",
        "rmdir",
        "send_from_directory",
        "copyfile",
        "copy",
        "move",
        "rmtree",
    }
)
_SECURITY_CATEGORIES = frozenset({"security", "secret_exposure", "dependency"})


def _find_target_scope(
    tree: ast.Module,
    line_start: int,
    symbol_pattern: str | None,
) -> tuple[str | None, ast.AST, int, int]:
    spans = _function_spans(tree)
    for name, start, end, node in spans:
        if symbol_pattern and name == symbol_pattern:
            return name, node, start, end
        if not symbol_pattern and start <= line_start <= end:
            return name, node, start, end
    return None, tree, 1, max((getattr(n, "end_lineno", 1) or 1 for n in ast.walk(tree)), default=1)


def _call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _is_unsafe_sql_expr(expr: ast.expr, const_strings: dict[str, str]) -> tuple[bool, str | None]:
    if isinstance(expr, ast.JoinedStr):
        return True, "SQL query uses an f-string interpolation."
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True, "SQL query uses string concatenation or `%` formatting."
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
    ):
        return True, "SQL query uses `.format(...)` string interpolation."
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return False, None
    if isinstance(expr, ast.Name) and expr.id in const_strings:
        return False, None
    return False, "non_constant_sql"


def _collect_local_sql_strings(scope_node: ast.AST) -> tuple[dict[str, str], dict[str, str]]:
    """Track literal SQL assignments vs dynamic string constructions inside a function."""
    const_sql: dict[str, str] = {}
    unsafe_sql: dict[str, str] = {}
    for node in ast.walk(scope_node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt = node.targets[0]
            if not isinstance(tgt, ast.Name):
                continue
            is_bad, msg = _is_unsafe_sql_expr(node.value, const_sql)
            if is_bad and msg:
                unsafe_sql[tgt.id] = msg
                const_sql.pop(tgt.id, None)
            elif isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                const_sql[tgt.id] = node.value.value
                unsafe_sql.pop(tgt.id, None)
            elif msg == "non_constant_sql":
                const_sql.pop(tgt.id, None)
    return const_sql, unsafe_sql


def _verify_parameterized_sql(
    request: VerificationRequest,
    tree: ast.Module,
    clean_lines: Sequence[str],
) -> EvidenceVerificationResult:
    sym, scope_node, _, _ = _find_target_scope(
        tree, request.finding.line_start, request.scope.symbol_pattern
    )
    if request.scope.symbol_pattern and sym is None:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language="python",
            rule_type=PredicateType.PYTHON_PARAMETERIZED_SQL.value,
            verification_method="python_ast_sql_v1",
            verifier_version="evpi-python-ast-v2",
            failure_reason=f"Target function `{request.scope.symbol_pattern}` not found.",
        )
    const_sql, unsafe_sql = _collect_local_sql_strings(scope_node)
    sql_calls = [
        n
        for n in ast.walk(scope_node)
        if isinstance(n, ast.Call) and _call_name(n) in _SQL_CALL_NAMES and n.args
    ]
    if not sql_calls:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language="python",
            rule_type=PredicateType.PYTHON_PARAMETERIZED_SQL.value,
            verification_method="python_ast_sql_v1",
            verifier_version="evpi-python-ast-v2",
            enclosing_symbol=sym,
            failure_reason="No database SQL execution call was found in scope.",
        )

    locs: list[EvidenceLocation] = []
    for call in sql_calls:
        query_expr = call.args[0]
        if isinstance(query_expr, ast.Name) and query_expr.id in unsafe_sql:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.REJECTED,
                language="python",
                rule_type=PredicateType.PYTHON_PARAMETERIZED_SQL.value,
                verification_method="python_ast_sql_v1",
                verifier_version="evpi-python-ast-v2",
                enclosing_symbol=sym,
                evidence_locations=(
                    EvidenceLocation(
                        file_path=request.finding.file,
                        line_start=call.lineno,
                        line_end=getattr(call, "end_lineno", None) or call.lineno,
                        symbol=sym,
                        snippet=extract_snippet(clean_lines, call.lineno),
                    ),
                ),
                failure_reason=unsafe_sql[query_expr.id],
                confidence=0.95,
            )
        is_bad, err_tag = _is_unsafe_sql_expr(query_expr, const_sql)
        if is_bad:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.REJECTED,
                language="python",
                rule_type=PredicateType.PYTHON_PARAMETERIZED_SQL.value,
                verification_method="python_ast_sql_v1",
                verifier_version="evpi-python-ast-v2",
                enclosing_symbol=sym,
                failure_reason=err_tag,
                confidence=0.95,
            )
        if err_tag == "non_constant_sql":
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language="python",
                rule_type=PredicateType.PYTHON_PARAMETERIZED_SQL.value,
                verification_method="python_ast_sql_v1",
                verifier_version="evpi-python-ast-v2",
                enclosing_symbol=sym,
                failure_reason=(
                    f"SQL query argument at line {call.lineno} is non-constant; "
                    "cannot prove absence of string interpolation."
                ),
            )
        sql_text = (
            query_expr.value
            if isinstance(query_expr, ast.Constant) and isinstance(query_expr.value, str)
            else const_sql.get(query_expr.id, "")  # type: ignore[union-attr]
        )
        has_bind = len(call.args) >= 2 or any(
            kw.arg in {"params", "parameters"} for kw in call.keywords
        )
        if _PLACEHOLDER_RE.search(sql_text) and not has_bind:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.REJECTED,
                language="python",
                rule_type=PredicateType.PYTHON_PARAMETERIZED_SQL.value,
                verification_method="python_ast_sql_v1",
                verifier_version="evpi-python-ast-v2",
                enclosing_symbol=sym,
                failure_reason=(
                    f"Parameterized SQL placeholder at line {call.lineno} lacks separate bind args."
                ),
                confidence=0.92,
            )
        locs.append(
            EvidenceLocation(
                file_path=request.finding.file,
                line_start=call.lineno,
                line_end=getattr(call, "end_lineno", None) or call.lineno,
                symbol=sym,
                snippet=extract_snippet(clean_lines, call.lineno),
            )
        )

    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language="python",
        rule_type=PredicateType.PYTHON_PARAMETERIZED_SQL.value,
        verification_method="python_ast_sql_v1",
        verifier_version="evpi-python-ast-v2",
        enclosing_symbol=sym,
        evidence_locations=tuple(locs),
        evidence_explanation=(
            "Verified via Python AST that SQL execution calls use static queries "
            "and separated bind parameters without string formatting."
        ),
        confidence=0.94,
    )


def _verify_path_validation(
    request: VerificationRequest,
    tree: ast.Module,
    clean_lines: Sequence[str],
) -> EvidenceVerificationResult:
    sym, scope_node, _, _ = _find_target_scope(
        tree, request.finding.line_start, request.scope.symbol_pattern
    )
    if sym is None and scope_node is tree:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language="python",
            rule_type=PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value,
            verification_method="python_ast_path_guard_v1",
            verifier_version="evpi-python-ast-v2",
            failure_reason="Path validation must be scoped to a concrete Python function.",
        )

    canon_lines: list[int] = []
    guard_lines: list[int] = []
    io_lines: list[int] = []

    for node in ast.walk(scope_node):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in _PATH_CANON_FUNCS:
                canon_lines.append(node.lineno)
            if name in _PATH_CONTAINMENT_CALLS:
                guard_lines.append(node.lineno)
            if name in _FILE_IO_CALLS:
                io_lines.append(node.lineno)
        elif isinstance(node, ast.If):
            for sub in ast.walk(node.test):
                if isinstance(sub, ast.Call) and _call_name(sub) in _PATH_CONTAINMENT_CALLS:
                    has_abort = any(isinstance(s, (ast.Raise, ast.Return)) for s in node.body)
                    has_else_abort = any(
                        isinstance(s, (ast.Raise, ast.Return)) for s in node.orelse
                    )
                    if has_abort or has_else_abort or node.body:
                        guard_lines.append(node.lineno)

    if not canon_lines or not guard_lines:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language="python",
            rule_type=PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value,
            verification_method="python_ast_path_guard_v1",
            verifier_version="evpi-python-ast-v2",
            enclosing_symbol=sym,
            failure_reason=(
                "Could not establish both canonical path resolution and root containment guard "
                "within the target function."
            ),
        )

    first_canon = min(canon_lines)
    first_guard = min(guard_lines)
    if io_lines and (first_canon > min(io_lines) or first_guard > min(io_lines)):
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language="python",
            rule_type=PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value,
            verification_method="python_ast_path_guard_v1",
            verifier_version="evpi-python-ast-v2",
            enclosing_symbol=sym,
            failure_reason=(
                "File I/O call precedes canonicalization or root containment check in scope."
            ),
            confidence=0.92,
        )

    locs = [
        EvidenceLocation(
            file_path=request.finding.file,
            line_start=ln,
            line_end=ln,
            symbol=sym,
            snippet=extract_snippet(clean_lines, ln),
        )
        for ln in sorted({first_canon, first_guard})
    ]
    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language="python",
        rule_type=PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value,
        verification_method="python_ast_path_guard_v1",
        verifier_version="evpi-python-ast-v2",
        enclosing_symbol=sym,
        evidence_locations=tuple(locs),
        evidence_explanation=(
            f"Verified path canonicalization (line {first_canon}) and root containment check "
            f"(line {first_guard}) precede file access in `{sym}`."
        ),
        confidence=0.9,
    )


class PythonEvidenceVerifier:
    """AST-backed deterministic verifier for Python security and correctness invariants."""

    language = "python"
    verifier_version = "evpi-python-ast-v2"
    supported_predicates = frozenset(
        {
            PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value,
            PredicateType.PYTHON_PARAMETERIZED_SQL.value,
            PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value,
            PredicateType.CONTEXT_IDENTIFIER_GUARD.value,
        }
    )

    def verify(self, request: VerificationRequest) -> EvidenceVerificationResult:
        """Verify Python AST safety predicates without executing target code."""
        predicate = request.scope.predicate_type or PredicateType.CONTEXT_IDENTIFIER_GUARD.value
        if predicate not in self.supported_predicates:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.UNSUPPORTED,
                language="python",
                rule_type=predicate,
                verification_method="python_ast_dispatch",
                verifier_version=self.verifier_version,
                unsupported_reason=f"Unsupported Python invariant predicate `{predicate}`.",
            )

        tree, clean_lines = _parse_python_source(
            file_lines=request.file_lines,
            fallback_evidence=request.finding.evidence,
        )
        if tree is None:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language="python",
                rule_type=predicate,
                verification_method="python_ast_parse",
                verifier_version=self.verifier_version,
                failure_reason="Python source lines could not be parsed cleanly into an AST.",
            )

        if predicate == PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value:
            rep = inspect_subprocess_safety(
                file_lines=request.file_lines,
                finding=request.finding,
                symbol_pattern=request.scope.symbol_pattern,
            )
            sym = resolve_enclosing_symbol(request.file_lines, request.finding.line_start)
            if rep.call_count == 0 and not rep.safe:
                return build_verification_result(
                    request=request,
                    status=VerificationOutcome.INCONCLUSIVE,
                    language="python",
                    rule_type=predicate,
                    verification_method="python_ast_subprocess_v2",
                    verifier_version=self.verifier_version,
                    enclosing_symbol=sym or (rep.call_functions[0] if rep.call_functions else None),
                    failure_reason="; ".join(rep.reasons),
                )
            if not rep.safe:
                return build_verification_result(
                    request=request,
                    status=VerificationOutcome.REJECTED,
                    language="python",
                    rule_type=predicate,
                    verification_method="python_ast_subprocess_v2",
                    verifier_version=self.verifier_version,
                    enclosing_symbol=sym or (rep.call_functions[0] if rep.call_functions else None),
                    failure_reason="; ".join(rep.reasons),
                    confidence=0.96,
                )
            return build_verification_result(
                request=request,
                status=VerificationOutcome.VERIFIED,
                language="python",
                rule_type=predicate,
                verification_method="python_ast_subprocess_v2",
                verifier_version=self.verifier_version,
                enclosing_symbol=sym or (rep.call_functions[0] if rep.call_functions else None),
                evidence_locations=(
                    EvidenceLocation(
                        file_path=request.finding.file,
                        line_start=request.finding.line_start,
                        line_end=request.finding.line_end,
                        symbol=sym,
                        snippet=extract_snippet(clean_lines, request.finding.line_start),
                    ),
                ),
                evidence_explanation="; ".join(rep.reasons),
                confidence=0.96,
            )

        if predicate == PredicateType.PYTHON_PARAMETERIZED_SQL.value:
            return _verify_parameterized_sql(request, tree, clean_lines)
        if predicate == PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value:
            return _verify_path_validation(request, tree, clean_lines)

        # CONTEXT_IDENTIFIER_GUARD: never allow generic keyword match to suppress high-risk security
        is_sec = request.finding.category.lower() in _SECURITY_CATEGORIES
        if is_sec:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.UNSUPPORTED,
                language="python",
                rule_type=predicate,
                verification_method="python_security_guard_policy",
                verifier_version=self.verifier_version,
                unsupported_reason=(
                    "Security findings require a typed semantic verification predicate "
                    "rather than a plain identifier check."
                ),
            )
        sym, _, start, end = _find_target_scope(
            tree, request.finding.line_start, request.scope.symbol_pattern
        )
        return build_verification_result(
            request=request,
            status=VerificationOutcome.VERIFIED,
            language="python",
            rule_type=predicate,
            verification_method="python_ast_identifier_anchor",
            verifier_version=self.verifier_version,
            enclosing_symbol=sym,
            evidence_locations=(
                EvidenceLocation(
                    file_path=request.finding.file,
                    line_start=start,
                    line_end=end,
                    symbol=sym,
                    snippet=extract_snippet(clean_lines, request.finding.line_start),
                ),
            ),
            evidence_explanation="Non-security invariant anchor verified in parsed Python scope.",
            confidence=0.82,
        )


__all__ = ["PythonEvidenceVerifier"]
