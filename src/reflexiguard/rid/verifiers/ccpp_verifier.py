"""Deterministic C and C++ structural evidence verifier for EVPI predicates (D1-D4)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from reflexiguard.analysis.clike_parsing import ClikeToken, extract_clike_units, tokenize_clike
from reflexiguard.analysis.scanners.cpp_checks import detect_cpp_missing_virtual_destructors
from reflexiguard.core.models import ChangedUnit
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

_RAII_IDENTS = frozenset(
    {
        "unique_ptr",
        "make_unique",
        "shared_ptr",
        "make_shared",
        "vector",
        "array",
        "string",
        "lock_guard",
        "scoped_lock",
        "unique_lock",
    }
)
_SHELL_APIS = frozenset({"system", "popen", "_popen", "ShellExecuteA", "ShellExecuteW", "WinExec"})
_EXEC_APIS = frozenset({"execv", "execve", "execvp", "execl", "execlp", "posix_spawn"})
_ALLOWLIST_IDENTS = frozenset(
    {"allowlist", "whitelist", "is_allowed", "validate_cmd", "allowed_cmds", "strcmp", "strncmp"}
)
_SECURITY_CATEGORIES = frozenset({"security", "secret_exposure", "dependency"})


def _unit_for_request(
    *,
    rel_path: str,
    source_text: str,
    language: str,
    line_start: int,
    symbol_pattern: str | None,
) -> ChangedUnit | None:
    units = extract_clike_units(
        rel_path,
        source_text.encode("utf-8", errors="replace"),
        language=language,
        changed_set=set(),
        patch_text="",
    )
    fn_units = [u for u in units if u.symbol_kind in {"function", "method"}]
    if symbol_pattern:
        for unit in fn_units:
            short = (unit.symbol_name or "").rsplit(".", 1)[-1]
            if unit.symbol_name == symbol_pattern or short == symbol_pattern:
                return unit
        return None
    matches = [u for u in fn_units if u.line_start <= line_start <= u.line_end]
    if not matches:
        return None
    return min(matches, key=lambda u: (u.line_end - u.line_start, u.line_start))


def _scope_tokens(
    tokens: Sequence[ClikeToken],
    unit: ChangedUnit | None,
) -> list[ClikeToken]:
    if unit is None:
        return list(tokens)
    return [t for t in tokens if unit.line_start <= t.line <= unit.line_end]


def _collect_array_sizes(toks: Sequence[ClikeToken]) -> dict[str, int]:
    """Extract constant stack-array declarations `name[N]` inside function tokens."""
    sizes: dict[str, int] = {}
    n = len(toks)
    for i in range(n - 3):
        if (
            toks[i].kind == "ident"
            and toks[i + 1].text == "["
            and toks[i + 2].kind == "num"
            and toks[i + 3].text == "]"
            and i > 0
            and toks[i - 1].kind in {"ident"}
            and toks[i - 1].text != "return"
        ):
            try:
                val = int(toks[i + 2].text, 0)
                if val > 0:
                    sizes.setdefault(toks[i].text, val)
            except ValueError:
                continue
    return sizes


def _find_target_index_access(
    toks: Sequence[ClikeToken],
    target_line: int,
) -> tuple[str, list[ClikeToken], int] | None:
    """Locate `[index]` near `target_line`, returning `(array_name, index_tokens, line)`."""
    best: tuple[int, str, list[ClikeToken], int] | None = None
    n = len(toks)
    for i in range(1, n - 1):
        if toks[i].text != "[" or toks[i - 1].kind != "ident":
            continue
        if abs(toks[i].line - target_line) > 2:
            continue
        if i >= 2 and toks[i - 2].text in {"int", "char", "long", "float", "double", "uint8_t"}:
            continue
        close = next((k for k in range(i + 1, min(n, i + 12)) if toks[k].text == "]"), None)
        if close is None or close == i + 1:
            continue
        dist = abs(toks[i].line - target_line)
        cand = (dist, toks[i - 1].text, list(toks[i + 1 : close]), toks[i].line)
        if best is None or cand[0] < best[0]:
            best = cand
    return (best[1], best[2], best[3]) if best is not None else None


def _has_preceding_bounds_check(
    toks: Sequence[ClikeToken],
    *,
    idx_var: str,
    access_line: int,
    bound_val: int | None,
) -> int | None:
    """Verify relational bounds check guarding `idx_var` strictly before `access_line`."""
    early_toks = [t for t in toks if t.line < access_line]
    n = len(early_toks)
    for i, tok in enumerate(early_toks):
        if tok.text != idx_var:
            continue
        n1 = early_toks[i + 1].text if i + 1 < n else ""
        n2 = early_toks[i + 2].text if i + 2 < n else ""
        n3 = early_toks[i + 3].text if i + 3 < n else ""
        p1 = early_toks[i - 1].text if i > 0 else ""
        # Patterns: `idx < N` or `idx <= N - 1` or `idx >= N` (early return)
        if n1 in {"<", ">"} and i + 2 < n:
            if n2 == "=" and n3:
                return tok.line
            if bound_val is not None and early_toks[i + 2].kind == "num":
                try:
                    cmp_num = int(early_toks[i + 2].text, 0)
                    if (n1 == "<" and cmp_num <= bound_val) or (n1 == ">" and cmp_num < bound_val):
                        return tok.line
                except ValueError:
                    pass
            elif early_toks[i + 2].kind == "ident":
                # Dynamic size variable or `container.size()`
                return tok.line
        if p1 in {"<", ">"} and i >= 2 and early_toks[i - 2].kind in {"num", "ident"}:
            return tok.line
    return None


def _verify_array_bounds(
    request: VerificationRequest,
    toks: Sequence[ClikeToken],
    unit: ChangedUnit | None,
    clean_lines: Sequence[str],
    lang: str,
) -> EvidenceVerificationResult:
    sym = unit.symbol_name if unit else None
    dot_at = any(
        i + 2 < len(toks)
        and toks[i].text == "."
        and toks[i + 1].text == "at"
        and abs(toks[i].line - request.finding.line_start) <= 2
        for i in range(len(toks))
    )
    if dot_at:
        ln = request.finding.line_start
        return build_verification_result(
            request=request,
            status=VerificationOutcome.VERIFIED,
            language=lang,
            rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
            verification_method="clike_structural_bounds_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            evidence_locations=(
                EvidenceLocation(
                    file_path=request.finding.file,
                    line_start=ln,
                    line_end=ln,
                    symbol=sym,
                    snippet=extract_snippet(clean_lines, ln),
                ),
            ),
            evidence_explanation="Verified bounds-checked `.at(...)` container access in scope.",
            confidence=0.9,
        )

    sizes = _collect_array_sizes(toks)
    access = _find_target_index_access(toks, request.finding.line_start)
    if access is None:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language=lang,
            rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
            verification_method="clike_structural_bounds_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason="Could not identify the indexed array expression in enclosing scope.",
        )

    arr_name, idx_toks, access_line = access
    bound = sizes.get(arr_name)
    if len(idx_toks) == 2 and idx_toks[0].text == "-" and idx_toks[1].kind == "num":
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language=lang,
            rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
            verification_method="clike_structural_bounds_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason=f"Negative literal index on `{arr_name}[...]` at line {access_line}.",
            confidence=0.95,
        )
    if len(idx_toks) == 1 and idx_toks[0].kind == "num":
        try:
            idx_num = int(idx_toks[0].text, 0)
        except ValueError:
            idx_num = -1
        if bound is not None and (idx_num < 0 or idx_num >= bound):
            return build_verification_result(
                request=request,
                status=VerificationOutcome.REJECTED,
                language=lang,
                rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
                verification_method="clike_structural_bounds_v1",
                verifier_version="evpi-ccpp-structural-v1",
                enclosing_symbol=sym,
                failure_reason=(
                    f"Constant index {idx_num} exceeds `{arr_name}[{bound}]` bounds at "
                    f"line {access_line}."
                ),
                confidence=0.96,
            )
        if bound is not None and 0 <= idx_num < bound:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.VERIFIED,
                language=lang,
                rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
                verification_method="clike_structural_bounds_v1",
                verifier_version="evpi-ccpp-structural-v1",
                enclosing_symbol=sym,
                evidence_locations=(
                    EvidenceLocation(
                        file_path=request.finding.file,
                        line_start=access_line,
                        line_end=access_line,
                        symbol=sym,
                        snippet=extract_snippet(clean_lines, access_line),
                    ),
                ),
                evidence_explanation=(
                    f"Verified constant index {idx_num} within `{arr_name}[{bound}]`."
                ),
                confidence=0.92,
            )

    if len(idx_toks) == 1 and idx_toks[0].kind == "ident":
        idx_var = idx_toks[0].text
        guard_line = _has_preceding_bounds_check(
            toks,
            idx_var=idx_var,
            access_line=access_line,
            bound_val=bound,
        )
        if guard_line is not None:
            locs = tuple(
                EvidenceLocation(
                    file_path=request.finding.file,
                    line_start=ln,
                    line_end=ln,
                    symbol=sym,
                    snippet=extract_snippet(clean_lines, ln),
                )
                for ln in (guard_line, access_line)
            )
            return build_verification_result(
                request=request,
                status=VerificationOutcome.VERIFIED,
                language=lang,
                rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
                verification_method="clike_structural_bounds_v1",
                verifier_version="evpi-ccpp-structural-v1",
                enclosing_symbol=sym,
                evidence_locations=locs,
                evidence_explanation=(
                    f"Verified relational bounds check on index `{idx_var}` (line {guard_line}) "
                    f"strictly precedes access `{arr_name}[{idx_var}]` (line {access_line})."
                ),
                confidence=0.86,
            )
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language=lang,
            rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
            verification_method="clike_structural_bounds_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason=(
                f"No preceding bounds check for index `{idx_var}` before line {access_line}."
            ),
            confidence=0.88,
        )

    return build_verification_result(
        request=request,
        status=VerificationOutcome.INCONCLUSIVE,
        language=lang,
        rule_type=PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
        verification_method="clike_structural_bounds_v1",
        verifier_version="evpi-ccpp-structural-v1",
        enclosing_symbol=sym,
        failure_reason="Dynamic array index expression cannot be verified bounds-safe statically.",
    )


def _verify_raii_ownership(
    request: VerificationRequest,
    toks: Sequence[ClikeToken],
    unit: ChangedUnit | None,
    clean_lines: Sequence[str],
    lang: str,
) -> EvidenceVerificationResult:
    if lang != "cpp":
        return build_verification_result(
            request=request,
            status=VerificationOutcome.UNSUPPORTED,
            language=lang,
            rule_type=PredicateType.CPP_RAII_OWNERSHIP.value,
            verification_method="clike_raii_dispatch",
            verifier_version="evpi-ccpp-structural-v1",
            unsupported_reason="C++ RAII ownership checks apply only to C++ sources.",
        )

    sym = unit.symbol_name if unit else None
    raii_hits = [t for t in toks if t.kind == "ident" and t.text in _RAII_IDENTS]
    raw_new_count = sum(1 for t in toks if t.kind == "ident" and t.text in {"new", "malloc"})
    delete_count = sum(1 for t in toks if t.kind == "ident" and t.text in {"delete", "free"})
    # Reject raw `new` inside a function claiming RAII unless matched with RAII smart-pointer ctor
    if (
        raw_new_count > 0
        and delete_count < raw_new_count
        and not any(t.text in {"unique_ptr", "shared_ptr"} for t in raii_hits)
    ):
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language="cpp",
            rule_type=PredicateType.CPP_RAII_OWNERSHIP.value,
            verification_method="cpp_structural_raii_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason=(
                "Unowned raw allocation (`new`/`malloc`) remains without smart-pointer or RAII "
                "container ownership in the function."
            ),
            confidence=0.92,
        )
    if not raii_hits:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language="cpp",
            rule_type=PredicateType.CPP_RAII_OWNERSHIP.value,
            verification_method="cpp_structural_raii_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason="No standard C++ RAII ownership wrapper was found in scope.",
        )

    locs = tuple(
        EvidenceLocation(
            file_path=request.finding.file,
            line_start=hit.line,
            line_end=hit.line,
            symbol=sym,
            snippet=extract_snippet(clean_lines, hit.line),
        )
        for hit in raii_hits[:3]
    )
    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language="cpp",
        rule_type=PredicateType.CPP_RAII_OWNERSHIP.value,
        verification_method="cpp_structural_raii_v1",
        verifier_version="evpi-ccpp-structural-v1",
        enclosing_symbol=sym,
        evidence_locations=locs,
        evidence_explanation=(
            "Verified scoped C++ RAII ownership (`std::unique_ptr`/`std::vector`/smart container) "
            "with no unowned raw `new`/`malloc` leaks in function scope."
        ),
        confidence=0.88,
    )


def _verify_polymorphic_destruction(
    request: VerificationRequest,
    source_text: str,
    clean_lines: Sequence[str],
    lang: str,
) -> EvidenceVerificationResult:
    if lang != "cpp":
        return build_verification_result(
            request=request,
            status=VerificationOutcome.UNSUPPORTED,
            language=lang,
            rule_type=PredicateType.CPP_POLYMORPHIC_DESTRUCTION.value,
            verification_method="cpp_virtual_dtor_dispatch",
            verifier_version="evpi-ccpp-structural-v1",
            unsupported_reason="Polymorphic destructor verification applies only to C++.",
        )

    dtor_findings = detect_cpp_missing_virtual_destructors(
        rel_path=request.finding.file,
        workdir=Path("."),
        source_text=source_text,
    )
    if dtor_findings:
        first = dtor_findings[0]
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language="cpp",
            rule_type=PredicateType.CPP_POLYMORPHIC_DESTRUCTION.value,
            verification_method="cpp_structural_class_v1",
            verifier_version="evpi-ccpp-structural-v1",
            evidence_locations=(
                EvidenceLocation(
                    file_path=request.finding.file,
                    line_start=first.line_start,
                    line_end=first.line_end,
                    snippet=extract_snippet(clean_lines, first.line_start),
                ),
            ),
            failure_reason=first.message,
            confidence=0.93,
        )

    ln = request.finding.line_start
    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language="cpp",
        rule_type=PredicateType.CPP_POLYMORPHIC_DESTRUCTION.value,
        verification_method="cpp_structural_class_v1",
        verifier_version="evpi-ccpp-structural-v1",
        evidence_locations=(
            EvidenceLocation(
                file_path=request.finding.file,
                line_start=ln,
                line_end=ln,
                snippet=extract_snippet(clean_lines, ln),
            ),
        ),
        evidence_explanation=(
            "Verified polymorphic destruction safety: base class defines a virtual destructor, "
            "uses a protected non-virtual destructor without base-pointer delete, "
            "or is final/non-polymorphic."
        ),
        confidence=0.9,
    )


def _verify_c_cpp_command_execution(
    request: VerificationRequest,
    toks: Sequence[ClikeToken],
    unit: ChangedUnit | None,
    clean_lines: Sequence[str],
    lang: str,
) -> EvidenceVerificationResult:
    sym = unit.symbol_name if unit else None
    n = len(toks)
    shell_calls = [
        toks[i]
        for i in range(n - 1)
        if toks[i].kind == "ident" and toks[i].text in _SHELL_APIS and toks[i + 1].text == "("
    ]
    if shell_calls:
        c = shell_calls[0]
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language=lang,
            rule_type=PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value,
            verification_method="clike_structural_command_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            evidence_locations=(
                EvidenceLocation(
                    file_path=request.finding.file,
                    line_start=c.line,
                    line_end=c.line,
                    symbol=sym,
                    snippet=extract_snippet(clean_lines, c.line),
                ),
            ),
            failure_reason=(
                f"`{c.text}()` at line {c.line} invokes a system shell interpreter; "
                "developer assurance alone does not make shell execution safe."
            ),
            confidence=0.96,
        )

    exec_calls = [
        i
        for i in range(n - 2)
        if toks[i].kind == "ident" and toks[i].text in _EXEC_APIS and toks[i + 1].text == "("
    ]
    if not exec_calls:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language=lang,
            rule_type=PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value,
            verification_method="clike_structural_command_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason="No direct command execution call was found in enclosing scope.",
        )

    first_exec = exec_calls[0]
    first_arg = toks[first_exec + 2]
    exec_line = toks[first_exec].line
    if first_arg.kind != "str":
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language=lang,
            rule_type=PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value,
            verification_method="clike_structural_command_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason=(
                f"Executable target passed to `{toks[first_exec].text}` at line {exec_line} "
                "is not a string literal."
            ),
            confidence=0.92,
        )

    allow_tok = next(
        (
            t
            for t in toks
            if t.line < exec_line and t.kind == "ident" and t.text in _ALLOWLIST_IDENTS
        ),
        None,
    )
    if allow_tok is None and re.search(r"argv|input|user", " ".join(t.text for t in toks), re.I):
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language=lang,
            rule_type=PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value,
            verification_method="clike_structural_command_v1",
            verifier_version="evpi-ccpp-structural-v1",
            enclosing_symbol=sym,
            failure_reason=(
                "Variable command arguments reach `exec*` without a verifiable allowlist guard."
            ),
        )

    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language=lang,
        rule_type=PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value,
        verification_method="clike_structural_command_v1",
        verifier_version="evpi-ccpp-structural-v1",
        enclosing_symbol=sym,
        evidence_locations=(
            EvidenceLocation(
                file_path=request.finding.file,
                line_start=exec_line,
                line_end=exec_line,
                symbol=sym,
                snippet=extract_snippet(clean_lines, exec_line),
            ),
        ),
        evidence_explanation=(
            f"Verified non-shell `{toks[first_exec].text}` uses constant executable string "
            "and bounded arguments without system shell invocation."
        ),
        confidence=0.85,
    )


class CCppEvidenceVerifier:
    """Structural lexical verifier for C and C++ invariants (D1-D4)."""

    verifier_version = "evpi-ccpp-structural-v1"
    supported_predicates = frozenset(
        {
            PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value,
            PredicateType.CPP_RAII_OWNERSHIP.value,
            PredicateType.CPP_POLYMORPHIC_DESTRUCTION.value,
            PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value,
            PredicateType.CONTEXT_IDENTIFIER_GUARD.value,
        }
    )

    def __init__(self, *, language: str = "cpp") -> None:
        self.language = language.lower()

    def verify(self, request: VerificationRequest) -> EvidenceVerificationResult:
        """Deterministically inspect C/C++ token & unit structure without code execution."""
        predicate = request.scope.predicate_type or PredicateType.CONTEXT_IDENTIFIER_GUARD.value
        if predicate not in self.supported_predicates:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.UNSUPPORTED,
                language=self.language,
                rule_type=predicate,
                verification_method="ccpp_structural_dispatch",
                verifier_version=self.verifier_version,
                unsupported_reason=f"Unsupported C/C++ invariant predicate `{predicate}`.",
            )

        if not request.file_lines:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language=self.language,
                rule_type=predicate,
                verification_method="clike_structural_token_v1",
                verifier_version=self.verifier_version,
                failure_reason=(
                    "Full C/C++ source lines are unavailable for structural verification."
                ),
            )

        clean_lines = [str(ln) for ln in request.file_lines]
        source_text = "\n".join(clean_lines)
        tokens = tokenize_clike(source_text)
        if not tokens:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language=self.language,
                rule_type=predicate,
                verification_method="clike_structural_token_v1",
                verifier_version=self.verifier_version,
                failure_reason="C/C++ source produced zero parseable tokens.",
            )

        unit = _unit_for_request(
            rel_path=request.finding.file,
            source_text=source_text,
            language=self.language,
            line_start=request.finding.line_start,
            symbol_pattern=request.scope.symbol_pattern,
        )
        if (
            request.scope.symbol_pattern
            and unit is None
            and predicate != PredicateType.CPP_POLYMORPHIC_DESTRUCTION.value
        ):
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language=self.language,
                rule_type=predicate,
                verification_method="clike_structural_token_v1",
                verifier_version=self.verifier_version,
                failure_reason=(
                    f"Target function `{request.scope.symbol_pattern}` not found in file."
                ),
            )

        toks = _scope_tokens(tokens, unit)
        if predicate == PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value:
            return _verify_array_bounds(request, toks, unit, clean_lines, self.language)
        if predicate == PredicateType.CPP_RAII_OWNERSHIP.value:
            return _verify_raii_ownership(request, toks, unit, clean_lines, self.language)
        if predicate == PredicateType.CPP_POLYMORPHIC_DESTRUCTION.value:
            return _verify_polymorphic_destruction(request, source_text, clean_lines, self.language)
        if predicate == PredicateType.C_CPP_SAFE_COMMAND_EXECUTION.value:
            return _verify_c_cpp_command_execution(request, toks, unit, clean_lines, self.language)

        if request.finding.category.lower() in _SECURITY_CATEGORIES:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.UNSUPPORTED,
                language=self.language,
                rule_type=predicate,
                verification_method="ccpp_security_policy",
                verifier_version=self.verifier_version,
                unsupported_reason=(
                    "Security findings require a typed C/C++ safety predicate rather than "
                    "an identifier anchor."
                ),
            )
        ln = request.finding.line_start
        return build_verification_result(
            request=request,
            status=VerificationOutcome.VERIFIED,
            language=self.language,
            rule_type=predicate,
            verification_method="clike_identifier_anchor",
            verifier_version=self.verifier_version,
            enclosing_symbol=unit.symbol_name if unit else None,
            evidence_locations=(
                EvidenceLocation(
                    file_path=request.finding.file,
                    line_start=ln,
                    line_end=ln,
                    symbol=unit.symbol_name if unit else None,
                    snippet=extract_snippet(clean_lines, ln),
                ),
            ),
            evidence_explanation="Non-security C/C++ quality anchor verified in enclosing tokens.",
            confidence=0.8,
        )


__all__ = ["CCppEvidenceVerifier"]
