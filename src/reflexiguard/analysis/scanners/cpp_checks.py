"""Deterministic C++ dataflow division-by-zero & polymorphic destructor analyzers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from reflexiguard.analysis.clike_parsing import ClikeToken, extract_clike_units, tokenize_clike
from reflexiguard.analysis.scanners import build_scanner_finding, read_line_evidence
from reflexiguard.core.models import ChangedUnit, Finding, Severity


@dataclass(frozen=True, slots=True)
class _ClassSummary:
    name: str
    decl_line: int
    end_line: int
    bases: tuple[str, ...]
    has_virtual_method: bool
    has_virtual_dtor: bool
    dtor_line: int | None
    dtor_access: str | None
    is_final: bool


@dataclass(frozen=True, slots=True)
class _FuncSignature:
    name: str
    params: tuple[str, ...]
    line_start: int
    line_end: int
    start_tok: int
    end_tok: int


def _is_zero_numeric_token(tok: ClikeToken) -> bool:
    if tok.kind != "num":
        return False
    raw = tok.text.lower().rstrip("uldf")
    if not raw:
        return False
    if raw in {"0", "0.0", ".0", "0."}:
        return True
    if raw.startswith("0x"):
        try:
            return int(raw, 16) == 0
        except ValueError:
            return False
    try:
        return float(raw) == 0.0
    except ValueError:
        return False


def _is_nonzero_numeric_token(tok: ClikeToken) -> bool:
    if tok.kind != "num":
        return False
    return not _is_zero_numeric_token(tok)


def _find_matching_brace(tokens: Sequence[ClikeToken], open_idx: int) -> int:
    depth = 0
    n = len(tokens)
    for idx in range(open_idx, n):
        if tokens[idx].text == "{":
            depth += 1
        elif tokens[idx].text == "}":
            depth -= 1
            if depth == 0:
                return idx
    return n - 1


def _find_matching_paren(tokens: Sequence[ClikeToken], open_idx: int) -> int:
    depth = 0
    n = len(tokens)
    for idx in range(open_idx, n):
        if tokens[idx].text == "(":
            depth += 1
        elif tokens[idx].text == ")":
            depth -= 1
            if depth == 0:
                return idx
    return n - 1


def _extract_param_names(
    tokens: Sequence[ClikeToken], open_paren: int, close_paren: int
) -> tuple[str, ...]:
    if close_paren <= open_paren + 1:
        return ()
    params: list[str] = []
    cur: list[ClikeToken] = []
    angle = 0
    for idx in range(open_paren + 1, close_paren):
        tok = tokens[idx]
        if tok.text in {"<"}:
            angle += 1
        elif tok.text in {">"}:
            angle = max(0, angle - 1)
        elif tok.text == "," and angle == 0:
            if cur:
                params.append(_param_ident(cur))
                cur = []
            continue
        cur.append(tok)
    if cur:
        params.append(_param_ident(cur))
    return tuple(p for p in params if p)


def _param_ident(seg: Sequence[ClikeToken]) -> str:
    # Ignore default `= val` suffix when extracting parameter identifier
    before_eq = []
    for tok in seg:
        if tok.text == "=":
            break
        before_eq.append(tok)
    for tok in reversed(before_eq):
        if tok.kind == "ident":
            return tok.text
    return ""


def _collect_func_signatures(
    tokens: Sequence[ClikeToken],
    units: Sequence[ChangedUnit],
) -> list[_FuncSignature]:
    sigs: list[_FuncSignature] = []
    for unit in units:
        if unit.symbol_kind not in {"function", "method"} or not unit.symbol_name:
            continue
        start_tok = next(
            (i for i, t in enumerate(tokens) if t.line >= unit.line_start),
            None,
        )
        end_tok = max(
            (i for i, t in enumerate(tokens) if t.line <= unit.line_end),
            default=-1,
        )
        if start_tok is None or end_tok <= start_tok:
            continue
        open_paren = next(
            (
                i
                for i in range(start_tok, min(end_tok + 1, start_tok + 25))
                if tokens[i].text == "("
            ),
            None,
        )
        open_brace = next(
            (i for i in range(start_tok, end_tok + 1) if tokens[i].text == "{"),
            None,
        )
        if open_paren is None or open_brace is None or open_paren > open_brace:
            continue
        close_paren = _find_matching_paren(tokens, open_paren)
        short_name = unit.symbol_name.rsplit(".", 1)[-1]
        sigs.append(
            _FuncSignature(
                name=short_name,
                params=_extract_param_names(tokens, open_paren, close_paren),
                line_start=unit.line_start,
                line_end=unit.line_end,
                start_tok=open_brace,
                end_tok=end_tok,
            )
        )
    return sigs


def _tok_text(tokens: Sequence[ClikeToken], idx: int, limit: int | None = None) -> str:
    hi = len(tokens) if limit is None else limit
    return tokens[idx].text if 0 <= idx < hi else ""


def _is_cmp_zero_at(slice_toks: Sequence[ClikeToken], idx: int) -> bool:
    """Return True if token `idx` is part of `var <cmp> 0` or `0 <cmp> var`."""
    t_p1, t_p2 = _tok_text(slice_toks, idx - 1), _tok_text(slice_toks, idx - 2)
    t_n1, t_n2 = _tok_text(slice_toks, idx + 1), _tok_text(slice_toks, idx + 2)
    if (
        t_n1 in {"=", "!", ">", "<"}
        and t_n2 == "="
        and idx + 3 < len(slice_toks)
        and _is_zero_numeric_token(slice_toks[idx + 3])
    ):
        return True
    if (
        t_n1 in {">", "<"}
        and idx + 2 < len(slice_toks)
        and _is_zero_numeric_token(slice_toks[idx + 2])
    ):
        return True
    if (
        t_p1 == "="
        and t_p2 in {"=", "!", ">", "<"}
        and idx - 3 >= 0
        and _is_zero_numeric_token(slice_toks[idx - 3])
    ):
        return True
    return t_p1 in {">", "<"} and idx - 2 >= 0 and _is_zero_numeric_token(slice_toks[idx - 2])


def _has_zero_guard_on_var(
    tokens: Sequence[ClikeToken],
    fn_start: int,
    div_idx: int,
    var_name: str,
) -> bool:
    """Detect simple zero guards protecting `var_name` prior to or ternary-wrapping `div_idx`."""
    lo = max(fn_start, div_idx - 45)
    slice_toks = tokens[lo:div_idx]
    for i, tok in enumerate(slice_toks):
        if tok.text != var_name:
            continue
        p1, p2 = _tok_text(slice_toks, i - 1), _tok_text(slice_toks, i - 2)
        n1, n2 = _tok_text(slice_toks, i + 1), _tok_text(slice_toks, i + 2)
        if p1 == "!" or n1 == "?" or _is_cmp_zero_at(slice_toks, i):
            return True
        if (n1 == "&" and n2 == "&") or (n1 == "|" and n2 == "|"):
            return True
        if p1 == "(" and p2 == "if" and n1 == ")":
            return True
        if any(slice_toks[j].text in {"assert", "require"} for j in range(max(0, i - 4), i)):
            return True
    return False


def _collect_call_site_zeros(
    tokens: Sequence[ClikeToken],
    sigs: Sequence[_FuncSignature],
) -> dict[tuple[str, int], int]:
    """Find call sites passing constant zero arguments into defined functions."""
    known_names = {s.name for s in sigs}
    zero_calls: dict[tuple[str, int], int] = {}

    for sig in sigs:
        zero_vars = _scan_local_zero_vars(tokens, sig.start_tok, sig.end_tok)
        idx = sig.start_tok + 1
        while idx < sig.end_tok:
            tok = tokens[idx]
            if (
                tok.kind == "ident"
                and tok.text in known_names
                and idx + 1 <= sig.end_tok
                and tokens[idx + 1].text == "("
            ):
                close_p = min(sig.end_tok, _find_matching_paren(tokens, idx + 1))
                arg_lists = _split_top_level_args(tokens, idx + 1, close_p)
                for pos, arg_toks in enumerate(arg_lists):
                    if len(arg_toks) == 1 and (
                        _is_zero_numeric_token(arg_toks[0])
                        or (arg_toks[0].kind == "ident" and arg_toks[0].text in zero_vars)
                    ):
                        zero_calls.setdefault((tok.text, pos), tok.line)
                idx = close_p + 1
                continue
            idx += 1
    return zero_calls


def _split_top_level_args(
    tokens: Sequence[ClikeToken], open_paren: int, close_paren: int
) -> list[list[ClikeToken]]:
    args: list[list[ClikeToken]] = []
    cur: list[ClikeToken] = []
    depth = 0
    for idx in range(open_paren + 1, close_paren):
        t = tokens[idx]
        if t.text in {"(", "[", "{"}:
            depth += 1
        elif t.text in {")", "]", "}"}:
            depth = max(0, depth - 1)
        elif t.text == "," and depth == 0:
            args.append(cur)
            cur = []
            continue
        cur.append(t)
    if cur:
        args.append(cur)
    return args


def _is_var_mutated_op(
    tokens: Sequence[ClikeToken], idx: int, start_tok: int, end_tok: int
) -> bool:
    p1 = tokens[idx - 1].text if idx > start_tok else ""
    p2 = tokens[idx - 2].text if idx - 2 >= start_tok else ""
    n1 = tokens[idx + 1].text if idx + 1 <= end_tok else ""
    n2 = tokens[idx + 2].text if idx + 2 <= end_tok else ""
    if p1 == "&" or (p1 in {"+", "-"} and p2 == p1):
        return True
    if (n1 == "+" and n2 == "+") or (n1 == "-" and n2 == "-"):
        return True
    return n1 in {"+", "-", "*", "/", "%"} and n2 == "="


def _is_plain_assign(tokens: Sequence[ClikeToken], idx: int, start_tok: int, end_tok: int) -> bool:
    p1 = tokens[idx - 1].text if idx > start_tok else ""
    n1 = tokens[idx + 1].text if idx + 1 <= end_tok else ""
    n2 = tokens[idx + 2].text if idx + 2 <= end_tok else ""
    return n1 == "=" and n2 != "=" and p1 not in {"=", "!", "<", ">", "+", "-", "*", "/", "%"}


def _scan_local_zero_vars(tokens: Sequence[ClikeToken], start_tok: int, end_tok: int) -> set[str]:
    """Identify simple single-function variables statically assigned 0 without mutation."""
    state: dict[str, str] = {}
    for idx in range(start_tok, end_tok):
        tok = tokens[idx]
        if tok.kind != "ident":
            continue
        if _is_var_mutated_op(tokens, idx, start_tok, end_tok):
            state[tok.text] = "unknown"
            continue
        if _is_plain_assign(tokens, idx, start_tok, end_tok):
            rhs_end = next(
                (
                    k
                    for k in range(idx + 2, min(end_tok + 1, idx + 8))
                    if tokens[k].text in {";", ","}
                ),
                idx + 3,
            )
            rhs = tokens[idx + 2 : rhs_end]
            if (
                len(rhs) == 1
                and _is_zero_numeric_token(rhs[0])
                and state.get(tok.text) != "unknown"
            ):
                state[tok.text] = "zero"
            else:
                state[tok.text] = "unknown"
    return {k for k, v in state.items() if v == "zero"}


def detect_cpp_division_by_zero(
    *,
    rel_path: str,
    workdir: Path,
    source_text: str,
) -> list[Finding]:
    """Detect provable C/C++ division-by-zero via constant propagation and call sites."""
    tokens = tokenize_clike(source_text)
    if not tokens:
        return []
    lang = (
        "cpp" if rel_path.lower().endswith((".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")) else "c"
    )
    units = extract_clike_units(
        rel_path,
        source_text.encode("utf-8"),
        language=lang,
        changed_set=set(),
        patch_text="",
    )
    sigs = _collect_func_signatures(tokens, units)
    zero_calls = _collect_call_site_zeros(tokens, sigs)
    findings: list[Finding] = []
    seen_lines: set[int] = set()

    for sig in sigs:
        const_vals: dict[str, str] = {}
        idx = sig.start_tok + 1
        while idx < sig.end_tok:
            tok = tokens[idx]
            if tok.kind == "ident" and _is_var_mutated_op(tokens, idx, sig.start_tok, sig.end_tok):
                const_vals.pop(tok.text, None)
            elif tok.kind == "ident" and _is_plain_assign(tokens, idx, sig.start_tok, sig.end_tok):
                rhs_tok = tokens[idx + 2]
                semi = next(
                    (
                        k
                        for k in range(idx + 2, min(sig.end_tok + 1, idx + 6))
                        if tokens[k].text in {";", ","}
                    ),
                    idx + 3,
                )
                if semi == idx + 3 and _is_zero_numeric_token(rhs_tok):
                    const_vals[tok.text] = "zero"
                elif semi == idx + 3 and _is_nonzero_numeric_token(rhs_tok):
                    const_vals[tok.text] = "nonzero"
                else:
                    const_vals.pop(tok.text, None)
            elif tok.text in {"/", "%"} and idx + 1 <= sig.end_tok:
                denom_idx = (
                    idx + 2 if tokens[idx + 1].text == "=" and idx + 2 <= sig.end_tok else idx + 1
                )
                denom = tokens[denom_idx]
                after = tokens[denom_idx + 1].text if denom_idx + 1 <= sig.end_tok else ";"
                reason: str | None = None
                conf = 0.92
                if _is_zero_numeric_token(denom) and after in {";", ")", ",", "]", ":"}:
                    reason = "Direct division/modulo by constant literal zero."
                elif denom.kind == "ident" and after in {";", ")", ",", "]", ":"}:
                    if const_vals.get(denom.text) == "zero" and not _has_zero_guard_on_var(
                        tokens, sig.start_tok, idx, denom.text
                    ):
                        reason = (
                            f"Variable `{denom.text}` holds provable constant value 0 on this path."
                        )
                    elif denom.text in sig.params and const_vals.get(denom.text) != "nonzero":
                        param_pos = sig.params.index(denom.text)
                        call_line = zero_calls.get((sig.name, param_pos))
                        if call_line is not None and not _has_zero_guard_on_var(
                            tokens, sig.start_tok, idx, denom.text
                        ):
                            reason = (
                                f"Parameter `{denom.text}` in `{sig.name}` receives constant 0 "
                                f"from call site at line {call_line} without a zero check."
                            )
                            conf = 0.86

                if reason and tok.line not in seen_lines:
                    seen_lines.add(tok.line)
                    ev = read_line_evidence(workdir, rel_path, tok.line) or tok.text
                    findings.append(
                        build_scanner_finding(
                            scanner="ccpp-static",
                            rule_id="CCPP:DIV_BY_ZERO",
                            category="logic",
                            severity=Severity.HIGH,
                            file_path=rel_path,
                            line_start=tok.line,
                            line_end=tok.line,
                            evidence=ev,
                            message=reason,
                            suggested_fix=(
                                "Guard against zero divisors (`if (divisor == 0) return ...;`) "
                                "before dividing."
                            ),
                            cwe="CWE-369",
                            confidence=conf,
                        )
                    )
            idx += 1
    return findings


def _parse_class_header_bases(
    tokens: Sequence[ClikeToken],
    class_idx: int,
    open_brace: int,
) -> tuple[str, tuple[str, ...], bool] | None:
    if class_idx + 1 >= open_brace or tokens[class_idx + 1].kind != "ident":
        return None
    name = tokens[class_idx + 1].text
    is_final = any(
        tokens[k].kind == "ident" and tokens[k].text == "final"
        for k in range(class_idx + 2, open_brace)
    )
    bases: list[str] = []
    colon_idx = next(
        (k for k in range(class_idx + 2, open_brace) if tokens[k].text == ":"),
        None,
    )
    if colon_idx is not None:
        cur_ident: str | None = None
        for k in range(colon_idx + 1, open_brace):
            t = tokens[k]
            if t.text in {",", "{"}:
                if cur_ident:
                    bases.append(cur_ident)
                    cur_ident = None
            elif t.kind == "ident" and t.text not in {"public", "protected", "private", "virtual"}:
                cur_ident = t.text
        if cur_ident:
            bases.append(cur_ident)
    return name, tuple(bases), is_final


def _inspect_class_members(
    tokens: Sequence[ClikeToken],
    class_kind: str,
    class_name: str,
    open_brace: int,
    close_brace: int,
) -> tuple[bool, bool, int | None, str | None]:
    access = "private" if class_kind == "class" else "public"
    has_virtual_method = False
    has_virtual_dtor = False
    dtor_line: int | None = None
    dtor_access: str | None = None

    idx = open_brace + 1
    stmt_tokens: list[ClikeToken] = []
    while idx < close_brace:
        tok = tokens[idx]
        if tok.text == "{":
            close_inner = min(close_brace, _find_matching_brace(tokens, idx))
            if stmt_tokens:
                v_meth, v_dtor, d_ln, d_acc = _eval_member_decl(
                    stmt_tokens, class_name=class_name, access=access
                )
                has_virtual_method = has_virtual_method or v_meth
                has_virtual_dtor = has_virtual_dtor or v_dtor
                if d_ln is not None:
                    dtor_line, dtor_access = d_ln, d_acc
                stmt_tokens = []
            idx = close_inner + 1
            continue
        if (
            tok.text == ":"
            and len(stmt_tokens) == 1
            and stmt_tokens[0].text in {"public", "protected", "private"}
        ):
            access = stmt_tokens[0].text
            stmt_tokens = []
            idx += 1
            continue
        if tok.text == ";":
            if stmt_tokens:
                v_meth, v_dtor, d_ln, d_acc = _eval_member_decl(
                    stmt_tokens, class_name=class_name, access=access
                )
                has_virtual_method = has_virtual_method or v_meth
                has_virtual_dtor = has_virtual_dtor or v_dtor
                if d_ln is not None:
                    dtor_line, dtor_access = d_ln, d_acc
                stmt_tokens = []
            idx += 1
            continue
        stmt_tokens.append(tok)
        idx += 1
    return has_virtual_method, has_virtual_dtor, dtor_line, dtor_access


def _eval_member_decl(
    stmt: Sequence[ClikeToken],
    *,
    class_name: str,
    access: str,
) -> tuple[bool, bool, int | None, str | None]:
    has_tilde = any(t.text == "~" for t in stmt)
    is_dtor = any(
        t.text == "~" and k + 1 < len(stmt) and stmt[k + 1].text == class_name
        for k, t in enumerate(stmt)
    )
    has_virtual_kw = any(t.kind == "ident" and t.text == "virtual" for t in stmt)
    has_override_or_pure = any(t.kind == "ident" and t.text == "override" for t in stmt) or (
        len(stmt) >= 2 and stmt[-2].text == "=" and stmt[-1].text == "0"
    )
    if is_dtor:
        return (
            False,
            has_virtual_kw or has_override_or_pure,
            stmt[0].line,
            access,
        )
    if not has_tilde and (has_virtual_kw or has_override_or_pure):
        return True, False, None, None
    return False, False, None, None


def _collect_deleted_base_types(tokens: Sequence[ClikeToken]) -> dict[str, int]:
    """Map class names deleted via raw `Base*` pointers (`delete ptr;`)."""
    ptr_types: dict[str, str] = {}
    deleted_types: dict[str, int] = {}
    for i, tok in enumerate(tokens):
        if tok.kind == "ident" and i + 2 < len(tokens) and tokens[i + 1].text == "*":
            var_tok = tokens[i + 2]
            if var_tok.kind == "ident":
                ptr_types[var_tok.text] = tok.text
        elif tok.kind == "ident" and tok.text == "delete" and i + 1 < len(tokens):
            if tokens[i + 1].text == "[":
                continue
            target = tokens[i + 1]
            if target.kind == "ident" and target.text in ptr_types:
                deleted_types.setdefault(ptr_types[target.text], tok.line)
    return deleted_types


def detect_cpp_missing_virtual_destructors(
    *,
    rel_path: str,
    workdir: Path,
    source_text: str,
) -> list[Finding]:
    """Detect polymorphic C++ base classes missing a virtual destructor."""
    if not rel_path.lower().endswith((".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".h")):
        return []
    tokens = tokenize_clike(source_text)
    if not tokens:
        return []

    classes: dict[str, _ClassSummary] = {}
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok.kind == "ident" and tok.text in {"class", "struct"}:
            # Skip `enum class` or variable/param mentions without class body
            if idx > 0 and tokens[idx - 1].text == "enum":
                idx += 1
                continue
            next_stop = next(
                (k for k in range(idx + 1, min(n, idx + 40)) if tokens[k].text in {"{", ";"}),
                None,
            )
            if next_stop is None or tokens[next_stop].text != "{":
                idx += 1
                continue
            parsed = _parse_class_header_bases(tokens, idx, next_stop)
            close_brace = _find_matching_brace(tokens, next_stop)
            if parsed is not None:
                c_name, bases, is_final = parsed
                v_meth, v_dtor, d_ln, d_acc = _inspect_class_members(
                    tokens, tok.text, c_name, next_stop, close_brace
                )
                classes[c_name] = _ClassSummary(
                    name=c_name,
                    decl_line=tok.line,
                    end_line=tokens[close_brace].line,
                    bases=bases,
                    has_virtual_method=v_meth,
                    has_virtual_dtor=v_dtor,
                    dtor_line=d_ln,
                    dtor_access=d_acc,
                    is_final=is_final,
                )
            idx = next_stop + 1
            continue
        idx += 1

    if not classes:
        return []

    derived_by_base: dict[str, list[str]] = {}
    for cls in classes.values():
        for b in cls.bases:
            derived_by_base.setdefault(b, []).append(cls.name)

    deleted_bases = _collect_deleted_base_types(tokens)
    findings: list[Finding] = []
    for cls in classes.values():
        if cls.is_final or not cls.has_virtual_method:
            continue
        if cls.has_virtual_dtor or cls.dtor_access == "protected" or cls.dtor_access == "private":
            continue
        inherits_virtual_dtor = any(classes[b].has_virtual_dtor for b in cls.bases if b in classes)
        if inherits_virtual_dtor:
            continue

        derived_list = derived_by_base.get(cls.name, [])
        del_line = deleted_bases.get(cls.name)
        if not derived_list and del_line is None:
            continue

        target_line = cls.dtor_line or cls.decl_line
        ev = read_line_evidence(workdir, rel_path, target_line) or f"class {cls.name}"
        details: list[str] = []
        if derived_list:
            details.append(f"inherited by {', '.join(derived_list)}")
        if del_line is not None:
            details.append(f"deleted via `{cls.name}*` at line {del_line}")
        findings.append(
            build_scanner_finding(
                scanner="ccpp-static",
                rule_id="CCPP:MISSING_VIRTUAL_DESTRUCTOR",
                category="logic",
                severity=Severity.HIGH,
                file_path=rel_path,
                line_start=target_line,
                line_end=target_line,
                evidence=ev,
                message=(
                    f"Polymorphic class `{cls.name}` has virtual method(s) but lacks a virtual "
                    f"destructor ({'; '.join(details)}), risking undefined behavior and leaked "
                    "derived resources."
                ),
                suggested_fix=(
                    f"Declare `virtual ~{cls.name}() = default;` (or make the non-virtual "
                    f"destructor `protected` if polymorphic deletion is disallowed)."
                ),
                cwe="CWE-404",
                confidence=0.91,
            )
        )
    return findings


__all__ = [
    "detect_cpp_division_by_zero",
    "detect_cpp_missing_virtual_destructors",
]
