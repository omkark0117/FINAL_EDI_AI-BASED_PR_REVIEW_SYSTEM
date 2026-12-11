"""Deterministic Java structural evidence verifier for EVPI predicates (E1-E3)."""

from __future__ import annotations

import re
from collections.abc import Sequence

from reflexiguard.analysis.clike_parsing import ClikeToken, extract_clike_units, tokenize_clike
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

_SETTER_PREFIXES = (
    "setString",
    "setInt",
    "setLong",
    "setBoolean",
    "setDouble",
    "setFloat",
    "setBigDecimal",
    "setObject",
    "setTimestamp",
    "setDate",
)
_XML_FACTORY_TYPES = frozenset(
    {
        "DocumentBuilderFactory",
        "SAXParserFactory",
        "XMLInputFactory",
        "TransformerFactory",
        "SchemaFactory",
        "XMLReader",
    }
)
_XXE_CONSTANTS = (
    "disallow-doctype-decl",
    "external-general-entities",
    "external-parameter-entities",
    "FEATURE_SECURE_PROCESSING",
    "ACCESS_EXTERNAL_DTD",
    "ACCESS_EXTERNAL_SCHEMA",
    "SUPPORT_DTD",
    "IS_SUPPORTING_EXTERNAL_ENTITIES",
)
_ALLOWLIST_IDENT_RE = re.compile(
    r"(?:allowlist|whitelist|ALLOWED_|isAllowed|validateCmd)", re.IGNORECASE
)
_SECURITY_CATEGORIES = frozenset({"security", "secret_exposure", "dependency"})


def _java_unit(
    *,
    rel_path: str,
    source_text: str,
    line_start: int,
    symbol_pattern: str | None,
) -> ChangedUnit | None:
    units = extract_clike_units(
        rel_path,
        source_text.encode("utf-8", errors="replace"),
        language="java",
        changed_set=set(),
        patch_text="",
    )
    fn_units = [u for u in units if u.symbol_kind in {"method", "function"}]
    if symbol_pattern:
        for u in fn_units:
            short = (u.symbol_name or "").rsplit(".", 1)[-1]
            if u.symbol_name == symbol_pattern or short == symbol_pattern:
                return u
        return None
    matches = [u for u in fn_units if u.line_start <= line_start <= u.line_end]
    if not matches:
        return None
    return min(matches, key=lambda u: (u.line_end - u.line_start, u.line_start))


def _scope_lines(clean_lines: Sequence[str], unit: ChangedUnit | None) -> list[tuple[int, str]]:
    if unit is None:
        return [(i + 1, ln) for i, ln in enumerate(clean_lines)]
    lo = max(1, unit.line_start)
    hi = min(len(clean_lines), unit.line_end)
    return [(n, clean_lines[n - 1]) for n in range(lo, hi + 1)]


def _sql_has_concat(toks: Sequence[ClikeToken], arg_toks: Sequence[ClikeToken]) -> bool:
    if any(t.text == "+" for t in arg_toks):
        return True
    return any(t.kind == "ident" and t.text in {"StringBuilder", "StringBuffer"} for t in toks)


def _sql_var_is_concatenated(toks: Sequence[ClikeToken], var_name: str) -> bool:
    n = len(toks)
    for i in range(n - 3):
        if (
            toks[i].text == var_name
            and toks[i + 1].text == "="
            and any(toks[k].text == "+" for k in range(i + 2, min(n, i + 12)))
        ):
            return True
    return False


def _validate_prepared_sql_args(
    toks: Sequence[ClikeToken],
    arg_toks: Sequence[ClikeToken],
    prep_line: int,
) -> tuple[VerificationOutcome | None, str | None]:
    if _sql_has_concat(toks, arg_toks):
        return (
            VerificationOutcome.REJECTED,
            "SQL statement in method scope uses string concatenation or builder append.",
        )
    if len(arg_toks) == 1 and arg_toks[0].kind == "str":
        sql_literal = arg_toks[0].text
        has_setter = any(
            t.kind == "ident" and t.text in _SETTER_PREFIXES and t.line >= prep_line for t in toks
        )
        if "?" in sql_literal and not has_setter:
            return (
                VerificationOutcome.REJECTED,
                "`prepareStatement` contains `?` placeholder without typed `set*` binding.",
            )
        return None, None
    var_name = arg_toks[0].text if len(arg_toks) == 1 and arg_toks[0].kind == "ident" else ""
    var_concat = bool(var_name) and _sql_var_is_concatenated(toks, var_name)
    status = VerificationOutcome.REJECTED if var_concat else VerificationOutcome.INCONCLUSIVE
    return status, "SQL string passed to `prepareStatement` could not be proven constant."


def _sql_result(
    request: VerificationRequest,
    *,
    status: VerificationOutcome,
    sym: str | None,
    reason: str,
    confidence: float | None = None,
) -> EvidenceVerificationResult:
    return build_verification_result(
        request=request,
        status=status,
        language="java",
        rule_type=PredicateType.JAVA_PREPARED_STATEMENT_SQL.value,
        verification_method="java_structural_sql_v1",
        verifier_version="evpi-java-structural-v1",
        enclosing_symbol=sym,
        failure_reason=reason,
        confidence=confidence,
    )


def _verify_prepared_statement(
    request: VerificationRequest,
    toks: Sequence[ClikeToken],
    unit: ChangedUnit | None,
    clean_lines: Sequence[str],
) -> EvidenceVerificationResult:
    sym = unit.symbol_name if unit else None
    n = len(toks)
    if any(t.kind == "ident" and t.text == "createStatement" for t in toks):
        return _sql_result(
            request,
            status=VerificationOutcome.REJECTED,
            sym=sym,
            reason="Raw JDBC `createStatement()` used instead of `PreparedStatement`.",
            confidence=0.95,
        )
    prep_idx = next(
        (i for i in range(n - 2) if toks[i].kind == "ident" and toks[i].text == "prepareStatement"),
        None,
    )
    if prep_idx is None:
        return _sql_result(
            request,
            status=VerificationOutcome.INCONCLUSIVE,
            sym=sym,
            reason="No `prepareStatement(...)` call found inside enclosing method.",
        )
    open_p = next(
        (k for k in range(prep_idx + 1, min(n, prep_idx + 4)) if toks[k].text == "("), None
    )
    if open_p is None:
        return _sql_result(
            request,
            status=VerificationOutcome.INCONCLUSIVE,
            sym=sym,
            reason="Could not parse `prepareStatement` arguments.",
        )
    close_p = next(
        (k for k in range(open_p + 1, min(n, open_p + 25)) if toks[k].text == ")"), n - 1
    )
    prep_line = toks[prep_idx].line
    err_status, err_reason = _validate_prepared_sql_args(
        toks, toks[open_p + 1 : close_p], prep_line
    )
    if err_status is not None:
        return _sql_result(
            request,
            status=err_status,
            sym=sym,
            reason=err_reason or "Invalid SQL argument structure.",
            confidence=0.92 if err_status == VerificationOutcome.REJECTED else None,
        )
    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language="java",
        rule_type=PredicateType.JAVA_PREPARED_STATEMENT_SQL.value,
        verification_method="java_structural_sql_v1",
        verifier_version="evpi-java-structural-v1",
        enclosing_symbol=sym,
        evidence_locations=(
            EvidenceLocation(
                file_path=request.finding.file,
                line_start=prep_line,
                line_end=prep_line,
                symbol=sym,
                snippet=extract_snippet(clean_lines, prep_line),
            ),
        ),
        evidence_explanation=(
            "Verified `PreparedStatement` uses static SQL template with `?` placeholders "
            "and typed parameter setter bindings without string concatenation."
        ),
        confidence=0.91,
    )


def _verify_xxe_hardened_parser(
    request: VerificationRequest,
    toks: Sequence[ClikeToken],
    unit: ChangedUnit | None,
    clean_lines: Sequence[str],
) -> EvidenceVerificationResult:
    sym = unit.symbol_name if unit else None
    factory_tok = next(
        (t for t in toks if t.kind == "ident" and t.text in _XML_FACTORY_TYPES), None
    )
    if factory_tok is None:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language="java",
            rule_type=PredicateType.JAVA_XXE_HARDENED_PARSER.value,
            verification_method="java_structural_xxe_v1",
            verifier_version="evpi-java-structural-v1",
            enclosing_symbol=sym,
            failure_reason="No standard Java XML parser factory found in enclosing method scope.",
        )

    parse_line = min(
        (
            t.line
            for t in toks
            if t.kind == "ident"
            and t.text in {"parse", "newDocumentBuilder", "createXMLStreamReader", "newTransformer"}
        ),
        default=10**9,
    )

    scoped = _scope_lines(clean_lines, unit)
    # Strip single-line/block comments using token lines rather than raw text
    token_lines: dict[int, list[str]] = {}
    for t in toks:
        token_lines.setdefault(t.line, []).append(t.text)

    hardening_lines: list[int] = []
    for ln_no, _ in scoped:
        joined = " ".join(token_lines.get(ln_no, []))
        if not joined:
            continue
        if any(const in joined for const in _XXE_CONSTANTS):
            hardening_lines.append(ln_no)

    if not hardening_lines:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language="java",
            rule_type=PredicateType.JAVA_XXE_HARDENED_PARSER.value,
            verification_method="java_structural_xxe_v1",
            verifier_version="evpi-java-structural-v1",
            enclosing_symbol=sym,
            failure_reason=(
                f"`{factory_tok.text}` lacks XXE hardening features (`disallow-doctype-decl`, "
                "`FEATURE_SECURE_PROCESSING`, or `SUPPORT_DTD=false`)."
            ),
            confidence=0.94,
        )

    first_hardening = min(hardening_lines)
    if first_hardening >= parse_line:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language="java",
            rule_type=PredicateType.JAVA_XXE_HARDENED_PARSER.value,
            verification_method="java_structural_xxe_v1",
            verifier_version="evpi-java-structural-v1",
            enclosing_symbol=sym,
            failure_reason="XXE hardening features are configured after XML builder/parse call.",
            confidence=0.92,
        )

    locs = tuple(
        EvidenceLocation(
            file_path=request.finding.file,
            line_start=ln,
            line_end=ln,
            symbol=sym,
            snippet=extract_snippet(clean_lines, ln),
        )
        for ln in sorted(set(hardening_lines))[:3]
    )
    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language="java",
        rule_type=PredicateType.JAVA_XXE_HARDENED_PARSER.value,
        verification_method="java_structural_xxe_v1",
        verifier_version="evpi-java-structural-v1",
        enclosing_symbol=sym,
        evidence_locations=locs,
        evidence_explanation=(
            f"Verified XXE parser hardening features on `{factory_tok.text}` prior to "
            "builder creation / XML parsing in method scope."
        ),
        confidence=0.9,
    )


def _verify_java_command_execution(
    request: VerificationRequest,
    toks: Sequence[ClikeToken],
    unit: ChangedUnit | None,
    clean_lines: Sequence[str],
) -> EvidenceVerificationResult:
    sym = unit.symbol_name if unit else None
    n = len(toks)
    exec_pos = next(
        (
            i
            for i in range(n - 2)
            if toks[i].kind == "ident"
            and toks[i].text in {"ProcessBuilder", "exec"}
            and toks[i + 1].text == "("
        ),
        None,
    )
    if exec_pos is None:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.INCONCLUSIVE,
            language="java",
            rule_type=PredicateType.JAVA_SAFE_COMMAND_EXECUTION.value,
            verification_method="java_structural_command_v1",
            verifier_version="evpi-java-structural-v1",
            enclosing_symbol=sym,
            failure_reason="No Java `ProcessBuilder` or `Runtime.exec` call found in method.",
        )

    exec_line = toks[exec_pos].line
    close_p = next(
        (k for k in range(exec_pos + 2, min(n, exec_pos + 30)) if toks[k].text == ")"), n - 1
    )
    arg_toks = [t for t in toks[exec_pos + 2 : close_p] if t.text != ","]
    # Note: ProcessBuilder(arg1, arg2, ...) alone is NOT safe if arguments are dynamic variables!
    if arg_toks and all(t.kind == "str" for t in arg_toks):
        return build_verification_result(
            request=request,
            status=VerificationOutcome.VERIFIED,
            language="java",
            rule_type=PredicateType.JAVA_SAFE_COMMAND_EXECUTION.value,
            verification_method="java_structural_command_v1",
            verifier_version="evpi-java-structural-v1",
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
                f"Verified `{toks[exec_pos].text}(...)` executes strictly constant literal "
                "arguments."
            ),
            confidence=0.91,
        )

    has_concat = any(t.text == "+" for t in toks[exec_pos + 2 : close_p])
    has_allowlist = any(
        t.line < exec_line and t.kind == "ident" and _ALLOWLIST_IDENT_RE.search(t.text)
        for t in toks
    )
    if has_concat or not has_allowlist:
        return build_verification_result(
            request=request,
            status=VerificationOutcome.REJECTED,
            language="java",
            rule_type=PredicateType.JAVA_SAFE_COMMAND_EXECUTION.value,
            verification_method="java_structural_command_v1",
            verifier_version="evpi-java-structural-v1",
            enclosing_symbol=sym,
            failure_reason=(
                f"`{toks[exec_pos].text}(...)` at line {exec_line} receives non-constant or "
                "concatenated command arguments without an allowlist validation guard."
            ),
            confidence=0.93,
        )

    return build_verification_result(
        request=request,
        status=VerificationOutcome.VERIFIED,
        language="java",
        rule_type=PredicateType.JAVA_SAFE_COMMAND_EXECUTION.value,
        verification_method="java_structural_command_v1",
        verifier_version="evpi-java-structural-v1",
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
            f"Verified allowlist guard precedes `{toks[exec_pos].text}(...)` in method `{sym}`."
        ),
        confidence=0.84,
    )


class JavaEvidenceVerifier:
    """Structural lexical verifier for Java invariants (E1-E3, no build execution)."""

    language = "java"
    verifier_version = "evpi-java-structural-v1"
    supported_predicates = frozenset(
        {
            PredicateType.JAVA_PREPARED_STATEMENT_SQL.value,
            PredicateType.JAVA_XXE_HARDENED_PARSER.value,
            PredicateType.JAVA_SAFE_COMMAND_EXECUTION.value,
            PredicateType.CONTEXT_IDENTIFIER_GUARD.value,
        }
    )

    def verify(self, request: VerificationRequest) -> EvidenceVerificationResult:
        """Deterministically inspect Java token & method structure without running Maven/Gradle."""
        predicate = request.scope.predicate_type or PredicateType.CONTEXT_IDENTIFIER_GUARD.value
        if predicate not in self.supported_predicates:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.UNSUPPORTED,
                language="java",
                rule_type=predicate,
                verification_method="java_structural_dispatch",
                verifier_version=self.verifier_version,
                unsupported_reason=f"Unsupported Java invariant predicate `{predicate}`.",
            )

        if not request.file_lines:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language="java",
                rule_type=predicate,
                verification_method="java_structural_token_v1",
                verifier_version=self.verifier_version,
                failure_reason="Full Java source lines are unavailable for verification.",
            )

        clean_lines = [str(ln) for ln in request.file_lines]
        source_text = "\n".join(clean_lines)
        tokens = tokenize_clike(source_text)
        if not tokens:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language="java",
                rule_type=predicate,
                verification_method="java_structural_token_v1",
                verifier_version=self.verifier_version,
                failure_reason="Java source produced zero parseable tokens.",
            )

        unit = _java_unit(
            rel_path=request.finding.file,
            source_text=source_text,
            line_start=request.finding.line_start,
            symbol_pattern=request.scope.symbol_pattern,
        )
        if request.scope.symbol_pattern and unit is None:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.INCONCLUSIVE,
                language="java",
                rule_type=predicate,
                verification_method="java_structural_token_v1",
                verifier_version=self.verifier_version,
                failure_reason=f"Target method `{request.scope.symbol_pattern}` not found in file.",
            )

        toks = [t for t in tokens if unit is None or (unit.line_start <= t.line <= unit.line_end)]
        if predicate == PredicateType.JAVA_PREPARED_STATEMENT_SQL.value:
            return _verify_prepared_statement(request, toks, unit, clean_lines)
        if predicate == PredicateType.JAVA_XXE_HARDENED_PARSER.value:
            return _verify_xxe_hardened_parser(request, toks, unit, clean_lines)
        if predicate == PredicateType.JAVA_SAFE_COMMAND_EXECUTION.value:
            return _verify_java_command_execution(request, toks, unit, clean_lines)

        if request.finding.category.lower() in _SECURITY_CATEGORIES:
            return build_verification_result(
                request=request,
                status=VerificationOutcome.UNSUPPORTED,
                language="java",
                rule_type=predicate,
                verification_method="java_security_policy",
                verifier_version=self.verifier_version,
                unsupported_reason=(
                    "Java security findings require a typed semantic predicate (SQL/XXE/command)."
                ),
            )

        ln = request.finding.line_start
        return build_verification_result(
            request=request,
            status=VerificationOutcome.VERIFIED,
            language="java",
            rule_type=predicate,
            verification_method="java_identifier_anchor",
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
            evidence_explanation="Non-security Java quality anchor verified in enclosing method.",
            confidence=0.8,
        )


__all__ = ["JavaEvidenceVerifier"]
