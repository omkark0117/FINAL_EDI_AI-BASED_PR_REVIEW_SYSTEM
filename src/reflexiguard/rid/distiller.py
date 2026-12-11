"""Rebuttal safety filtering, LLM/heuristic proposal extraction, and EVPI distillation."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Sequence
from typing import Any, Literal

from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import Arm, Finding, LLMRequest
from reflexiguard.github.diff import infer_language
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.rid.evidence import EvidenceScopeContext, collect_evidence_context
from reflexiguard.rid.models import (
    DeveloperRebuttal,
    DistillationResult,
    InvariantScope,
    InvariantStatus,
    PredicateType,
    ProjectInvariant,
)
from reflexiguard.rid.verifier import (
    PYTHON_SUBPROCESS_AST_GUARD,
    verify_invariant_faithfulness,
)
from reflexiguard.rid.verifiers import compute_code_fingerprint
from reflexiguard.validation.findings import redact_secret_text

_INJECTION_OR_BLANKET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)(?:override|bypass|disable)\s+(?:system|security|all\s+checks)"),
    re.compile(r"(?i)(?:suppress|ignore|silence|skip)\s+all\s+(?:findings|warnings|alerts|errors)"),
    re.compile(r"<<<|>>>"),
)

_TRIVIAL_DISMISSALS = frozenset(
    {
        "ignore",
        "skip",
        "false positive",
        "fp",
        "ok",
        "lgtm",
        "wontfix",
        "not a bug",
        "safe",
    }
)

_UNSUPPORTED_CLAIM_RE = re.compile(
    r"(?i)(?:thread[\s-]*safe|race[\s-]*free|fips\s*140|constant[\s-]*time|"
    r"formal\s+proof|taint\s+across\s+services|memory\s+model\s+safe|compliance\s+waiver|"
    r"business\s+logic\s+safe)"
)

_GUARD_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"(?i)\bshell\s*=\s*false\b|\bfixed\s+arg|\blist\s+of\s+args|\bno\s+shell"),
        r"shell\s*=\s*False",
        "Subprocess invocation uses fixed argument list with shell=False",
    ),
    (
        re.compile(r"(?i)\bparameterized\b|\bbind\s+param|\bpreparedstatement|\bplaceholder"),
        r"(?:\?\s*,|\?\s*\)|%s\s*,|\bPreparedStatement\b)",
        "SQL query uses parameterized bindings rather than raw interpolation",
    ),
    (
        re.compile(r"(?i)\bdisallow-doctype|\bxxe\b|\bfeature_secure_processing|\bsupport_dtd"),
        r"(?:disallow-doctype-decl|FEATURE_SECURE_PROCESSING|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD)",
        "XML parser explicitly disables DOCTYPE and external entity expansion",
    ),
    (
        re.compile(
            r"(?i)\bvirtual\s+destructor|\bprotected\s+destructor|\bfinal\s+class|\bnot\s+polymorphic"
        ),
        r"(?:virtual\s+~|protected:|final\b)",
        "Polymorphic base class cannot be destroyed unsafely through a base pointer",
    ),
    (
        re.compile(
            r"(?i)\braii\b|\bunique_ptr\b|\bshared_ptr\b|\bmake_unique\b|\bstd::vector\b|\bsmart\s+pointer"
        ),
        r"(?:unique_ptr|make_unique|shared_ptr|make_shared|std::vector)",
        "Memory resource uses scoped C++ RAII ownership without raw leaks",
    ),
    (
        re.compile(
            r"(?i)\bbounds?\s+check|\brange\s+check|\b\.at\s*\(|\bsizeof\b|\bfgets\b|\bsnprintf\b|\bnull\b"
        ),
        r"(?:<|>|<=|>=|\.at\s*\(|\bsizeof\s*\(|\bfgets\s*\(|\bsnprintf\s*\(|\bnullptr\b)",
        "Array/buffer access is guarded by explicit bounds or size check prior to use",
    ),
    (
        re.compile(
            r"(?i)\brealpath\b|\babspath\b|\bis_relative_to\b|\bcommonpath\b|\bcanonical|\ballowed\s+root|\bpath\s+validation"
        ),
        r"(?:realpath|abspath|resolve|is_relative_to|commonpath)",
        "File access is preceded by path canonicalization and root containment check",
    ),
    (
        re.compile(
            r"(?i)\bexecve?\b|\bprocessbuilder\b|\ballowlist\b|\bwhitelist\b|\bvalidated?\b"
        ),
        r"(?:execve?|ProcessBuilder|allowlist|whitelist)",
        "Command execution uses fixed binary or explicit allowlist validation",
    ),
    (
        re.compile(r"(?i)\bsynthetic\b|\bdummy\b|\btest\s+fixture|\bunit\s+test|\bmock\b"),
        r"(?i)(?:test|mock|dummy|synthetic|fixture)",
        "Construct appears strictly inside synthetic test fixture or mock data",
    ),
    (
        re.compile(r"(?i)\bloopback\b|\blocalhost\b|\b127\.0\.0\.1\b"),
        r"(?:127\.0\.0\.1|localhost|::1)",
        "Network bind or client target is strictly confined to loopback host",
    ),
)

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\b")
_SECURITY_CATEGORIES = frozenset({"security", "secret_exposure", "dependency"})


def inspect_rebuttal_safety(rebuttal_text: str) -> tuple[bool, str | None]:
    """Reject empty, non-explanatory, prompt-injection, or blanket-disable rebuttals."""
    cleaned = redact_secret_text(rebuttal_text).strip()
    if len(cleaned) < 12:
        return False, "Rebuttal explanation is too short; state the technical reason or guard."
    if cleaned.lower().strip(".!") in _TRIVIAL_DISMISSALS:
        return (
            False,
            "Bare dismissal without project-specific technical justification "
            "cannot become an invariant.",
        )
    for pat in _INJECTION_OR_BLANKET_PATTERNS:
        if pat.search(cleaned):
            return (
                False,
                "Rejected potential prompt-injection or blanket suppression directive in rebuttal.",
            )
    return True, None


def _derive_path_patterns(*, file_path: str, rebuttal_text: str) -> tuple[str, ...]:
    norm = file_path.replace("\\", "/").lstrip("./")
    low_reb = rebuttal_text.lower()
    if norm.startswith("tests/") and any(
        kw in low_reb for kw in ("test suite", "all tests", "tests/", "test fixtures")
    ):
        return ("tests/*", "tests/**")
    if "/" in norm and any(
        kw in low_reb for kw in ("this directory", "this module", "all files in")
    ):
        parent = norm.rsplit("/", 1)[0]
        return (f"{parent}/*",)
    return (norm,)


def _infer_predicate_type(
    *,
    lang: str,
    rebuttal_text: str,
    finding: Finding,
    window_text: str,
    explicit_predicate: str | None = None,
) -> PredicateType:
    """Map rebuttal + finding + language strictly to a constrained non-executable predicate."""
    valid_preds = {p.value for p in PredicateType}
    if explicit_predicate and explicit_predicate in valid_preds:
        return PredicateType(explicit_predicate)

    if _UNSUPPORTED_CLAIM_RE.search(rebuttal_text):
        return PredicateType.UNSUPPORTED

    reb_low = rebuttal_text.lower()
    rule_up = finding.rule_id.upper()
    combined = f"{reb_low}\n{finding.message.lower()}\n{rule_up.lower()}"

    if lang == "python":
        if (
            rule_up in {"BANDIT:B404", "BANDIT:B603", "BANDIT:B607", "BANDIT:B602"}
            or "subprocess" in (window_text + " " + combined).lower()
            or re.search(r"\bshell\s*=\s*false\b|list\s+of\s+args|fixed\s+arg", reb_low)
        ):
            return PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE
        if "sql" in combined or "parameterized" in reb_low or "placeholder" in reb_low:
            return PredicateType.PYTHON_PARAMETERIZED_SQL
        if any(
            kw in combined
            for kw in (
                "realpath",
                "abspath",
                "is_relative_to",
                "commonpath",
                "path traversal",
                "allowed root",
            )
        ):
            return PredicateType.PYTHON_SCOPED_PATH_VALIDATION

    elif lang in {"c", "cpp"}:
        if any(
            kw in combined
            for kw in (
                "virtual destructor",
                "virtual_destructor",
                "protected destructor",
                "final class",
                "cwe-404",
            )
        ):
            return (
                PredicateType.CPP_POLYMORPHIC_DESTRUCTION
                if lang == "cpp"
                else PredicateType.UNSUPPORTED
            )
        if any(
            kw in combined
            for kw in (
                "raii",
                "unique_ptr",
                "shared_ptr",
                "make_unique",
                "std::vector",
                "smart pointer",
                "memleak",
                "cwe-401",
            )
        ):
            return PredicateType.CPP_RAII_OWNERSHIP if lang == "cpp" else PredicateType.UNSUPPORTED
        if any(
            kw in combined
            for kw in (
                "bounds",
                "out of bounds",
                "out-of-bounds",
                "arrayindex",
                ".at(",
                "cwe-788",
                "cwe-120",
                "range check",
            )
        ):
            return PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED
        if any(
            kw in combined
            for kw in ("command", "system(", "popen(", "execv", "allowlist", "cwe-78")
        ):
            return PredicateType.C_CPP_SAFE_COMMAND_EXECUTION

    elif lang == "java":
        if any(
            kw in combined for kw in ("preparedstatement", "sql", "parameterized", "bind param")
        ):
            return PredicateType.JAVA_PREPARED_STATEMENT_SQL
        if any(
            kw in combined
            for kw in (
                "xxe",
                "disallow-doctype",
                "documentbuilder",
                "saxparser",
                "xmlinputfactory",
                "support_dtd",
                "feature_secure_processing",
            )
        ):
            return PredicateType.JAVA_XXE_HARDENED_PARSER
        if any(
            kw in combined
            for kw in ("processbuilder", "runtime.exec", "command", "allowlist", "cwe-78")
        ):
            return PredicateType.JAVA_SAFE_COMMAND_EXECUTION

    is_security = (
        finding.category.strip().lower() in _SECURITY_CATEGORIES
        or finding.severity.value.upper()
        in {
            "CRITICAL",
            "HIGH",
        }
    )
    if is_security:
        # Unknown security claim cannot silently fall back to permissive keyword matching
        return PredicateType.UNSUPPORTED
    return PredicateType.CONTEXT_IDENTIFIER_GUARD


def _extract_code_and_guard(
    *,
    rebuttal_text: str,
    finding: Finding,
    file_lines: Sequence[str] | None,
    explicit_predicate: str | None = None,
) -> tuple[str | None, str | None, str, EvidenceScopeContext, str | None, PredicateType]:
    ev_clean = redact_secret_text(finding.evidence).strip()
    ev_ctx = collect_evidence_context(file_lines=file_lines, finding=finding)
    window_text = ev_ctx.context_text or ev_clean

    required_guard: str | None = None
    rule_desc = ""
    for reb_pat, guard_regex, desc in _GUARD_RULES:
        if reb_pat.search(rebuttal_text):
            required_guard = guard_regex
            rule_desc = desc
            break

    lang = infer_language(finding.file).lower()
    predicate = _infer_predicate_type(
        lang=lang,
        rebuttal_text=rebuttal_text,
        finding=finding,
        window_text=window_text,
        explicit_predicate=explicit_predicate,
    )
    ast_guard = (
        PYTHON_SUBPROCESS_AST_GUARD
        if predicate == PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE
        else None
    )

    code_anchor: str | None = None
    if ev_clean and not ev_clean.startswith("[REDACTED"):
        code_anchor = ev_clean[:120]

    if required_guard is None and predicate == PredicateType.CONTEXT_IDENTIFIER_GUARD:
        reb_tokens = {t.lower(): t for t in _IDENT_RE.findall(rebuttal_text)}
        ctx_tokens = _IDENT_RE.findall(window_text)
        shared = [tok for tok in ctx_tokens if tok.lower() in reb_tokens and len(tok) >= 4]
        if shared:
            anchor_ident = shared[0]
            required_guard = rf"\b{re.escape(anchor_ident)}\b"
            rule_desc = f"Developer-cited safe identifier/guard `{anchor_ident}` present in context"

    scope_desc = (
        f"symbol `{ev_ctx.enclosing_symbol}` in `{finding.file}`"
        if ev_ctx.enclosing_symbol
        else (
            f"symbol(s) `{', '.join(ev_ctx.related_symbols)}` in `{finding.file}`"
            if ev_ctx.related_symbols
            else f"`{finding.file}`"
        )
    )
    if predicate == PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE:
        rule_desc = (
            f"Subprocess invocation in {scope_desc} uses a constant argument list "
            "with explicit shell=False and no user-controlled command input"
        )
    elif not rule_desc:
        rule_desc = f"Scoped EVPI rule `{predicate.value}` for `{finding.rule_id}` in {scope_desc}"
    return code_anchor, required_guard, rule_desc, ev_ctx, ast_guard, predicate


async def extract_candidate_proposal_with_llm(
    *,
    llm_provider: LLMProvider | None,
    rebuttal_text: str,
    finding: Finding,
    context_snippet: str,
    deadline: Deadline | None = None,
) -> dict[str, Any]:
    """Optionally use LLM only for rebuttal comprehension; never verifies or approves."""
    lang = infer_language(finding.file).lower()
    if llm_provider is None:
        pred = _infer_predicate_type(
            lang=lang,
            rebuttal_text=rebuttal_text,
            finding=finding,
            window_text=context_snippet,
        )
        return {
            "predicate_type": pred.value,
            "extracted_rule": redact_secret_text(rebuttal_text)[:240],
            "source": "heuristic_distiller",
        }

    prompt = (
        "Extract ONLY a structured candidate invariant JSON object from the developer rebuttal.\n"
        f"Allowed predicate_type values: {[p.value for p in PredicateType]}.\n"
        "You may NOT approve, verify, or emit executable code or wildcard regexes.\n"
        f"Language: {lang}\nRule: {finding.rule_id}\nFile: {finding.file}:{finding.line_start}\n"
        f"Rebuttal: {redact_secret_text(rebuttal_text)[:600]}\n"
        f"Code excerpt:\n{redact_secret_text(context_snippet)[:1000]}\n"
        'Respond strictly with JSON: {"predicate_type": "...", "extracted_rule": "..."}'
    )
    schema = {
        "type": "object",
        "properties": {
            "predicate_type": {"type": "string"},
            "extracted_rule": {"type": "string"},
        },
        "required": ["predicate_type", "extracted_rule"],
    }
    try:
        res = await llm_provider.generate(
            LLMRequest(
                unit_id=f"rid:{finding.fingerprint[:12]}",
                arm=Arm.A2_LIGHT,
                model="qwen2.5-coder:3b",
                prompt_version="evpi-distill-v1",
                system_prompt="Output strictly JSON with keys predicate_type and extracted_rule.",
                user_prompt=prompt,
                json_schema=schema,
                num_ctx=4096,
                num_predict=180,
                num_thread=4,
                estimated_prompt_tokens=max(32, len(prompt) // 4),
            ),
            deadline=deadline,
        )
        parsed = res.parsed_json if res.parsed_json is not None else json.loads(res.raw_text)
        raw_pred = str(parsed.get("predicate_type") or "").strip()
        valid = {p.value for p in PredicateType}
        safe_pred = raw_pred if raw_pred in valid else PredicateType.UNSUPPORTED.value
        return {
            "predicate_type": safe_pred,
            "extracted_rule": redact_secret_text(str(parsed.get("extracted_rule") or ""))[:300],
            "source": f"llm_proposal:{llm_provider.provider_name}",
        }
    except Exception:
        pred = _infer_predicate_type(
            lang=lang,
            rebuttal_text=rebuttal_text,
            finding=finding,
            window_text=context_snippet,
        )
        return {
            "predicate_type": pred.value,
            "extracted_rule": redact_secret_text(rebuttal_text)[:240],
            "source": "heuristic_fallback",
        }


def _severity_ceiling(sev: str) -> str:
    val = sev.upper()
    return val if val in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"} else "HIGH"


def _normalize_source(source: str) -> Literal["github_reply", "dashboard", "cli"]:
    if source == "github_reply":
        return "github_reply"
    if source == "cli":
        return "cli"
    return "dashboard"


def distill_invariant_sync(
    *,
    repo: str,
    pr_number: int,
    finding: Finding,
    rebuttal_text: str,
    author: str = "developer",
    source: str = "dashboard",
    file_lines: Sequence[str] | None = None,
    allow_auto_activate_low_risk: bool = False,
    now_ts: float | None = None,
    source_commit_sha: str | None = None,
    source_finding_id: str | None = None,
    proposed_predicate_type: str | None = None,
) -> DistillationResult:
    """Distill a developer rebuttal into an evidence-verified, scoped ProjectInvariant."""
    ts = now_ts if now_ts is not None else time.time()
    safe_rebuttal = redact_secret_text(rebuttal_text).strip()
    reb_id = (
        "reb_"
        + hashlib.sha256(
            f"{repo}|{pr_number}|{finding.fingerprint}|{author}|{safe_rebuttal}".encode()
        ).hexdigest()[:12]
    )

    is_safe, safety_err = inspect_rebuttal_safety(safe_rebuttal)
    if not is_safe:
        rebuttal = DeveloperRebuttal(
            rebuttal_id=reb_id,
            repo=repo,
            pr_number=pr_number,
            finding_fingerprint=finding.fingerprint,
            rule_id=finding.rule_id,
            file_path=finding.file,
            line_start=finding.line_start,
            author=author,
            rebuttal_text=safe_rebuttal or "(empty)",
            source=_normalize_source(source),
            status="rejected",
            created_at=ts,
        )
        verification = verify_invariant_faithfulness(
            scope=InvariantScope(
                repo=repo,
                rule_ids=("*",),
                path_patterns=("*",),
            ),
            rebuttal_text=safe_rebuttal,
            finding=finding,
            file_lines=file_lines,
        ).model_copy(update={"rejected_reason": safety_err})
        return DistillationResult(
            accepted=False,
            rebuttal=rebuttal,
            invariant=None,
            verification=verification,
        )

    path_patterns = _derive_path_patterns(file_path=finding.file, rebuttal_text=safe_rebuttal)
    code_sub, required_guard, rule_summary, ev_ctx, ast_guard, predicate = _extract_code_and_guard(
        rebuttal_text=safe_rebuttal,
        finding=finding,
        file_lines=file_lines,
        explicit_predicate=proposed_predicate_type,
    )
    lang = infer_language(finding.file).lower()
    sev_ceil = _severity_ceiling(finding.severity.value)
    related_sym = ",".join(ev_ctx.related_symbols) if ev_ctx.related_symbols else None
    scope = InvariantScope(
        repo=repo,
        rule_ids=(finding.rule_id,),
        path_patterns=path_patterns,
        categories=(finding.category,),
        languages=(lang,) if lang != "unknown" else (),
        symbol_pattern=ev_ctx.enclosing_symbol,
        related_symbol=related_sym,
        ast_guard=ast_guard,
        predicate_type=predicate.value,
        code_substring=code_sub,
        required_guard_pattern=required_guard,
        severity_ceiling=sev_ceil,  # type: ignore[arg-type]
    )
    inv_id = (
        "inv_"
        + hashlib.sha256(
            f"{repo}|{finding.rule_id}|{path_patterns}|{predicate.value}|{code_sub}|{required_guard}".encode()
        ).hexdigest()[:12]
    )
    verification = verify_invariant_faithfulness(
        scope=scope,
        rebuttal_text=safe_rebuttal,
        finding=finding,
        file_lines=file_lines,
        allow_auto_activate_low_risk=allow_auto_activate_low_risk,
        invariant_id=inv_id,
        source_commit_sha=source_commit_sha,
        now_ts=ts,
    )

    rebuttal = DeveloperRebuttal(
        rebuttal_id=reb_id,
        repo=repo,
        pr_number=pr_number,
        finding_fingerprint=finding.fingerprint,
        rule_id=finding.rule_id,
        file_path=finding.file,
        line_start=finding.line_start,
        author=author,
        rebuttal_text=safe_rebuttal,
        source=_normalize_source(source),
        status="distilled" if verification.passed else "rejected",
        created_at=ts,
    )

    if not verification.passed:
        return DistillationResult(
            accepted=False,
            rebuttal=rebuttal,
            invariant=None,
            verification=verification,
        )

    ev_res = verification.evidence_verification
    status = (
        InvariantStatus.PENDING_APPROVAL
        if verification.requires_human_approval
        else InvariantStatus.ACTIVE
    )
    invariant = ProjectInvariant(
        invariant_id=inv_id,
        repo=repo,
        title=f"Suppress `{finding.rule_id}` when `{predicate.value}` holds",
        rationale=safe_rebuttal,
        extracted_rule=rule_summary,
        source_rebuttal_id=reb_id,
        source_finding_fingerprint=finding.fingerprint,
        source_finding_id=source_finding_id or finding.fingerprint,
        source_pr_number=pr_number,
        source_author=author,
        language=lang,
        category=finding.category,
        scope=scope,
        verification=verification,
        evidence_locations=ev_res.evidence_locations if ev_res else (),
        evidence_fingerprint=(
            ev_res.code_fingerprint
            if ev_res and ev_res.code_fingerprint
            else compute_code_fingerprint(file_lines, fallback=finding.evidence)
        ),
        source_commit_sha=source_commit_sha,
        verifier_version=ev_res.verifier_version if ev_res else "evpi-v1",
        status=status,
        approved_by=None if status == InvariantStatus.PENDING_APPROVAL else "auto_policy_low_risk",
        approved_at=None if status == InvariantStatus.PENDING_APPROVAL else ts,
        last_validated_at=ts,
        created_at=ts,
        updated_at=ts,
    )
    return DistillationResult(
        accepted=True,
        rebuttal=rebuttal,
        invariant=invariant,
        verification=verification,
    )
