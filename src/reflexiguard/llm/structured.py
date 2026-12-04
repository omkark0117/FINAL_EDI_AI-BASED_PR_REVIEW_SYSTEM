"""Strict structured JSON parsing, one-shot repair, and grounding for LLM outputs."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import DeadlineExceededError, LLMError, LLMResponseFormatError
from reflexiguard.core.models import (
    ChangedFile,
    ChangedUnit,
    Finding,
    FindingSource,
    FindingTrace,
    LLMRequest,
    LLMResult,
    Severity,
)
from reflexiguard.llm.prompts import ALLOWED_LLM_CATEGORIES, sanitize_untrusted_text
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.validation.findings import (
    ValidatedFindingsResult,
    redact_finding_secrets,
    redact_secret_text,
    validate_findings,
)
from reflexiguard.validation.fingerprint import normalize_evidence

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?```$", re.DOTALL | re.IGNORECASE)
_REFUSAL_PREFIXES = (
    "i cannot",
    "i can't",
    "i am unable",
    "i'm unable",
    "sorry,",
    "as an ai",
    "i apologize",
)
_ACCEPTED_CATEGORIES = frozenset(
    (
        *ALLOWED_LLM_CATEGORIES,
        "correctness",
        "complexity",
        "secret_exposure",
        "dependency_vulnerability",
    )
)


class RawLLMFinding(BaseModel):
    """Schema-enforced raw finding object emitted by the local Reviewer-LLM."""

    model_config = ConfigDict(extra="forbid")

    file: str = Field(min_length=1, max_length=512)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    severity: Severity
    category: str = Field(min_length=1, max_length=64)
    rule_id: str = Field(min_length=2, max_length=80)
    message: str = Field(min_length=4, max_length=1000)
    evidence: str = Field(min_length=1, max_length=400)
    suggested_fix: str = Field(default="", max_length=2000)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("confidence", mode="before")
    @classmethod
    def _normalize_confidence(cls, value: object) -> object:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            num = float(value)
            if 1.0 < num <= 100.0:
                return round(num / 100.0, 4)
        return value

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("category", mode="before")
    @classmethod
    def _normalize_category(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("category must be a string")
        norm = value.strip().lower().replace("-", "_").replace(" ", "_")
        if norm not in _ACCEPTED_CATEGORIES:
            raise ValueError(f"Unsupported LLM finding category: {value!r}")
        return norm

    @field_validator("file", "rule_id", "message", "evidence")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must be non-empty")
        return cleaned

    @model_validator(mode="after")
    def _check_span_order(self) -> RawLLMFinding:
        if self.line_end < self.line_start:
            raise ValueError(
                f"line_end ({self.line_end}) must be >= line_start ({self.line_start})"
            )
        return self


class RawLLMFindingsEnvelope(BaseModel):
    """Top-level JSON schema for A2/A3 review findings."""

    model_config = ConfigDict(extra="forbid")

    findings: list[RawLLMFinding] = Field(default_factory=list)


class RawTestSuggestion(BaseModel):
    """Comment-only regression test suggestion returned by A3 test pass."""

    model_config = ConfigDict(extra="forbid")

    target_symbol: str = Field(min_length=1, max_length=256)
    file: str = Field(min_length=1, max_length=512)
    title: str = Field(min_length=3, max_length=200)
    rationale: str = Field(min_length=4, max_length=500)
    test_sketch: str = Field(min_length=10, max_length=1500)

    @field_validator("target_symbol", "file", "title", "rationale", "test_sketch")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must be non-empty")
        return cleaned


class RawTestSuggestionsEnvelope(BaseModel):
    """Top-level JSON schema for A3 comment-only test suggestions."""

    model_config = ConfigDict(extra="forbid")

    test_suggestions: list[RawTestSuggestion] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ParsedFindingsResult:
    """Outcome of strict parsing (and optional repair) for LLM review findings."""

    findings: tuple[Finding, ...]
    status: str  # "ok" | "truncated" | "malformed"
    partial: bool
    repair_attempted: bool = False
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ParsedTestSuggestionsResult:
    """Outcome of strict parsing for A3 comment-only test suggestions."""

    suggestions: tuple[RawTestSuggestion, ...]
    status: str  # "ok" | "truncated" | "malformed"
    partial: bool
    repair_attempted: bool = False
    error: str | None = None


def extract_json_payload(raw_text: str) -> str:
    """Extract a strict JSON object string, unwrapping markdown fences if needed."""
    stripped = raw_text.strip()
    if not stripped:
        raise LLMResponseFormatError("Empty LLM response.", code="LLM_EMPTY_RESPONSE")

    lowered = stripped.lower()
    if any(lowered.startswith(prefix) for prefix in _REFUSAL_PREFIXES):
        raise LLMResponseFormatError(
            "LLM emitted refusal or non-JSON prose.",
            code="LLM_REFUSAL_OR_NON_JSON",
        )

    fence_match = _CODE_FENCE_RE.match(stripped)
    if fence_match is not None:
        stripped = fence_match.group(1).strip()

    try:
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise LLMResponseFormatError(
                "Top-level JSON must be an object.",
                code="LLM_JSON_NOT_OBJECT",
            )
        return stripped
    except json.JSONDecodeError:
        pass

    brace_idx = stripped.find("{")
    if brace_idx == -1:
        raise LLMResponseFormatError(
            "No JSON object found in LLM output.",
            code="LLM_NO_JSON_OBJECT",
        )
    decoder = json.JSONDecoder()
    try:
        obj, end_idx = decoder.raw_decode(stripped[brace_idx:])
    except json.JSONDecodeError as exc:
        raise LLMResponseFormatError(
            f"Malformed JSON object in LLM output: {exc}",
            code="LLM_MALFORMED_JSON",
        ) from exc

    trailing = stripped[brace_idx + end_idx :].strip()
    if not isinstance(obj, dict):
        raise LLMResponseFormatError(
            "Top-level JSON must be an object.",
            code="LLM_JSON_NOT_OBJECT",
        )
    if trailing and not trailing.startswith("```"):
        raise LLMResponseFormatError(
            "Unexpected trailing text after JSON object.",
            code="LLM_TRAILING_TEXT",
        )
    return json.dumps(obj)


def _normalize_rule_id(raw_rule: str) -> str:
    cleaned = raw_rule.strip().lower().replace(" ", "-")
    return cleaned if cleaned.startswith("llm/") else f"llm/{cleaned}"


def _convert_raw_finding(
    raw: RawLLMFinding,
    *,
    stage: str,
    model: str,
    prompt_version: str,
) -> Finding:
    norm_path = raw.file.replace("\\", "/").lstrip("./")
    safe_msg = redact_secret_text(raw.message.strip())
    safe_fix = redact_secret_text(raw.suggested_fix.strip())
    candidate = Finding(
        fingerprint=f"pending-{norm_path}-{raw.line_start}-{raw.rule_id}",
        source=FindingSource.LLM,
        rule_id=_normalize_rule_id(raw.rule_id),
        category=raw.category,
        severity=raw.severity,
        confidence=raw.confidence,
        file=norm_path,
        line_start=raw.line_start,
        line_end=raw.line_end,
        evidence=raw.evidence,
        message=safe_msg,
        suggested_fix=safe_fix,
        cwe=None,
        trace=FindingTrace(
            stage=stage,
            model=model,
            prompt_version=prompt_version,
            cache_hit=False,
        ),
    )
    return redact_finding_secrets(candidate)


def parse_llm_findings(
    raw_text: str,
    *,
    stage: str,
    model: str,
    prompt_version: str,
    max_findings: int = 3,
    truncated: bool = False,
) -> tuple[Finding, ...]:
    """Parse and validate structured LLM findings JSON strictly."""
    if truncated:
        raise LLMResponseFormatError(
            "LLM output truncated before completion.",
            code="LLM_OUTPUT_TRUNCATED",
        )
    json_str = extract_json_payload(raw_text)
    try:
        envelope = RawLLMFindingsEnvelope.model_validate_json(json_str)
    except ValidationError as exc:
        raise LLMResponseFormatError(
            f"LLM JSON failed schema validation: {exc}",
            code="LLM_SCHEMA_MISMATCH",
        ) from exc

    findings = [
        _convert_raw_finding(
            item,
            stage=stage,
            model=model,
            prompt_version=prompt_version,
        )
        for item in envelope.findings[: max(1, max_findings)]
    ]
    return tuple(findings)


def parse_test_suggestions(
    raw_text: str,
    *,
    max_suggestions: int = 3,
    truncated: bool = False,
) -> tuple[RawTestSuggestion, ...]:
    """Parse strict comment-only A3 test suggestion JSON."""
    if truncated:
        raise LLMResponseFormatError(
            "LLM test suggestion output truncated.",
            code="LLM_OUTPUT_TRUNCATED",
        )
    json_str = extract_json_payload(raw_text)
    try:
        envelope = RawTestSuggestionsEnvelope.model_validate_json(json_str)
    except ValidationError as exc:
        raise LLMResponseFormatError(
            f"Test suggestion JSON failed schema validation: {exc}",
            code="LLM_SCHEMA_MISMATCH",
        ) from exc
    cleaned: list[RawTestSuggestion] = []
    for item in envelope.test_suggestions[: max(1, max_suggestions)]:
        cleaned.append(
            item.model_copy(
                update={
                    "file": item.file.replace("\\", "/").lstrip("./"),
                    "title": redact_secret_text(item.title),
                    "rationale": redact_secret_text(item.rationale),
                    "test_sketch": sanitize_untrusted_text(item.test_sketch),
                }
            )
        )
    return tuple(cleaned)


async def parse_and_repair_findings(
    result: LLMResult,
    *,
    request: LLMRequest,
    provider: LLMProvider | None,
    stage: str,
    max_findings: int = 3,
    deadline: Deadline | None = None,
) -> ParsedFindingsResult:
    """Parse LLM findings with at most one bounded JSON repair attempt on malformed output."""
    if result.truncated:
        return ParsedFindingsResult(
            findings=(),
            status="truncated",
            partial=True,
            repair_attempted=False,
            error=f"Response truncated (done_reason={result.done_reason}).",
        )

    try:
        parsed = parse_llm_findings(
            result.raw_text,
            stage=stage,
            model=result.model,
            prompt_version=request.prompt_version,
            max_findings=max_findings,
            truncated=result.truncated,
        )
        return ParsedFindingsResult(findings=parsed, status="ok", partial=False)
    except LLMResponseFormatError as first_err:
        if provider is None or (deadline is not None and not deadline.has_useful_budget(3.0)):
            return ParsedFindingsResult(
                findings=(),
                status="malformed",
                partial=True,
                repair_attempted=False,
                error=str(first_err),
            )

        try:
            repaired_res = await provider.repair_json(
                request,
                malformed_text=result.raw_text,
                error_hint=str(first_err),
                deadline=deadline,
            )
            parsed_after = parse_llm_findings(
                repaired_res.raw_text,
                stage=stage,
                model=repaired_res.model,
                prompt_version=request.prompt_version,
                max_findings=max_findings,
                truncated=repaired_res.truncated,
            )
            return ParsedFindingsResult(
                findings=parsed_after,
                status="ok",
                partial=False,
                repair_attempted=True,
            )
        except (LLMResponseFormatError, LLMError, DeadlineExceededError) as repair_err:
            return ParsedFindingsResult(
                findings=(),
                status="malformed",
                partial=True,
                repair_attempted=True,
                error=str(repair_err),
            )


async def parse_and_repair_test_suggestions(
    result: LLMResult,
    *,
    request: LLMRequest,
    provider: LLMProvider | None,
    max_suggestions: int = 3,
    deadline: Deadline | None = None,
) -> ParsedTestSuggestionsResult:
    """Parse A3 test suggestions with at most one bounded JSON repair attempt."""
    if result.truncated:
        return ParsedTestSuggestionsResult(
            suggestions=(),
            status="truncated",
            partial=True,
            repair_attempted=False,
            error=f"Test suggestion response truncated (done_reason={result.done_reason}).",
        )

    try:
        parsed = parse_test_suggestions(
            result.raw_text,
            max_suggestions=max_suggestions,
            truncated=result.truncated,
        )
        return ParsedTestSuggestionsResult(suggestions=parsed, status="ok", partial=False)
    except LLMResponseFormatError as first_err:
        if provider is None or (deadline is not None and not deadline.has_useful_budget(3.0)):
            return ParsedTestSuggestionsResult(
                suggestions=(),
                status="malformed",
                partial=True,
                repair_attempted=False,
                error=str(first_err),
            )
        try:
            repaired_res = await provider.repair_json(
                request,
                malformed_text=result.raw_text,
                error_hint=str(first_err),
                deadline=deadline,
            )
            parsed_after = parse_test_suggestions(
                repaired_res.raw_text,
                max_suggestions=max_suggestions,
                truncated=repaired_res.truncated,
            )
            return ParsedTestSuggestionsResult(
                suggestions=parsed_after,
                status="ok",
                partial=False,
                repair_attempted=True,
            )
        except (LLMResponseFormatError, LLMError, DeadlineExceededError) as repair_err:
            return ParsedTestSuggestionsResult(
                suggestions=(),
                status="malformed",
                partial=True,
                repair_attempted=True,
                error=str(repair_err),
            )


def test_suggestions_to_advisory_findings(
    suggestions: Sequence[RawTestSuggestion],
    *,
    unit: ChangedUnit,
    file_lines_by_path: Mapping[str, Sequence[str]],
    model: str,
    prompt_version: str,
) -> tuple[Finding, ...]:
    """Convert validated comment-only test suggestions into grounded INFO Findings."""
    lines = file_lines_by_path.get(unit.file_path)
    if not lines:
        return ()

    anchor_line = min(max(1, unit.line_start), len(lines))
    evidence = ""
    for ln in range(anchor_line, min(len(lines), unit.line_end) + 1):
        cand = normalize_evidence(lines[ln - 1], max_chars=200)
        if cand:
            anchor_line = ln
            evidence = cand
            break

    out: list[Finding] = []
    for idx, suggestion in enumerate(suggestions, start=1):
        sketch = (
            "[Comment-only test suggestion — not executed]\n"
            f"Target: `{suggestion.target_symbol}`\n"
            f"```text\n{suggestion.test_sketch}\n```"
        )
        out.append(
            Finding(
                fingerprint=f"pending-test-suggest-{unit.file_path}-{anchor_line}-{idx}",
                source=FindingSource.LLM,
                rule_id="llm/test-suggestion",
                category="test_suggestion",
                severity=Severity.INFO,
                confidence=0.75,
                file=unit.file_path,
                line_start=anchor_line,
                line_end=anchor_line,
                evidence=evidence,
                message=f"Suggested test ({suggestion.title}): {suggestion.rationale}",
                suggested_fix=sketch[:4000],
                cwe=None,
                trace=FindingTrace(
                    stage="a3_test_suggest",
                    model=model,
                    prompt_version=prompt_version,
                    cache_hit=False,
                ),
            )
        )
    return tuple(out)


def validate_and_ground_llm_findings(
    candidates: Sequence[Finding],
    *,
    allowed_files: set[str] | frozenset[str],
    file_lines_by_path: Mapping[str, Sequence[str]],
    changed_files: Mapping[str, ChangedFile] | None = None,
    units_by_file: Mapping[str, Sequence[ChangedUnit]] | None = None,
    max_evidence_chars: int = 200,
) -> ValidatedFindingsResult:
    """Strictly reject ungrounded/hallucinated LLM findings before publishing or caching."""
    normalized_allowed = {p.replace("\\", "/").lstrip("./") for p in allowed_files}
    permitted: list[Finding] = []
    extra_drops: list[str] = []

    for finding in candidates:
        path = finding.file.replace("\\", "/").lstrip("./")
        if path not in normalized_allowed:
            extra_drops.append(f"{finding.rule_id}: disallowed/hallucinated file {path}")
            continue
        if finding.category != "test_suggestion" and not finding.evidence.strip():
            extra_drops.append(
                f"{finding.rule_id}: missing evidence in {path}:{finding.line_start}"
            )
            continue
        permitted.append(finding)

    base = validate_findings(
        permitted,
        file_lines_by_path=file_lines_by_path,
        changed_files=changed_files,
        units_by_file=units_by_file,
        max_evidence_chars=max_evidence_chars,
    )
    if not extra_drops:
        return base
    return ValidatedFindingsResult(
        findings=base.findings,
        inline_candidates=base.inline_candidates,
        summary_only=base.summary_only,
        dropped_count=base.dropped_count + len(extra_drops),
        drop_reasons=tuple(extra_drops) + base.drop_reasons,
    )


__all__ = [
    "ParsedFindingsResult",
    "ParsedTestSuggestionsResult",
    "RawLLMFinding",
    "RawLLMFindingsEnvelope",
    "RawTestSuggestion",
    "RawTestSuggestionsEnvelope",
    "extract_json_payload",
    "parse_and_repair_findings",
    "parse_and_repair_test_suggestions",
    "parse_llm_findings",
    "parse_test_suggestions",
    "test_suggestions_to_advisory_findings",
    "validate_and_ground_llm_findings",
]
