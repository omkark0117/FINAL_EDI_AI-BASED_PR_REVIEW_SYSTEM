"""Local model inference benchmarking harness across dev/val cases (never sealed_test)."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import statistics
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from benchmarks.replay import BenchmarkCase, load_split, verify_manifest
from reflexiguard.analysis.parsing import parse_source_units
from reflexiguard.cache.keys import normalize_newlines, sha256_text
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import DeadlineExceededError, LLMError, ResourceAdmissionError
from reflexiguard.core.models import ChangedUnit, LLMRequest
from reflexiguard.github.diff import parse_unified_diff
from reflexiguard.llm.estimator import estimate_tokens
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.llm.prompts import (
    build_a2_request,
    build_a3_deep_request,
    format_numbered_lines,
)
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.llm.structured import (
    parse_and_repair_findings,
    validate_and_ground_llm_findings,
)
from reflexiguard.resources.manager import ResourceManager

AllowedBenchmarkSplit = Literal["dev", "val"]


@dataclass(frozen=True, slots=True)
class ModelBenchSample:
    """Measurements captured for one benchmark prompt invocation."""

    case_id: str
    arm: str
    cold_load: bool
    prompt_chars: int
    est_prompt_tokens: int
    prompt_eval_count: int
    eval_count: int
    wall_clock_sec: float
    load_sec: float
    prompt_tok_per_sec: float
    gen_tok_per_sec: float
    ram_rss_gib: float
    ram_available_gib: float
    cpu_percent: float
    json_valid: bool
    validated_findings: int
    dropped_findings: int
    timed_out: bool
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ModelBenchReport:
    """Aggregated benchmark statistics for a local model configuration."""

    model: str
    split: str
    num_ctx: int
    num_thread: int
    total_runs: int
    cold_load_sec: float | None
    cold_wall_sec: float | None
    warm_p50_sec: float
    warm_p95_sec: float
    mean_prompt_tok_per_sec: float
    mean_gen_tok_per_sec: float
    timeout_failure_rate: float
    json_validity_rate: float
    finding_validation_rate: float
    peak_rss_gib: float
    min_available_ram_gib: float
    max_cpu_percent: float
    samples: tuple[ModelBenchSample, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["samples"] = [asdict(s) for s in self.samples]
        return payload


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 4)


def _extract_case_inputs(
    case: BenchmarkCase,
) -> tuple[ChangedUnit, list[str], dict[str, list[str]]]:
    parsed = parse_unified_diff(case.pr_diff)
    if not parsed.files:
        lines = normalize_newlines(case.pr_diff).split("\n")
        unit = ChangedUnit(
            unit_id=f"{case.case_id}:module:1-{len(lines)}",
            file_path="sample.py",
            symbol_name="module",
            symbol_kind="module",
            language="python",
            line_start=1,
            line_end=max(1, len(lines)),
            changed_lines=tuple(range(1, len(lines) + 1)),
            hunk_diff=case.pr_diff,
            content_sha256=sha256_text(case.pr_diff),
        )
        return unit, lines, {"sample.py": lines}

    cf = parsed.files[0]
    added_body: list[str] = []
    for raw_ln in cf.patch_text.splitlines():
        if raw_ln.startswith(("+++", "---", "@@")):
            continue
        if raw_ln.startswith(("+", " ")):
            added_body.append(raw_ln[1:])
    if not added_body:
        added_body = ["# empty diff"]
    src_bytes = "\n".join(added_body).encode("utf-8")
    units = parse_source_units(
        cf.path,
        src_bytes,
        changed_lines=cf.added_lines or tuple(range(1, len(added_body) + 1)),
        patch_text=cf.patch_text,
    )
    if not units:
        units = [
            ChangedUnit(
                unit_id=f"{case.case_id}:{cf.path}:1-{len(added_body)}",
                file_path=cf.path,
                symbol_name=cf.path,
                symbol_kind="module",
                language="python",
                line_start=1,
                line_end=len(added_body),
                changed_lines=tuple(range(1, len(added_body) + 1)),
                hunk_diff=cf.patch_text,
                content_sha256=sha256_text("\n".join(added_body)),
            )
        ]
    return units[0], added_body, {cf.path: added_body}


def _build_bench_request(
    *,
    arm: Literal["A2", "A3"],
    case: BenchmarkCase,
    unit: ChangedUnit,
    lines: Sequence[str],
    settings: Settings,
    model: str,
) -> LLMRequest:
    head = format_numbered_lines(lines, unit.line_start, unit.line_end)
    if arm == "A2":
        return build_a2_request(
            unit,
            diff_snippet=case.pr_diff[:2000],
            head_snippet=head,
            static_summary="",
            settings=settings.llm,
            budgets=settings.budget,
            model_override=model,
        )
    return build_a3_deep_request(
        unit,
        diff_snippet=case.pr_diff[:2000],
        head_snippet=head,
        static_summary="",
        settings=settings.llm,
        budgets=settings.budget,
        model_override=model,
    )


async def _run_single_bench_sample(
    *,
    arm_label: Literal["A2", "A3"],
    case: BenchmarkCase,
    target_model: str,
    is_cold: bool,
    cfg: Settings,
    active_provider: LLMProvider,
    store: SQLiteStore | None,
    rm: ResourceManager,
    per_run_cap_sec: float,
) -> ModelBenchSample:
    unit, lines, lines_map = _extract_case_inputs(case)
    req = _build_bench_request(
        arm=arm_label,
        case=case,
        unit=unit,
        lines=lines,
        settings=cfg,
        model=target_model,
    )
    dl = Deadline.start(per_run_cap_sec)
    started = time.monotonic()
    pre_sample = rm.sample_once()

    prompt_eval_count = 0
    eval_count = 0
    load_sec = 0.0
    prompt_tps = 0.0
    gen_tps = 0.0
    json_valid = False
    validated_count = 0
    dropped_count = 0
    timed_out = False
    err_msg: str | None = None

    try:
        res = await active_provider.generate(req, deadline=dl)
        prompt_eval_count = res.prompt_eval_count
        eval_count = res.eval_count
        load_sec = round(res.load_duration_ns / 1_000_000_000.0, 4)
        if res.prompt_eval_count > 0 and res.prompt_eval_duration_ns > 0:
            prompt_tps = round(res.prompt_eval_count / (res.prompt_eval_duration_ns / 1e9), 3)
        if res.eval_count > 0 and res.eval_duration_ns > 0:
            gen_tps = round(res.eval_count / (res.eval_duration_ns / 1e9), 3)

        parsed = await parse_and_repair_findings(
            res,
            request=req,
            provider=active_provider,
            stage=f"bench_{arm_label.lower()}",
            max_findings=cfg.budget.max_findings_per_unit,
            deadline=dl,
        )
        json_valid = not parsed.partial
        if parsed.findings:
            val_res = validate_and_ground_llm_findings(
                parsed.findings,
                allowed_files=set(lines_map.keys()),
                file_lines_by_path=lines_map,
                max_evidence_chars=cfg.storage.max_evidence_chars,
            )
            validated_count = len(val_res.findings)
            dropped_count = val_res.dropped_count
        if not json_valid:
            err_msg = parsed.error
    except (LLMError, DeadlineExceededError, ResourceAdmissionError) as exc:
        timed_out = isinstance(exc, DeadlineExceededError) or "timeout" in str(exc).lower()
        err_msg = str(exc)

    post_sample = rm.sample_once()
    wall = round(max(0.0, time.monotonic() - started), 4)
    rss_peak = round(
        max(
            pre_sample.app_rss_mib + pre_sample.ollama_rss_mib,
            post_sample.app_rss_mib + post_sample.ollama_rss_mib,
        )
        / 1024.0,
        4,
    )
    avail_min = round(min(pre_sample.available_ram_gib, post_sample.available_ram_gib), 4)
    cpu_peak = round(max(pre_sample.cpu_percent, post_sample.cpu_percent), 2)

    if store is not None and err_msg is None:
        store.record_model_perf(
            model=target_model,
            quant="Q4_K_M",
            num_ctx=cfg.llm.num_ctx,
            num_thread=cfg.llm.num_thread,
            backend="cpu",
            load_sec=load_sec,
            prompt_tok_per_sec=prompt_tps,
            gen_tok_per_sec=gen_tps,
            peak_rss_mib=round(rss_peak * 1024.0, 2),
        )

    return ModelBenchSample(
        case_id=case.case_id,
        arm=arm_label,
        cold_load=is_cold,
        prompt_chars=len(req.system_prompt) + len(req.user_prompt),
        est_prompt_tokens=estimate_tokens(req.system_prompt + req.user_prompt),
        prompt_eval_count=prompt_eval_count,
        eval_count=eval_count,
        wall_clock_sec=wall,
        load_sec=load_sec,
        prompt_tok_per_sec=prompt_tps,
        gen_tok_per_sec=gen_tps,
        ram_rss_gib=rss_peak,
        ram_available_gib=avail_min,
        cpu_percent=cpu_peak,
        json_valid=json_valid,
        validated_findings=validated_count,
        dropped_findings=dropped_count,
        timed_out=timed_out,
        error=err_msg,
    )


def _aggregate_bench_report(
    *,
    samples: Sequence[ModelBenchSample],
    target_model: str,
    split: str,
    cfg: Settings,
) -> ModelBenchReport:
    cold_samples = [s for s in samples if s.cold_load]
    warm_walls = sorted(s.wall_clock_sec for s in samples if not s.cold_load)
    if not warm_walls:
        warm_walls = sorted(s.wall_clock_sec for s in samples)

    ptps_vals = [s.prompt_tok_per_sec for s in samples if s.prompt_tok_per_sec > 0]
    gtps_vals = [s.gen_tok_per_sec for s in samples if s.gen_tok_per_sec > 0]
    total_n = max(1, len(samples))
    failures = sum(1 for s in samples if s.timed_out or s.error is not None)
    json_valid_n = sum(1 for s in samples if s.json_valid)
    cand_total = sum(s.validated_findings + s.dropped_findings for s in samples)
    val_total = sum(s.validated_findings for s in samples)
    validation_rate = round(val_total / cand_total, 4) if cand_total > 0 else 1.0

    return ModelBenchReport(
        model=target_model,
        split=split,
        num_ctx=cfg.llm.num_ctx,
        num_thread=cfg.llm.num_thread,
        total_runs=len(samples),
        cold_load_sec=cold_samples[0].load_sec if cold_samples else None,
        cold_wall_sec=cold_samples[0].wall_clock_sec if cold_samples else None,
        warm_p50_sec=round(statistics.median(warm_walls), 4) if warm_walls else 0.0,
        warm_p95_sec=_percentile(warm_walls, 95.0),
        mean_prompt_tok_per_sec=round(statistics.mean(ptps_vals), 3) if ptps_vals else 0.0,
        mean_gen_tok_per_sec=round(statistics.mean(gtps_vals), 3) if gtps_vals else 0.0,
        timeout_failure_rate=round(failures / total_n, 4),
        json_validity_rate=round(json_valid_n / total_n, 4),
        finding_validation_rate=validation_rate,
        peak_rss_gib=max((s.ram_rss_gib for s in samples), default=0.0),
        min_available_ram_gib=min((s.ram_available_gib for s in samples), default=0.0),
        max_cpu_percent=max((s.cpu_percent for s in samples), default=0.0),
        samples=tuple(samples),
    )


async def run_model_benchmark(
    *,
    settings: Settings | None = None,
    provider: LLMProvider | None = None,
    store: SQLiteStore | None = None,
    resources: ResourceManager | None = None,
    split: AllowedBenchmarkSplit = "dev",
    arms: Sequence[Literal["A2", "A3"]] = ("A2", "A3"),
    max_cases: int = 3,
    model: str | None = None,
    measure_cold_load: bool = True,
    per_run_cap_sec: float = 120.0,
) -> ModelBenchReport:
    """Benchmark local LLM performance on non-sealed dev/val benchmark cases."""
    if split not in ("dev", "val"):
        raise ValueError(
            f"Sealed test split cannot be used during model benchmarking (got {split!r})."
        )

    cfg = settings or Settings()
    target_model = model or cfg.llm.model
    verify_manifest()

    cases = [
        c for c in load_split(split, allow_sealed_test=False) if c.category != "unsupported_format"
    ][: max(1, max_cases)]

    rm = resources or ResourceManager()
    owns_provider = provider is None
    active_provider = provider or OllamaProvider(
        settings=cfg.llm,
        timeouts=cfg.timeouts,
        resources=rm,
    )

    samples: list[ModelBenchSample] = []
    try:
        health = await active_provider.health_check(
            model=target_model,
            deadline=Deadline.start(cfg.timeouts.llm_connect_sec),
        )
        if not health.reachable or not health.model_installed:
            raise RuntimeError(
                health.error or f"Model {target_model!r} unreachable or not installed."
            )

        if measure_cold_load:
            await active_provider.unload_model(
                target_model,
                deadline=Deadline.start(cfg.timeouts.llm_connect_sec),
            )

        first_call = measure_cold_load
        for arm_label in arms:
            for case in cases:
                sample = await _run_single_bench_sample(
                    arm_label=arm_label,
                    case=case,
                    target_model=target_model,
                    is_cold=first_call,
                    cfg=cfg,
                    active_provider=active_provider,
                    store=store,
                    rm=rm,
                    per_run_cap_sec=per_run_cap_sec,
                )
                first_call = False
                samples.append(sample)
    finally:
        if owns_provider:
            await active_provider.aclose()

    return _aggregate_bench_report(
        samples=samples,
        target_model=target_model,
        split=split,
        cfg=cfg,
    )


def format_model_bench_markdown(report: ModelBenchReport) -> str:
    """Format benchmark report as concise Markdown telemetry summary."""
    lines = [
        f"# ReflexiGuard Local Model Benchmark ({report.model})",
        "",
        f"- **Split:** `{report.split}` (total runs: {report.total_runs})",
        f"- **Config:** `num_ctx={report.num_ctx}`, `num_thread={report.num_thread}`",
        f"- **Cold Load / Wall:** {report.cold_load_sec}s / {report.cold_wall_sec}s",
        f"- **Warm Latency P50 / P95:** {report.warm_p50_sec}s / {report.warm_p95_sec}s",
        f"- **Prompt / Gen TPS:** "
        f"{report.mean_prompt_tok_per_sec} / {report.mean_gen_tok_per_sec} tok/s",
        f"- **JSON Validity Rate:** {report.json_validity_rate * 100:.1f}%",
        f"- **Finding Grounding Rate:** {report.finding_validation_rate * 100:.1f}%",
        f"- **Timeout / Error Rate:** {report.timeout_failure_rate * 100:.1f}%",
        (
            f"- **Peak RSS / Min Avail RAM / Max CPU:** {report.peak_rss_gib} GiB / "
            f"{report.min_available_ram_gib} GiB / {report.max_cpu_percent}%"
        ),
        "",
        (
            "| Case | Arm | Cold | Prompt Tok | Gen Tok | Wall(s) | "
            "Prompt TPS | Gen TPS | JSON Valid | Grounded/Dropped | Error |"
        ),
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in report.samples:
        err = (s.error or "")[:40].replace("|", "/")
        ptok = s.prompt_eval_count or s.est_prompt_tokens
        lines.append(
            f"| {s.case_id} | {s.arm} | {s.cold_load} | {ptok} | "
            f"{s.eval_count} | {s.wall_clock_sec:.2f} | {s.prompt_tok_per_sec:.1f} | "
            f"{s.gen_tok_per_sec:.1f} | {s.json_valid} | "
            f"{s.validated_findings}/{s.dropped_findings} | {err} |"
        )
    return "\n".join(lines) + "\n"


def _cli_main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark local Ollama model on dev/val cases.")
    parser.add_argument("--split", choices=["dev", "val"], default="dev")
    parser.add_argument("--arm", choices=["A2", "A3", "both"], default="both")
    parser.add_argument("--max-cases", type=int, default=3)
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument("--per-run-cap-sec", type=float, default=120.0)
    parser.add_argument("--no-cold", action="store_true")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    arms: tuple[Literal["A2", "A3"], ...] = (
        ("A2", "A3") if args.arm == "both" else (args.arm,)  # type: ignore[assignment]
    )
    settings = Settings()
    with SQLiteStore(settings.storage.db_path) as store:
        report = asyncio.run(
            run_model_benchmark(
                settings=settings,
                store=store,
                split=args.split,
                arms=arms,
                max_cases=args.max_cases,
                model=args.model,
                measure_cold_load=not args.no_cold,
                per_run_cap_sec=args.per_run_cap_sec,
            )
        )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    print(format_model_bench_markdown(report))


if __name__ == "__main__":
    _cli_main()
