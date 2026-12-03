"""Phase 0 Ollama performance, thread, context, and resource benchmark.

Measures:
1. Prompt-size x cold/warm matrix (~200, ~1000, ~2000 prompt tokens; >=20 measured
   warm runs with first run discarded, plus cold runs with unload between runs).
2. Thread sweep (num_thread in [4, 6, 8, 10]).
3. Context-window sweep (num_ctx in [2048, 4096, 8192]).

Records Ollama timing fields, psutil CPU/RAM/swap/RSS per run, P50/P95, and
seeded bootstrap 95% confidence intervals to JSON.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import platform
import random
import subprocess
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import psutil

DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5-coder:3b"
DEFAULT_OUT = Path("docs/baselines/p0_ollama_bench.json")

_CODE_UNIT = """\
def process_order(order_id: str, items: list[dict], user_role: str, db_conn) -> dict:
    total = 0.0
    for item in items:
        qty = int(item.get("qty", 0))
        price = float(item.get("price", 0.0))
        if qty > 0:
            total += qty * price
    query = f"SELECT discount FROM tiers WHERE role = '{user_role}' AND order_id = '{order_id}'"
    row = db_conn.execute(query).fetchone()
    discount = float(row[0]) if row else 0.0
    return {"order_id": order_id, "net_total": max(0.0, total * (1.0 - discount))}
"""

_JSON_INSTRUCTIONS = (
    "You are a code reviewer. Inspect the Python snippet below and output ONLY valid JSON "
    'with keys {"findings": [{"line": int, "severity": "HIGH|MEDIUM|LOW", "message": str}]}. '
    "Be concise.\n\n"
)


def build_prompt_for_target_tokens(target_tokens: int, *, nonce: str | None = None) -> str:
    """Construct a deterministic code-review prompt approximating target_tokens.

    When ``nonce`` is supplied, it is placed at the start of the code block
    (after the stable instruction prefix) so Ollama evaluates the code diff
    freshly rather than hitting KV cache across identical benchmark repetitions.
    """
    target_chars = max(200, int(target_tokens * 3.5))
    chunks = [_JSON_INSTRUCTIONS, "```python\n"]
    if nonce:
        chunks.append(f"# case_{nonce}\n")
    cur_len = sum(len(c) for c in chunks)
    idx = 0
    while cur_len + len(_CODE_UNIT) + 10 < target_chars:
        tag = f"{nonce}_{idx}" if nonce else str(idx)
        chunks.append(f"# unit_{tag}\n{_CODE_UNIT}\n")
        cur_len += len(chunks[-1])
        idx += 1
    if idx == 0:
        chunks.append(_CODE_UNIT[: max(120, target_chars - cur_len - 10)] + "\n")
    chunks.append("```\n")
    return "".join(chunks)


def _gib(num_bytes: int) -> float:
    return round(num_bytes / (1024**3), 4)


def _mib(num_bytes: int) -> float:
    return round(num_bytes / (1024**2), 2)


def _find_ollama_rss_bytes() -> int:
    total = 0
    for proc in psutil.process_iter(["name", "memory_info"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if "ollama" in name or "llama" in name:
                mem = proc.info.get("memory_info")
                if mem is not None:
                    total += int(mem.rss)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return total


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def _bootstrap_ci_mean(values: list[float], *, n_boot: int = 1000, seed: int = 42) -> list[float]:
    if not values:
        return [0.0, 0.0]
    if len(values) == 1:
        return [round(values[0], 4), round(values[0], 4)]
    rng = random.Random(seed)
    n = len(values)
    means: list[float] = []
    for _ in range(n_boot):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    return [round(_percentile(means, 2.5), 4), round(_percentile(means, 97.5), 4)]


def summarize_series(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "ci95_mean": [0.0, 0.0]}
    s = sorted(values)
    return {
        "n": len(s),
        "mean": round(sum(s) / len(s), 4),
        "p50": round(_percentile(s, 50.0), 4),
        "p95": round(_percentile(s, 95.0), 4),
        "min": round(s[0], 4),
        "max": round(s[-1], 4),
        "ci95_mean": _bootstrap_ci_mean(s),
    }


def unload_model(client: httpx.Client, model: str) -> None:
    with contextlib.suppress(httpx.HTTPError):
        client.post(
            "/api/generate",
            json={"model": model, "prompt": "", "keep_alive": 0},
            timeout=30.0,
        )
    time.sleep(1.0)


def run_single_inference(
    client: httpx.Client,
    *,
    model: str,
    prompt: str,
    num_ctx: int,
    num_predict: int,
    num_thread: int,
    keep_alive: str,
) -> dict[str, Any]:
    psutil.cpu_percent(interval=None)
    vm_before = psutil.virtual_memory()
    sm_before = psutil.swap_memory()

    cpu_samples: list[float] = []
    avail_samples: list[int] = [vm_before.available]
    rss_samples: list[int] = [_find_ollama_rss_bytes()]
    stop_event = threading.Event()

    def _monitor() -> None:
        while not stop_event.is_set():
            cpu_samples.append(psutil.cpu_percent(interval=None))
            avail_samples.append(psutil.virtual_memory().available)
            rss_samples.append(_find_ollama_rss_bytes())
            stop_event.wait(0.25)

    mon = threading.Thread(target=_monitor, daemon=True)
    mon.start()
    t0 = time.monotonic()
    error: str | None = None
    payload: dict[str, Any] = {}
    try:
        resp = client.post(
            "/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False,
                "keep_alive": keep_alive,
                "options": {
                    "num_ctx": num_ctx,
                    "num_predict": num_predict,
                    "num_thread": num_thread,
                    "temperature": 0,
                    "seed": 42,
                },
            },
            timeout=300.0,
        )
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        error = str(exc)
    finally:
        wall_sec = time.monotonic() - t0
        stop_event.set()
        mon.join(timeout=2.0)

    sm_after = psutil.swap_memory()
    load_sec = (payload.get("load_duration") or 0) / 1e9
    prompt_eval_sec = (payload.get("prompt_eval_duration") or 0) / 1e9
    eval_sec = (payload.get("eval_duration") or 0) / 1e9
    total_sec = (payload.get("total_duration") or 0) / 1e9
    prompt_count = int(payload.get("prompt_eval_count") or 0)
    eval_count = int(payload.get("eval_count") or 0)

    prompt_tps = (prompt_count / prompt_eval_sec) if prompt_eval_sec > 0 else 0.0
    gen_tps = (eval_count / eval_sec) if eval_sec > 0 else 0.0

    return {
        "error": error,
        "wall_clock_sec": round(wall_sec, 4),
        "total_duration_sec": round(total_sec, 4),
        "load_duration_sec": round(load_sec, 4),
        "prompt_eval_count": prompt_count,
        "prompt_eval_duration_sec": round(prompt_eval_sec, 4),
        "prompt_tok_per_sec": round(prompt_tps, 3),
        "eval_count": eval_count,
        "eval_duration_sec": round(eval_sec, 4),
        "gen_tok_per_sec": round(gen_tps, 3),
        "done_reason": payload.get("done_reason"),
        "ram_available_before_gib": _gib(vm_before.available),
        "ram_available_min_gib": _gib(min(avail_samples)),
        "swap_used_before_gib": _gib(sm_before.used),
        "swap_used_after_gib": _gib(sm_after.used),
        "ollama_rss_peak_mib": _mib(max(rss_samples)),
        "cpu_percent_mean": round(sum(cpu_samples) / len(cpu_samples), 2) if cpu_samples else 0.0,
        "cpu_percent_max": round(max(cpu_samples), 2) if cpu_samples else 0.0,
    }


def summarize_cell(runs: list[dict[str, Any]], *, discard_first: bool) -> dict[str, Any]:
    effective = runs[1:] if discard_first and len(runs) > 1 else runs
    ok = [r for r in effective if r.get("error") is None]
    return {
        "total_executed": len(runs),
        "discarded_first": discard_first and len(runs) > 1,
        "measured_ok": len(ok),
        "errors": len(effective) - len(ok),
        "wall_clock_sec": summarize_series([r["wall_clock_sec"] for r in ok]),
        "load_duration_sec": summarize_series([r["load_duration_sec"] for r in ok]),
        "prompt_eval_count": summarize_series([float(r["prompt_eval_count"]) for r in ok]),
        "prompt_tok_per_sec": summarize_series([r["prompt_tok_per_sec"] for r in ok]),
        "eval_count": summarize_series([float(r["eval_count"]) for r in ok]),
        "gen_tok_per_sec": summarize_series([r["gen_tok_per_sec"] for r in ok]),
        "ram_available_min_gib": summarize_series([r["ram_available_min_gib"] for r in ok]),
        "ollama_rss_peak_mib": summarize_series([r["ollama_rss_peak_mib"] for r in ok]),
        "cpu_percent_mean": summarize_series([r["cpu_percent_mean"] for r in ok]),
    }


def _get_power_scheme() -> str:
    try:
        res = subprocess.run(
            ["powercfg", "/getactivescheme"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return res.stdout.strip()
    except Exception as exc:
        return f"error: {exc}"


def _save_report(out_path: Path, report: dict[str, Any]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def _set_windows_keep_awake(enable: bool) -> None:
    """Prevent Windows idle sleep during long CPU benchmarks."""
    if platform.system() != "Windows":
        return
    es_continuous = 0x80000000
    es_system_required = 0x00000001
    flags = (es_continuous | es_system_required) if enable else es_continuous
    with contextlib.suppress(Exception):
        ctypes.windll.kernel32.SetThreadExecutionState(flags)


def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 0 Ollama benchmark suite")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--prompt-tokens", type=int, nargs="+", default=[200, 1000, 2000])
    parser.add_argument("--warm-runs", type=int, default=21, help="Total warm runs (1st discarded)")
    parser.add_argument("--cold-runs", type=int, default=21, help="Total cold runs (1st discarded)")
    parser.add_argument("--threads", type=int, nargs="+", default=[4, 6, 8, 10])
    parser.add_argument("--ctx-list", type=int, nargs="+", default=[2048, 4096, 8192])
    parser.add_argument(
        "--sweep-runs",
        type=int,
        default=6,
        help="Runs per thread/ctx sweep cell (1st discarded)",
    )
    parser.add_argument("--sweep-tokens", type=int, default=1000, help="Prompt size for sweeps")
    parser.add_argument("--default-threads", type=int, default=6)
    parser.add_argument("--default-ctx", type=int, default=4096)
    parser.add_argument("--num-predict", type=int, default=32)
    parser.add_argument(
        "--stage",
        choices=["all", "sweeps", "warm", "cold"],
        default="all",
        help="Run all stages or a specific stage",
    )
    parser.add_argument(
        "--resume", action="store_true", help="Resume and preserve existing JSON cells"
    )
    parser.add_argument("--skip-cold", action="store_true")
    parser.add_argument("--skip-sweeps", action="store_true")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    if args.resume and args.out.is_file():
        report: dict[str, Any] = json.loads(args.out.read_text(encoding="utf-8"))
        report["last_updated_utc"] = datetime.now(UTC).isoformat()
    else:
        report = {
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "host": {
                "platform": platform.platform(),
                "processor": platform.processor(),
                "cpu_count_physical": psutil.cpu_count(logical=False),
                "cpu_count_logical": psutil.cpu_count(logical=True),
                "ram_total_gib": _gib(psutil.virtual_memory().total),
                "idle_available_gib": _gib(psutil.virtual_memory().available),
                "power_scheme": _get_power_scheme(),
            },
            "config": {
                "base_url": args.base_url,
                "model": args.model,
                "prompt_tokens": args.prompt_tokens,
                "warm_runs": args.warm_runs,
                "cold_runs": args.cold_runs,
                "threads": args.threads,
                "ctx_list": args.ctx_list,
                "sweep_runs": args.sweep_runs,
                "sweep_tokens": args.sweep_tokens,
                "default_threads": args.default_threads,
                "default_ctx": args.default_ctx,
                "num_predict": args.num_predict,
            },
            "matrix_warm": {},
            "matrix_cold": {},
            "thread_sweep": {},
            "num_ctx_sweep": {},
        }

    run_warm = args.stage in {"all", "warm"}
    run_cold = args.stage in {"all", "cold"} and not args.skip_cold and args.cold_runs > 0
    run_sweeps = args.stage in {"all", "sweeps"} and not args.skip_sweeps

    _set_windows_keep_awake(True)
    try:
        with httpx.Client(base_url=args.base_url, timeout=300.0) as client:
            # 1. Warm matrix across prompt sizes
            if run_warm:
                for tok in args.prompt_tokens:
                    if args.resume and str(tok) in report["matrix_warm"]:
                        print(f"[warm tok~{tok}] skipping (already in report)", flush=True)
                        continue
                    unload_model(client, args.model)
                    runs: list[dict[str, Any]] = []
                    for idx in range(args.warm_runs):
                        prompt = build_prompt_for_target_tokens(tok, nonce=f"w{tok}_{idx}")
                        res = run_single_inference(
                            client,
                            model=args.model,
                            prompt=prompt,
                            num_ctx=args.default_ctx,
                            num_predict=args.num_predict,
                            num_thread=args.default_threads,
                            keep_alive="10m",
                        )
                        runs.append(res)
                        print(
                            f"[warm tok~{tok}] {idx + 1}/{args.warm_runs} "
                            f"wall={res['wall_clock_sec']}s p_eval={res['prompt_eval_count']} "
                            f"p_tps={res['prompt_tok_per_sec']} g_tps={res['gen_tok_per_sec']} "
                            f"avail={res['ram_available_min_gib']}GiB",
                            flush=True,
                        )
                    report["matrix_warm"][str(tok)] = {
                        "summary": summarize_cell(runs, discard_first=True),
                        "runs": runs,
                    }
                    _save_report(args.out, report)

            # 2. Cold matrix across prompt sizes
            if run_cold:
                for tok in args.prompt_tokens:
                    if args.resume and str(tok) in report["matrix_cold"]:
                        print(f"[cold tok~{tok}] skipping (already in report)", flush=True)
                        continue
                    runs = []
                    for idx in range(args.cold_runs):
                        unload_model(client, args.model)
                        prompt = build_prompt_for_target_tokens(tok, nonce=f"c{tok}_{idx}")
                        res = run_single_inference(
                            client,
                            model=args.model,
                            prompt=prompt,
                            num_ctx=args.default_ctx,
                            num_predict=args.num_predict,
                            num_thread=args.default_threads,
                            keep_alive="10m",
                        )
                        runs.append(res)
                        print(
                            f"[cold tok~{tok}] {idx + 1}/{args.cold_runs} "
                            f"wall={res['wall_clock_sec']}s load={res['load_duration_sec']}s "
                            f"p_tps={res['prompt_tok_per_sec']} g_tps={res['gen_tok_per_sec']}",
                            flush=True,
                        )
                    report["matrix_cold"][str(tok)] = {
                        "summary": summarize_cell(runs, discard_first=True),
                        "runs": runs,
                    }
                    _save_report(args.out, report)

            # 3. Thread sweep & num_ctx sweep (warm, 1st discarded)
            if run_sweeps:
                for th in args.threads:
                    if args.resume and str(th) in report["thread_sweep"]:
                        print(f"[thread={th}] skipping (already in report)", flush=True)
                        continue
                    unload_model(client, args.model)
                    runs = []
                    for idx in range(args.sweep_runs):
                        sweep_prompt = build_prompt_for_target_tokens(
                            args.sweep_tokens, nonce=f"th{th}_{idx}"
                        )
                        res = run_single_inference(
                            client,
                            model=args.model,
                            prompt=sweep_prompt,
                            num_ctx=args.default_ctx,
                            num_predict=args.num_predict,
                            num_thread=th,
                            keep_alive="10m",
                        )
                        runs.append(res)
                        print(
                            f"[thread={th}] {idx + 1}/{args.sweep_runs} "
                            f"wall={res['wall_clock_sec']}s p_tps={res['prompt_tok_per_sec']} "
                            f"g_tps={res['gen_tok_per_sec']}",
                            flush=True,
                        )
                    report["thread_sweep"][str(th)] = {
                        "summary": summarize_cell(runs, discard_first=True),
                        "runs": runs,
                    }
                    _save_report(args.out, report)

                for ctx in args.ctx_list:
                    if args.resume and str(ctx) in report["num_ctx_sweep"]:
                        print(f"[num_ctx={ctx}] skipping (already in report)", flush=True)
                        continue
                    unload_model(client, args.model)
                    runs = []
                    for idx in range(args.sweep_runs):
                        sweep_prompt = build_prompt_for_target_tokens(
                            args.sweep_tokens, nonce=f"ctx{ctx}_{idx}"
                        )
                        res = run_single_inference(
                            client,
                            model=args.model,
                            prompt=sweep_prompt,
                            num_ctx=ctx,
                            num_predict=args.num_predict,
                            num_thread=args.default_threads,
                            keep_alive="10m",
                        )
                        runs.append(res)
                        print(
                            f"[num_ctx={ctx}] {idx + 1}/{args.sweep_runs} "
                            f"wall={res['wall_clock_sec']}s load={res['load_duration_sec']}s "
                            f"p_tps={res['prompt_tok_per_sec']} g_tps={res['gen_tok_per_sec']} "
                            f"rss={res['ollama_rss_peak_mib']}MiB",
                            flush=True,
                        )
                    report["num_ctx_sweep"][str(ctx)] = {
                        "summary": summarize_cell(runs, discard_first=True),
                        "runs": runs,
                    }
                    _save_report(args.out, report)

            unload_model(client, args.model)
    finally:
        _set_windows_keep_awake(False)

    print(f"Benchmark saved to {args.out}")


if __name__ == "__main__":
    main()
