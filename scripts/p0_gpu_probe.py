"""Phase 0 GPU, Ollama server, and model-load free-RAM profiler.

Probes ``GET /api/ps`` (``size_vram``) and ``ollama ps`` while sampling
``psutil`` system memory and Ollama process RSS during a cold model load.
Outputs ``docs/baselines/p0_gpu_probe.json``.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import platform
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
DEFAULT_OUT = Path("docs/baselines/p0_gpu_probe.json")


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


def _sample_system_snapshot(t0: float) -> dict[str, Any]:
    vm = psutil.virtual_memory()
    sm = psutil.swap_memory()
    return {
        "t_sec": round(time.monotonic() - t0, 3),
        "ram_available_gib": _gib(vm.available),
        "ram_used_gib": _gib(vm.used),
        "ram_percent": vm.percent,
        "swap_used_gib": _gib(sm.used),
        "swap_percent": sm.percent,
        "cpu_percent": psutil.cpu_percent(interval=None),
        "ollama_rss_mib": _mib(_find_ollama_rss_bytes()),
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


def _run_ollama_ps() -> str:
    try:
        res = subprocess.run(
            ["ollama", "ps"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return res.stdout.strip()
    except Exception as exc:
        return f"error: {exc}"


def run_probe(
    base_url: str,
    model: str,
    num_ctx: int,
    out_path: Path,
) -> dict[str, Any]:
    psutil.cpu_percent(interval=None)
    t0 = time.monotonic()

    # Ensure model is unloaded before measuring cold load free-RAM profile
    with httpx.Client(base_url=base_url, timeout=30.0) as client:
        with contextlib.suppress(httpx.HTTPError):
            client.post(
                "/api/generate",
                json={"model": model, "prompt": "", "keep_alive": 0},
            )
        time.sleep(1.5)

        idle_snapshot = _sample_system_snapshot(t0)
        samples: list[dict[str, Any]] = [idle_snapshot]
        stop_event = threading.Event()

        def _sampler() -> None:
            while not stop_event.is_set():
                samples.append(_sample_system_snapshot(t0))
                stop_event.wait(0.25)

        thread = threading.Thread(target=_sampler, daemon=True)
        thread.start()
        load_started = time.monotonic()
        try:
            resp = client.post(
                "/api/generate",
                json={
                    "model": model,
                    "prompt": "def add(a, b):\n    return a + b\n",
                    "stream": False,
                    "keep_alive": "5m",
                    "options": {
                        "num_ctx": num_ctx,
                        "num_predict": 1,
                        "temperature": 0,
                        "seed": 42,
                    },
                },
                timeout=180.0,
            )
            resp.raise_for_status()
            gen_payload = resp.json()
        finally:
            load_elapsed = time.monotonic() - load_started
            time.sleep(0.5)
            stop_event.set()
            thread.join(timeout=2.0)

        api_ps = client.get("/api/ps", timeout=10.0).json()
        cli_ps = _run_ollama_ps()
        post_load_snapshot = _sample_system_snapshot(t0)

        # Unload after probe to leave machine clean
        with contextlib.suppress(httpx.HTTPError):
            client.post(
                "/api/generate",
                json={"model": model, "prompt": "", "keep_alive": 0},
            )
        time.sleep(1.0)
        post_unload_snapshot = _sample_system_snapshot(t0)

    loaded_models = api_ps.get("models", [])
    total_vram_bytes = sum(int(m.get("size_vram", 0) or 0) for m in loaded_models)
    total_size_bytes = sum(int(m.get("size", 0) or 0) for m in loaded_models)
    min_avail_gib = min(s["ram_available_gib"] for s in samples)
    peak_ollama_rss_mib = max(s["ollama_rss_mib"] for s in samples)
    peak_swap_gib = max(s["swap_used_gib"] for s in samples)

    vm_total = psutil.virtual_memory().total
    result: dict[str, Any] = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "host": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpu_count_physical": psutil.cpu_count(logical=False),
            "cpu_count_logical": psutil.cpu_count(logical=True),
            "ram_total_gib": _gib(vm_total),
            "power_scheme": _get_power_scheme(),
        },
        "probe_config": {
            "base_url": base_url,
            "model": model,
            "num_ctx": num_ctx,
        },
        "gpu_status": {
            "gpu_active": total_vram_bytes > 0,
            "total_size_bytes": total_size_bytes,
            "total_vram_bytes": total_vram_bytes,
            "api_ps": api_ps,
            "ollama_ps_cli": cli_ps,
        },
        "load_timing": {
            "wall_clock_sec": round(load_elapsed, 3),
            "total_duration_sec": round((gen_payload.get("total_duration", 0) or 0) / 1e9, 3),
            "load_duration_sec": round((gen_payload.get("load_duration", 0) or 0) / 1e9, 3),
            "prompt_eval_count": gen_payload.get("prompt_eval_count"),
            "prompt_eval_duration_sec": round(
                (gen_payload.get("prompt_eval_duration", 0) or 0) / 1e9, 3
            ),
        },
        "memory_profile": {
            "idle_available_gib": idle_snapshot["ram_available_gib"],
            "min_available_gib_during_load": min_avail_gib,
            "ram_drop_gib": round(idle_snapshot["ram_available_gib"] - min_avail_gib, 4),
            "post_load_available_gib": post_load_snapshot["ram_available_gib"],
            "post_unload_available_gib": post_unload_snapshot["ram_available_gib"],
            "idle_ollama_rss_mib": idle_snapshot["ollama_rss_mib"],
            "peak_ollama_rss_mib": peak_ollama_rss_mib,
            "idle_swap_used_gib": idle_snapshot["swap_used_gib"],
            "peak_swap_used_gib": peak_swap_gib,
            "samples": samples,
        },
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 0 Ollama GPU & free-RAM probe")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--num-ctx", type=int, default=2048)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    res = run_probe(args.base_url, args.model, args.num_ctx, args.out)
    mp = res["memory_profile"]
    gs = res["gpu_status"]
    lt = res["load_timing"]
    print(
        json.dumps(
            {
                "model": res["probe_config"]["model"],
                "gpu_active": gs["gpu_active"],
                "total_vram_bytes": gs["total_vram_bytes"],
                "load_duration_sec": lt["load_duration_sec"],
                "idle_available_gib": mp["idle_available_gib"],
                "min_available_gib_during_load": mp["min_available_gib_during_load"],
                "ram_drop_gib": mp["ram_drop_gib"],
                "peak_ollama_rss_mib": mp["peak_ollama_rss_mib"],
                "ollama_ps_cli": gs["ollama_ps_cli"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
