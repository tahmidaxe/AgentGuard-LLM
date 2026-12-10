"""Host inventory and a preflight for the full-size, four-GPU workload."""

from __future__ import annotations

import csv
import ctypes
import io
import os
import platform
import shutil
import subprocess
from pathlib import Path

from .domain import Invalid

GIB = 1024**3
MODEL_SNAPSHOTS = {
    "prompt-guard": "meta-llama/Llama-Prompt-Guard-2-86M",
    "llama-guard": "meta-llama/Llama-Guard-3-8B",
    "llama31-8b": "meta-llama/Llama-3.1-8B-Instruct",
    "qwen25-7b": "Qwen/Qwen2.5-7B-Instruct",
    "qwen25-14b": "Qwen/Qwen2.5-14B-Instruct",
}


def _memory() -> int | None:
    if platform.system() == "Windows":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                (name, ctypes.c_ulonglong) for name in (
                    "total", "available", "pagefile", "available_pagefile", "virtual",
                    "available_virtual", "available_extended",
                )
            ]
        state = MemoryStatus()
        state.length = ctypes.sizeof(state)
        return state.total if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)) else None
    try:
        total = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        cgroup = Path("/sys/fs/cgroup/memory.max")
        if cgroup.exists():
            limit = cgroup.read_text().strip()
            if limit.isdecimal():
                total = min(total, int(limit))
        return total
    except (OSError, ValueError, AttributeError):
        return None


def _gpus() -> tuple[list[dict], str | None]:
    binary = shutil.which("nvidia-smi")
    if binary is None:
        return [], "nvidia-smi is unavailable"
    try:
        output = subprocess.run(
            [binary, "--query-gpu=index,uuid,name,memory.total,driver_version",
             "--format=csv,noheader,nounits"],
            check=True, capture_output=True, text=True, timeout=8,
        ).stdout
        devices = [
            {"index": int(index), "uuid": uuid.strip(), "name": name.strip(),
             "vram_mib": int(memory), "driver": driver.strip()}
            for index, uuid, name, memory, driver in csv.reader(io.StringIO(output))
        ]
        return devices, None
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return [], f"GPU inventory failed ({type(exc).__name__})"


def _weights_model(path: Path) -> bool:
    return (
        path.is_dir() and (path / "config.json").is_file()
        and any((path / name).is_file() for name in ("tokenizer.json", "tokenizer.model"))
        and any(candidate.is_file() and candidate.stat().st_size > 0 for candidate in path.glob("*.safetensors"))
    )


def inventory(weights: Path | None, state_path: Path | None = None) -> dict:
    devices, error = _gpus()
    ram = _memory()
    volume = Path.cwd() if state_path is None else state_path.absolute()
    while not volume.exists():
        volume = volume.parent
    free = shutil.disk_usage(volume).free
    cpu_count = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
    models = {
        name: {"id": model_id, "local_files": bool(weights and _weights_model(weights / name))}
        for name, model_id in MODEL_SNAPSHOTS.items()
    }
    return {
        "os": platform.system(), "architecture": platform.machine(), "logical_cpus": cpu_count,
        "ram_gib": round(ram / GIB, 2) if ram is not None else None,
        "state_volume_free_gib": round(free / GIB, 2), "gpus": devices,
        "gpu_inventory_error": error, "weights": models,
    }


def full_size_preflight(weights: Path | None, state_path: Path | None = None,
                        require_a100: bool = False) -> dict:
    report = inventory(weights, state_path)
    required = []
    if report["os"] != "Linux" or report["architecture"] not in {"x86_64", "AMD64"}:
        required.append("Linux x86-64 GPU serving host")
    if (report["logical_cpus"] or 0) < 32:
        required.append("at least 32 available logical CPUs")
    if (report["ram_gib"] or 0) < 240:
        required.append("at least 240 GiB available host/cgroup capacity for the 256 GiB host profile")
    if report["state_volume_free_gib"] < 250:
        required.append("at least 250 GiB free on the state and results volume")
    devices = [
        gpu for gpu in report["gpus"]
        if gpu["vram_mib"] >= 76 * 1024 and (not require_a100 or "A100" in gpu["name"])
    ]
    if len(devices) < 4:
        required.append("four separate 80 GB class NVIDIA GPUs"
                        if not require_a100 else "four NVIDIA A100 80 GB GPUs")
    for name, item in report["weights"].items():
        if not item["local_files"]:
            required.append(f"local safetensors and tokenizer files for {name}")
    report.update({"eligible_gpu_indexes": [gpu["index"] for gpu in devices],
                   "requirements_unmet": required, "ready": not required})
    return report


def select_full_size_gpus(report: dict, indexes: list[int]) -> list[dict]:
    if not report["ready"]:
        raise Invalid("full-size hardware preflight failed: " + "; ".join(report["requirements_unmet"]))
    if len(indexes) != 4 or len(set(indexes)) != 4 or not set(indexes) <= set(report["eligible_gpu_indexes"]):
        raise Invalid("select exactly four distinct eligible GPU indexes")
    by_index = {gpu["index"]: gpu for gpu in report["gpus"]}
    return [by_index[index] for index in indexes]
