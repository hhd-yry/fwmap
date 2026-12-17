"""R14-M2 第三批：Windows 实机只读资源采样。

原则：
- 只读：不申请/释放显存，不启动、停止或影响任何外部进程/模型/虚拟机；
- 明确来源与时间：系统可用内存来自 GlobalMemoryStatusEx（Linux 为 /proc/meminfo），
  专用显存来自 nvidia-smi，共享显存来自 Windows GPU Adapter Memory 计数器；
- 整机与本任务分开：本模块输出的是**整机读数**，owner 固定为“未知”；进程级
  计数器只作诊断，不能证明归属或回收；
- 读不到就写“未知”，不补 0；来源失败、适配器无法对应、超时都保留原因；
- 不计算峰值、不给出节省比例，也不把单次采样当作释放证据。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import csv
import ctypes
import json
import math
import shutil
import subprocess
import sys
import time
from typing import Callable, Any

from desk.resourcestate import (
    Measure, Owner, ResourceReading, ResourceSnapshot, format_bytes,
)

MIB = 1 << 20
GIB = 1 << 30


@dataclass(frozen=True)
class SourceStatus:
    name: str
    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class SystemMemory:
    available_bytes: int | None
    total_bytes: int | None
    source: str
    error: str | None = None


@dataclass(frozen=True)
class GpuMemory:
    index: int
    name: str
    uuid: str
    driver_version: str
    total_mib: float | None
    used_mib: float | None
    free_mib: float | None
    reserved_mib: float | None
    reserved_invalid: bool = False


@dataclass(frozen=True)
class AdapterMemory:
    name: str
    dedicated_bytes: int
    shared_bytes: int


@dataclass
class ResourceSample:
    """一次只读采样：快照 + 来源状态 + 环境 + 原始证据。"""

    snapshot: ResourceSnapshot
    captured_at: str
    sources: list[SourceStatus] = field(default_factory=list)
    environment: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "captured_at": self.captured_at,
            "duration_ms": round(self.duration_ms, 1),
            "environment": self.environment,
            "sources": [status.__dict__ for status in self.sources],
            "raw": self.raw,
            "notes": list(self.notes),
            "readings": {
                "system_available": self.snapshot.system_available.__dict__,
                "dedicated_vram": self.snapshot.dedicated_vram.__dict__,
                "shared_vram": self.snapshot.shared_vram.__dict__,
            },
            "lines": self.snapshot.lines(),
        }


def _comparison(actual: int, needed: int, *, label: str = "门槛 ") -> str:
    """临界值显示为 MiB，避免出现两个相同的舍入值却判不足。"""
    left, right = format_bytes(actual), f"{needed / GIB:.1f} GB"
    op = "≥" if actual >= needed else "<"
    if actual != needed and left == right:
        left, right = f"{actual / MIB:.3f}", f"{needed / MIB:.3f}"
        if left == right:
            left, right = f"{actual} B", f"{needed} B"
        else:
            left, right = (x.rstrip("0").rstrip(".") + " MiB" for x in (left, right))
    return f"{left} {op} {label}{right}"


@dataclass(frozen=True)
class WaitEvaluation:
    """按试用门槛评估“当前是否值得开始等待”。"""

    sufficient: bool
    known: bool
    free_vram_bytes: int | None
    available_ram_bytes: int | None
    need_vram_bytes: int
    need_ram_bytes: int
    reasons: tuple[str, ...] = ()

    def compact_vram(self) -> str:
        if self.free_vram_bytes is None:
            return "未知"
        return _comparison(self.free_vram_bytes, self.need_vram_bytes, label="")

    def summary(self) -> str:
        if not self.known:
            return "；".join(self.reasons) or "资源读数未知，不能确认满足"
        if self.sufficient:
            ram = (f"；系统可用 {format_bytes(self.available_ram_bytes)}"
                   if self.available_ram_bytes is not None else "")
            return f"专用显存空闲 {_comparison(self.free_vram_bytes, self.need_vram_bytes)}{ram}"
        return "；".join(self.reasons) or "未达到试用门槛"


def free_vram_bytes(sample: ResourceSample) -> int | None:
    """从样本原始 GPU 数据取 nvidia-smi 的 memory.free（字节）；未知返回 None。"""
    raw = sample.raw
    if not isinstance(raw, dict) or raw.get("nvidia_smi_error"):
        return None
    gpus = raw.get("gpus")
    if not isinstance(gpus, list) or not gpus or not isinstance(gpus[0], dict):
        return None
    first = gpus[0]
    if first.get("index") != 0:
        return None
    total, used, free = (_number(first.get(k)) for k in ("total_mib", "used_mib", "free_mib"))
    if not total or used is None or free is None or used + free > total:
        return None
    return round(free * MIB)


def evaluate_wait(
    sample: ResourceSample,
    *,
    need_vram_gb: float,
    need_ram_gb: float = 0.0,
) -> WaitEvaluation:
    """试用门槛：专用显存空闲 ≥ 估算值；系统可用内存可选门槛。

    读数未知时不能判定为满足；本函数不把整机或共享显存读数当成本任务占用。
    """
    need_vram = max(0.0, float(need_vram_gb))
    need_ram = max(0.0, float(need_ram_gb))
    need_vram_bytes = int(round(need_vram * GIB))
    need_ram_bytes = int(round(need_ram * GIB))
    free = free_vram_bytes(sample)
    ram = sample.snapshot.system_available.value
    known = free is not None
    reasons: list[str] = []
    if free is None:
        reasons.append("专用显存空闲未知，不能判定资源已满足")
    elif free < need_vram_bytes:
        reasons.append(f"专用显存空闲 {_comparison(free, need_vram_bytes)}")
    if need_ram > 0:
        if ram is None:
            known = False
            reasons.append("系统可用内存未知，不能判定资源已满足")
        elif ram < need_ram_bytes:
            reasons.append(f"系统可用内存 {_comparison(ram, need_ram_bytes)}")
    sufficient = bool(
        known and free is not None and free >= need_vram_bytes
        and (need_ram <= 0 or (ram is not None and ram >= need_ram_bytes)))
    return WaitEvaluation(
        sufficient=sufficient, known=known, free_vram_bytes=free,
        available_ram_bytes=ram, need_vram_bytes=need_vram_bytes,
        need_ram_bytes=need_ram_bytes, reasons=tuple(reasons),
    )


# ---------------------------------------------------------------------------
# 系统内存
# ---------------------------------------------------------------------------
class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def read_system_memory(platform_name: str | None = None) -> SystemMemory:
    """读取整机可用物理内存；失败返回 None 和原因，不抛异常。"""
    platform_name = sys.platform if platform_name is None else platform_name
    if platform_name == "win32":
        source = "GlobalMemoryStatusEx"
        try:
            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(status)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return SystemMemory(None, None, source, "GlobalMemoryStatusEx 返回失败")
            return SystemMemory(int(status.ullAvailPhys), int(status.ullTotalPhys), source)
        except Exception as exc:  # noqa: BLE001
            return SystemMemory(None, None, source, f"{type(exc).__name__}: {exc}")
    source = "/proc/meminfo"
    try:
        values: dict[str, int] = {}
        with open(source, encoding="ascii", errors="replace") as handle:
            for line in handle:
                if ":" not in line:
                    continue
                key, rest = line.split(":", 1)
                parts = rest.strip().split()
                if parts and parts[0].isdigit():
                    values[key] = int(parts[0]) * 1024
        available = values.get("MemAvailable")
        if available is None:
            available = values.get("MemFree")
        total = values.get("MemTotal")
        if available is None:
            return SystemMemory(None, total, source, "MemAvailable/MemFree 未找到")
        return SystemMemory(available, total, source)
    except Exception as exc:  # noqa: BLE001
        return SystemMemory(None, None, source, f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# NVIDIA（nvidia-smi）
# ---------------------------------------------------------------------------
NVIDIA_QUERY_FIELDS = (
    "index,name,uuid,driver_version,memory.total,memory.used,"
    "memory.free,memory.reserved"
)


def _number(value: object) -> float | None:
    """MiB 转换后须落在非负的 64 位字节计数范围。"""
    if type(value) not in (float, int, str):
        return None
    try:
        number = float(value)
    except (ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and 0 <= number < (1 << 63) / MIB else None


def parse_nvidia_smi(text: str) -> tuple[list[GpuMemory], list[str]]:
    """解析 `--format=csv,noheader,nounits` 输出；逗号后空格忽略。"""
    gpus: list[GpuMemory] = []
    errors: list[str] = []
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            parts = [part.strip() for part in next(csv.reader([line], skipinitialspace=True, strict=True))]
        except csv.Error:
            errors.append(f"nvidia-smi 第 {number} 行无法解析")
            continue
        if len(parts) > 8:
            errors.append(f"nvidia-smi 第 {number} 行字段过多")
            continue
        if len(parts) < 8:
            errors.append(f"nvidia-smi 第 {number} 行字段不足（需要 8 项）：{line[:120]}")
            continue
        try:
            index = int(parts[0])
        except ValueError:
            errors.append(f"nvidia-smi 第 {number} 行 index 非整数：{parts[0][:40]}")
            continue
        name = parts[1]
        if not name:
            errors.append(f"nvidia-smi 第 {number} 行缺少 GPU 名称")
            continue
        total, used, free, reserved = map(_number, parts[4:])
        if not total or used is None or free is None:
            errors.append(f"nvidia-smi 第 {number} 行缺少有效总量、已用量或空闲量")
        if total is not None and ((used is not None and used > total)
                                  or (free is not None and free > total)
                                  or (used is not None and free is not None and used + free > total)):
            errors.append(f"nvidia-smi 第 {number} 行显存用量与总量不一致")
            free = None
            if used is not None and used > total:
                used = None
        # 保留量是可选项。与空闲量冲突时单独标记，不改写可靠的空闲值。
        optional_missing = parts[7].upper() in ("", "[N/A]", "N/A", "NA", "-")
        reserved_invalid = (reserved is None and not optional_missing) or (
            reserved is not None and total is not None and
            (reserved > total or (free is not None and reserved + free > total + 1)))
        if reserved_invalid:
            reserved = None
        gpus.append(GpuMemory(
            index=index,
            name=name,
            uuid=parts[2],
            driver_version=parts[3],
            total_mib=total, used_mib=used, free_mib=free, reserved_mib=reserved,
            reserved_invalid=reserved_invalid,
        ))
    if gpus and [gpu.index for gpu in gpus] != list(range(len(gpus))):
        errors.append("显卡编号缺失、重复或顺序异常，无法核对首卡读数")
    if not gpus and not errors:
        errors.append("nvidia-smi 没有返回 GPU 行")
    return gpus, errors


@dataclass(frozen=True)
class _CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


def _run_command(command: list[str], runner: Callable[..., Any], timeout: float) -> _CommandResult:
    try:
        completed = runner(command, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return _CommandResult(124, "", f"命令超时（{timeout:g} 秒）")
    except FileNotFoundError:
        return _CommandResult(127, "", f"找不到命令：{command[0]}")
    except Exception as exc:  # noqa: BLE001
        return _CommandResult(1, "", f"{type(exc).__name__}: {exc}")
    return _CommandResult(
        int(getattr(completed, "returncode", 1)),
        str(getattr(completed, "stdout", "") or ""),
        str(getattr(completed, "stderr", "") or ""),
    )


def query_nvidia_smi(
    nvidia_smi: str = "nvidia-smi",
    *,
    runner: Callable[..., Any] = subprocess.run,
    which: Callable[[str], str | None] = shutil.which,
    timeout: float = 10.0,
) -> tuple[list[GpuMemory], str | None]:
    """只读查询 NVIDIA GPU；不加载 CUDA/torch，不改变显存。"""
    if not nvidia_smi:
        return [], "已禁用 nvidia-smi 采样"
    resolved = which(nvidia_smi) if which is not None else nvidia_smi
    if not resolved:
        return [], f"未找到 nvidia-smi：{nvidia_smi}"
    command = [resolved, f"--query-gpu={NVIDIA_QUERY_FIELDS}",
               "--format=csv,noheader,nounits"]
    result = _run_command(command, runner, timeout)
    text = (result.stdout or "").strip()
    if result.returncode != 0:
        detail = (result.stderr or text or "无错误输出").strip().splitlines()
        return [], f"nvidia-smi 退出码 {result.returncode}：{detail[-1][:160] if detail else '无错误输出'}"
    gpus, errors = parse_nvidia_smi(text)
    if errors and not gpus:
        return [], "；".join(errors)[:240]
    if errors:
        # 后续由 sample 保留解析告警；读到的 GPU 仍可使用
        return gpus, "；".join(errors)[:240]
    return gpus, None


# ---------------------------------------------------------------------------
# Windows GPU 适配器 / 进程内存计数器
# ---------------------------------------------------------------------------
_ADAPTER_SCRIPT = (
    "$ErrorActionPreference='Stop'; "
    "$rows=Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory | "
    "ForEach-Object { [pscustomobject]@{Name=$_.Name; "
    "DedicatedUsage=$_.DedicatedUsage; SharedUsage=$_.SharedUsage} }; "
    "ConvertTo-Json -InputObject @($rows) -Compress"
)
_PROCESS_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue'; "
    "$rows=Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUProcessMemory | "
    "ForEach-Object { "
    "$m=[regex]::Match($_.Name,'^pid_(\\d+)_luid_(.+)$'); "
    "if(-not $m.Success){return}; "
    "$p=Get-Process -Id ([int]$m.Groups[1].Value) -ErrorAction SilentlyContinue; "
    "[pscustomobject]@{Pid=[int]$m.Groups[1].Value; Luid=$m.Groups[2].Value; "
    "ProcessName=if($p){[string]$p.ProcessName}else{''}; "
    "DedicatedUsage=$_.DedicatedUsage; SharedUsage=$_.SharedUsage} }; "
    "ConvertTo-Json -InputObject @($rows) -Compress"
)


def _powershell_command(script: str) -> list[str]:
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]


def _parse_counter_json(text: str) -> list[dict[str, Any]]:
    text = text.lstrip("\ufeff").strip()
    if not text:
        return []
    data = json.loads(text)
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list) and all(isinstance(row, dict) for row in data):
        return data
    raise ValueError("计数器输出不是对象或数组")


def _counter_bytes(row: dict, key: str) -> int:
    # 丢弃坏行会让另一块卡误成为唯一匹配。整组计数器无效时保留独立来源。
    value = row.get(key)
    if type(value) is not int or not 0 <= value < (1 << 63):
        raise ValueError(f"{key} 缺失或不是有效的非负字节数")
    return value


def parse_adapter_counters(text: str) -> list[AdapterMemory]:
    adapters: list[AdapterMemory] = []
    for row in _parse_counter_json(text):
        name = row.get("Name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("适配器名称缺失")
        adapters.append(AdapterMemory(
            name=name,
            dedicated_bytes=_counter_bytes(row, "DedicatedUsage"),
            shared_bytes=_counter_bytes(row, "SharedUsage"),
        ))
    return adapters


def parse_gpu_processes(text: str) -> list[dict[str, Any]]:
    processes: list[dict[str, Any]] = []
    for row in _parse_counter_json(text):
        try:
            pid = int(row.get("Pid"))
        except (TypeError, ValueError):
            continue
        luids = str(row.get("Luid") or "")
        luids = _normalize_luid(luids)
        dedicated = _counter_bytes(row, "DedicatedUsage")
        shared = _counter_bytes(row, "SharedUsage")
        processes.append({
            "pid": pid,
            "luid": luids,
            "process": str(row.get("ProcessName") or ""),
            "dedicated_bytes": dedicated,
            "shared_bytes": shared,
        })
    return processes


def query_windows_adapters(
    *,
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 10.0,
) -> tuple[list[AdapterMemory], str | None]:
    result = _run_command(_powershell_command(_ADAPTER_SCRIPT), runner, timeout)
    text = (result.stdout or "").strip()
    if result.returncode != 0:
        detail = (result.stderr or text or "无错误输出").strip().splitlines()
        return [], f"GPU 适配器计数器失败（退出码 {result.returncode}）：{detail[-1][:160] if detail else '无错误输出'}"
    try:
        adapters = parse_adapter_counters(text)
    except Exception as exc:  # noqa: BLE001
        return [], f"GPU 适配器计数器解析失败：{type(exc).__name__}: {exc}"
    if not adapters:
        return [], "GPU 适配器计数器没有返回数据"
    return adapters, None


def query_windows_gpu_processes(
    *,
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 12.0,
) -> tuple[list[dict[str, Any]], str | None]:
    result = _run_command(_powershell_command(_PROCESS_SCRIPT), runner, timeout)
    text = (result.stdout or "").strip()
    if result.returncode != 0:
        detail = (result.stderr or text or "无错误输出").strip().splitlines()
        return [], f"GPU 进程计数器失败（退出码 {result.returncode}）：{detail[-1][:160] if detail else '无错误输出'}"
    try:
        rows = parse_gpu_processes(text)
    except Exception as exc:  # noqa: BLE001
        return [], f"GPU 进程计数器解析失败：{type(exc).__name__}: {exc}"
    if not rows:
        return [], "GPU 进程计数器没有返回数据"
    return rows, None


def adapter_luid(name: str) -> str:
    """从 `luid_0x00000000_0x00018EE0_phys_0` 取出 `0x00018EE0` 形式。"""
    return _normalize_luid(name)


def _normalize_luid(text: Any) -> str:
    value = str(text or "").strip()
    if value.startswith("luid_"):
        value = value[5:]
    if "_0x" in value:
        part = value.split("_0x", 1)[1].split("_", 1)[0]
        return "0x" + part[-8:].zfill(8).upper()
    if value.startswith("0x"):
        return "0x" + value[2:].zfill(8).upper()
    return ("0x" + value.zfill(8).upper()) if value else ""


def match_nvidia_adapter(
    gpu: GpuMemory, adapters: list[AdapterMemory],
) -> tuple[AdapterMemory | None, str]:
    """把 NVIDIA GPU 与 Windows 适配器计数器保守对应。

    只用“适配器专用用量与 nvidia-smi 已用量最接近且差值在容差内”做匹配；
    多卡/差值过大/并列时返回 None，宁可写未知也不张冠李戴。
    """
    if gpu.used_mib is None:
        return None, "nvidia-smi 未给出已用量，无法对应 Windows 适配器"
    target = int(round(gpu.used_mib * MIB))
    if not adapters:
        return None, "没有 Windows GPU 适配器计数器数据"
    tolerance = max(64 * MIB, int(target * 0.20))
    ranked = sorted(
        ((abs(adapter.dedicated_bytes - target), adapter) for adapter in adapters),
        key=lambda item: item[0],
    )
    best_diff, best = ranked[0]
    if best_diff > tolerance:
        return None, (f"最接近的适配器差 {format_bytes(best_diff)}（容差 "
                      f"{format_bytes(tolerance)}），不对应")
    within = [adapter for diff, adapter in ranked if diff <= tolerance]
    if len(within) != 1:
        return None, ("有多个适配器都落在容差内，无法唯一对应；"
                      "不猜共享显存来源")
    return best, (f"适配器 {best.name}：专用 {format_bytes(best.dedicated_bytes)}，"
                  f"nvidia-smi 已用 {format_bytes(target)}，差 {format_bytes(best_diff)}")


def summarize_processes(
    rows: list[dict[str, Any]], *, luid: str, adapter: AdapterMemory | None,
    nvidia_used_bytes: int | None,
) -> dict[str, Any]:
    """诊断用：按 LUID 汇总进程级 GPU 内存，检查是否能支持归属结论。"""
    matching = [row for row in rows if row.get("luid") == luid]
    sum_dedicated = sum(int(row.get("dedicated_bytes") or 0) for row in matching)
    sum_shared = sum(int(row.get("shared_bytes") or 0) for row in matching)
    top = sorted(matching, key=lambda row: (
        int(row.get("dedicated_bytes") or 0) + int(row.get("shared_bytes") or 0)),
        reverse=True)[:8]
    reliable = False
    reasons: list[str] = []
    if adapter is not None:
        shared_diff = abs(sum_shared - adapter.shared_bytes)
        shared_tolerance = max(16 * MIB, int(adapter.shared_bytes * 0.25))
        if shared_diff <= shared_tolerance:
            reasons.append("进程级共享显存汇总与适配器共享用量接近")
        else:
            reasons.append(f"进程级共享显存汇总与适配器相差 {format_bytes(shared_diff)}")
        dedicated_diff = abs(sum_dedicated - adapter.dedicated_bytes)
        dedicated_tolerance = max(32 * MIB, int(adapter.dedicated_bytes * 0.20))
        if dedicated_diff <= dedicated_tolerance:
            reasons.append("进程级专用显存汇总与适配器接近")
        else:
            reasons.append(f"进程级专用显存汇总与适配器相差 {format_bytes(dedicated_diff)}")
        # 只有进程级专用用量与整机能对上时才可用于归属；共享接近不代表归属成立。
        reliable = dedicated_diff <= dedicated_tolerance
    else:
        reasons.append("未匹配到 NVIDIA 适配器，无法判断进程级计数器归属")
    if nvidia_used_bytes is not None and adapter is not None:
        diff = abs(adapter.dedicated_bytes - nvidia_used_bytes)
        reasons.append(f"适配器专用用量与 nvidia-smi 已用量相差 {format_bytes(diff)}")
    return {
        "luid": luid,
        "adapter": adapter.__dict__ if adapter is not None else None,
        "process_rows": len(matching),
        "sum_dedicated_bytes": sum_dedicated,
        "sum_shared_bytes": sum_shared,
        "top": top,
        "ownership_reliable": reliable,
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# 采样器
# ---------------------------------------------------------------------------
class ResourceSampler:
    """只读采样器；所有外部命令可注入，测试不依赖本机 GPU。

    归属说明：快照中的读数均为整机读数，`owner` 恒为“未知”。`include_processes`
    额外返回进程级计数器；只有 `ownership_reliable=True` 时才可作为归属线索，
    当前 Windows 专用显存汇总常与整机不一致，不能用它宣称“本任务占用/已回收”。
    """

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        nvidia_smi: str | None = "nvidia-smi",
        runner: Callable[..., Any] = subprocess.run,
        which: Callable[[str], str | None] | None = shutil.which,
        timeout: float = 10.0,
        memory_reader: Callable[[], SystemMemory] | None = None,
        now: Callable[[], datetime] | None = None,
        clock: Callable[[], float] = time.monotonic,
        windows_counters: bool | None = None,
    ) -> None:
        self.platform_name = sys.platform if platform_name is None else platform_name
        self.nvidia_smi = nvidia_smi
        self.runner = runner
        self.which = which
        self.timeout = timeout
        self.memory_reader = memory_reader
        self.now = now or (lambda: datetime.now().astimezone())
        self.clock = clock
        self.windows_counters = (
            self.platform_name == "win32" if windows_counters is None
            else bool(windows_counters)
        )

    def _captured_at(self) -> str:
        return self.now().strftime("%Y-%m-%d %H:%M:%S")

    def sample(self, *, include_processes: bool = False) -> ResourceSample:
        started = self.clock()
        deadline = started + max(0.05, float(self.timeout))
        stamp = self._captured_at()
        sources: list[SourceStatus] = []
        raw: dict[str, Any] = {"captured_at": stamp}
        notes: list[str] = []

        # 1) 系统可用内存（整机）
        memory = (self.memory_reader() if self.memory_reader is not None
                  else read_system_memory(self.platform_name))
        if memory.available_bytes is not None:
            note_bits = ["整机可用物理内存"]
            if memory.total_bytes:
                note_bits.insert(0, f"总量 {format_bytes(memory.total_bytes)}")
            system_reading = ResourceReading(
                value=memory.available_bytes, sampled_at=stamp,
                source=memory.source, owner=Owner.UNKNOWN,
                measure=Measure.AVAILABLE, note="；".join(note_bits))
            sources.append(SourceStatus("系统可用内存", True, memory.source))
        else:
            system_reading = ResourceReading(
                value=None, sampled_at="", source=memory.source,
                owner=Owner.UNKNOWN, measure=Measure.AVAILABLE,
                note=f"采样失败：{(memory.error or '不可用')[:160]}")
            sources.append(SourceStatus("系统可用内存", False,
                                        memory.error or "不可用"))
        raw["system_memory"] = {
            "available_bytes": memory.available_bytes,
            "total_bytes": memory.total_bytes,
            "source": memory.source,
            "error": memory.error,
        }

        # 2) NVIDIA 专用显存（nvidia-smi，只读）
        nvidia_timeout = max(0.05, deadline - self.clock())
        gpus, gpu_error = query_nvidia_smi(
            self.nvidia_smi or "", runner=self.runner, which=self.which or (lambda _: None),
            timeout=nvidia_timeout)
        raw["gpus"] = [gpu.__dict__ for gpu in gpus]
        raw["nvidia_smi_error"] = gpu_error
        gpu = gpus[0] if gpus and gpus[0].index == 0 else None
        if gpu is not None and gpu.used_mib is not None:
            gpu_bits = [gpu.name]
            if gpu.total_mib:
                gpu_bits.append(f"总量 {format_bytes(int(round(gpu.total_mib * MIB)))}")
            if gpu.free_mib is not None:
                gpu_bits.append(f"空闲 {format_bytes(int(round(gpu.free_mib * MIB)))}")
            if gpu.reserved_invalid:
                gpu_bits.append("保留量无法核对")
            elif gpu.reserved_mib is not None:
                gpu_bits.append(f"保留 {format_bytes(int(round(gpu.reserved_mib * MIB)))}")
            gpu_bits.append("整机读数")
            if gpu_error:
                gpu_bits.append("部分读数无法核对，暂不判断是否达标")
            if len(gpus) > 1:
                gpu_bits.append(f"仅显示第 1 块（共 {len(gpus)} 块）")
            dedicated_reading = ResourceReading(
                value=int(round(gpu.used_mib * MIB)), sampled_at=stamp,
                source="nvidia-smi", owner=Owner.UNKNOWN, measure=Measure.USED,
                note="；".join(gpu_bits))
            sources.append(SourceStatus(
                "专用显存", not gpu_error and not gpu.reserved_invalid,
                f"nvidia-smi：{gpu.name} 已用 {gpu.used_mib:.0f} MiB"
                + ("；保留量无法核对" if gpu.reserved_invalid else "")
                + (f"；{gpu_error}" if gpu_error else "")))
        else:
            detail = (f"{gpu.name} 未返回 memory.used" if gpu else gpu_error or "没有 GPU 数据")
            dedicated_reading = ResourceReading(
                value=None, sampled_at="", source="nvidia-smi",
                owner=Owner.UNKNOWN, measure=Measure.USED,
                note=f"采样失败：{detail[:160]}")
            sources.append(SourceStatus("专用显存", False, detail[:200]))

        # 3) Windows 适配器计数器 + 共享显存（仅 win32）
        adapters: list[AdapterMemory] = []
        adapter_error: str | None = None
        if self.windows_counters:
            remaining = deadline - self.clock()
            if remaining <= 0.01:
                adapter_error = (f"采样总超时（{self.timeout:g} 秒），"
                                 "未再查询 GPU 适配器计数器")
            else:
                adapters, adapter_error = query_windows_adapters(
                    runner=self.runner, timeout=max(0.05, remaining))
        else:
            adapter_error = "非 Windows 环境，未读取 Windows GPU 适配器计数器"
        raw["adapters"] = [adapter.__dict__ for adapter in adapters]
        raw["adapter_error"] = adapter_error
        matched_adapter: AdapterMemory | None = None
        match_detail = ""
        if gpu is not None:
            matched_adapter, match_detail = match_nvidia_adapter(gpu, adapters)
        else:
            match_detail = "没有 NVIDIA GPU 数据，无法对应适配器"
        raw["adapter_match"] = {
            "matched": matched_adapter.__dict__ if matched_adapter else None,
            "detail": match_detail,
        }

        if matched_adapter is not None:
            shared_reading = ResourceReading(
                value=matched_adapter.shared_bytes, sampled_at=stamp,
                source="Windows GPU Adapter Memory", owner=Owner.UNKNOWN,
                measure=Measure.USED,
                note=("整机该适配器共享显存用量；"
                      f"{adapter_luid(matched_adapter.name)}"))
            sources.append(SourceStatus("共享显存", True, match_detail))
        else:
            shared_reading = ResourceReading(
                value=None, sampled_at="",
                source="Windows GPU Adapter Memory", owner=Owner.UNKNOWN,
                measure=Measure.USED,
                note=f"采样失败：{(adapter_error or match_detail)[:160]}")
            sources.append(SourceStatus("共享显存", False,
                                        adapter_error or match_detail or "不可用"))

        notes.append("系统可用内存、专用显存、共享显存均为整机读数；"
                     "本任务尚未据此获得归属证据，归属标“未知”。")
        notes.append("未测峰值；仅记录本次采样时刻的值，不计算节省比例，"
                     "不把单次采样当作释放证据。")

        # 4) 可选进程级诊断（不改变读数与归属）
        process_error: str | None = None
        if include_processes:
            if self.windows_counters:
                rows, process_error = query_windows_gpu_processes(
                    runner=self.runner, timeout=self.timeout + 2.0)
            else:
                rows, process_error = [], "非 Windows 环境，未读取进程级 GPU 计数器"
            raw["gpu_processes"] = rows[:80]
            raw["gpu_process_error"] = process_error
            if rows and matched_adapter is not None:
                summary = summarize_processes(
                    rows, luid=adapter_luid(matched_adapter.name),
                    adapter=matched_adapter,
                    nvidia_used_bytes=(int(round(gpu.used_mib * MIB))
                                       if gpu and gpu.used_mib is not None else None))
                raw["process_summary"] = summary
                if not summary["ownership_reliable"]:
                    notes.append("进程级专用显存汇总与整机读数不一致，"
                                 "不能据此把整机占用归给某一进程或本任务。")
                else:
                    notes.append("进程级专用显存汇总与整机接近，仍只作诊断；"
                                 "本采样未启动任务，不据此宣称回收。")
            elif process_error:
                notes.append(f"进程级 GPU 计数器不可用：{process_error[:160]}")
        elif self.windows_counters:
            raw["gpu_processes"] = []
            raw["gpu_process_error"] = "未请求进程级诊断"

        snapshot = ResourceSnapshot(
            system_available=system_reading,
            dedicated_vram=dedicated_reading,
            shared_vram=shared_reading,
        )
        environment = {
            "platform": self.platform_name,
            "python": sys.version.split()[0],
            "gpu": gpu.name if gpu else "",
            "driver": gpu.driver_version if gpu else "",
            "gpu_count": len(gpus),
            "nvidia_smi": self.nvidia_smi if self.nvidia_smi else "",
            "sampler": "desk.resourcesample.ResourceSampler",
        }
        duration_ms = max(0.0, (self.clock() - started) * 1000.0)
        return ResourceSample(
            snapshot=snapshot, captured_at=stamp, sources=sources,
            environment=environment, raw=raw, notes=notes,
            duration_ms=duration_ms,
        )


def sample_resources(**kwargs: Any) -> ResourceSample:
    """便捷入口：`sample_resources()` 默认只读采样一次。"""
    include_processes = bool(kwargs.pop("include_processes", False))
    return ResourceSampler(**kwargs).sample(include_processes=include_processes)
