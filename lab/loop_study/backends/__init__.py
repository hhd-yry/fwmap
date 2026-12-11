# -*- coding: utf-8 -*-
"""后端工厂：按条件加载 Qwen / Ouro / Fake 后端，并给出可用性探测。

条件（manifest["conditions"]）::

    {"name": "B",  "kind": "qwen", "use_adapter": true}
    {"name": "B+", "kind": "qwen", "use_adapter": true, "review": true}
    {"name": "O2", "kind": "ouro", "depth": 2}
    {"name": "O4", "kind": "ouro", "depth": 4}

run.py 通过 ``load_backend(condition, manifest, backend_override)`` 取会话；
``backend_override == "fake"`` 时任意条件都使用确定性 FakeBackend（自测用）。
Ouro 未就绪不会阻塞 Qwen 条件：``probe_all`` 返回逐条件状态，run.py 把阻塞条件
写入 run-status.json 的 blocked_conditions，不伪造失败记录。
"""
from __future__ import annotations

from .. import ensure_repo_on_path
from .base import BackendSession, BackendUnavailable, FakeBackend
from . import ouro, qwen


def _norm_path(p: str) -> str:
    import os
    return os.path.normcase(os.path.normpath(str(p))).replace("/", "\\")


def probe(condition: dict, manifest: dict) -> dict:
    kind = condition.get("kind")
    if kind == "qwen":
        return qwen.probe(condition, manifest)
    if kind == "ouro":
        return ouro.probe(condition, manifest)
    if kind == "fake":
        return {"kind": "fake", "available": True, "stage": "probe",
                "reason": "确定性假后端（自测）"}
    return {"kind": str(kind), "available": False, "stage": "probe",
            "reason": f"未知后端类型：{kind}"}


def probe_all(manifest: dict) -> dict:
    out = {}
    for cond in manifest.get("conditions") or []:
        try:
            out[cond["name"]] = probe(cond, manifest)
        except Exception as exc:                             # noqa: BLE001
            out[cond.get("name") or "?"] = {
                "kind": cond.get("kind"), "available": False,
                "stage": "probe", "reason": f"{type(exc).__name__}: {exc}"}
    return out


def load_backend(condition: dict, manifest: dict, *,
                 backend_override: str | None = None,
                 seed: int = 0) -> BackendSession:
    if backend_override == "fake":
        return FakeBackend(condition, manifest, seed=seed)
    kind = condition.get("kind")
    if kind == "qwen":
        return qwen.QwenBackend(condition, manifest, seed=seed)
    if kind == "ouro":
        return ouro.OuroBackend(condition, manifest, seed=seed)
    raise BackendUnavailable(str(kind), f"未知后端类型：{kind}",
                             stage="backend",
                             condition=condition.get("name"))


def vram_snapshot() -> dict:
    """nvidia-smi 采样（结束后记录；失败不抛）。"""
    import subprocess
    out = {"nvidia_smi": None, "error": None}
    try:
        r = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.used,memory.total",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=20)
        if r.returncode == 0:
            rows = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            parsed = []
            for row in rows:
                parts = [x.strip() for x in row.split(",")]
                if len(parts) >= 3:
                    parsed.append({"name": parts[0],
                                   "used_mib": _to_float(parts[1]),
                                   "total_mib": _to_float(parts[2])})
                else:
                    parsed.append({"raw": row})
            out["nvidia_smi"] = parsed
        else:
            out["error"] = (r.stderr or "").strip()[:300]
    except Exception as exc:                                 # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def _to_float(text):
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


__all__ = [
    "BackendSession", "BackendUnavailable", "FakeBackend",
    "probe", "probe_all", "load_backend", "vram_snapshot", "_norm_path",
]
