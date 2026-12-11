# -*- coding: utf-8 -*-
"""Ouro 后端（接口占位，等待 C:\\deepseek\\work\\r6\\ouro\\BACKEND.md 交付后集成）。

任务书第 3 页要求：Ouro-2.6B 非 Thinking 版本，独立环境（transformers 4.54.1 起点），
本地快照离线加载，``total_ut_steps`` 固定 2/4、``early_exit_threshold=1.0``，记录
实际进入共享块的次数（prefill / 逐 token decode 分开），返回原文/token/耗时/实际深度/
错误阶段。ouro-runtime 尚未交付 BACKEND.md 与本机适配器，因此本模块：

- ``probe()``：只查 BACKEND.md、可选集成层 ``backends/ouro_impl.py`` 是否存在，
  未就绪时返回 ``available=False`` 与明确原因，**不阻塞 Qwen/回放/评分/对照页**；
- ``OuroBackend``：当 BACKEND.md 交付后，由集成层实现
  ``load_session(condition, manifest) -> object``，其 ``generate(messages)`` 返回统一字典；
  run.py/score.py 无需改动即可接入 O2/O4。

集成契约（ouro_impl.py 必须提供）::

    def load_session(condition: dict, manifest: dict):  # -> object
        ...
    # 返回对象需有：
    #   generate(messages) -> {"raw","latency_s","prompt_tokens","new_tokens",
    #                          "requested_depth","actual_depth","error_stage"}
    #   identity() -> dict
    #   close()
    #   vram_peak() -> dict | None（可选）

``depth`` 只作为请求参数（2/4）；实际深度以 hook 计数结果为准，禁止用层数/生成长度/
请求次数冒充循环步。
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from .. import (LoopStudyError, OURO_ADAPTER_DEFAULT, OURO_BACKEND_MD,
                OURO_REVISION_DEFAULT, OURO_SNAPSHOT_DEFAULT,
                OURO_TEMPLATE_DEFAULT, file_meta, pkg_version)
from .base import BackendSession, BackendUnavailable

IMPL_PATH = Path(__file__).resolve().parent / "ouro_impl.py"


def backend_md_path(manifest: dict | None = None) -> Path:
    md = ((manifest or {}).get("models") or {}).get("ouro", {}).get("backend_md")
    return Path(md) if md else OURO_BACKEND_MD


def model_ref(condition: dict, manifest: dict) -> dict:
    """从 condition / manifest.models.ouro 里取冻结的模型身份（路径+revision+期望 SHA）。"""
    ouro = ((manifest or {}).get("models") or {}).get("ouro") or {}
    return {
        "snapshot": str(condition.get("snapshot") or ouro.get("snapshot")
                        or OURO_SNAPSHOT_DEFAULT),
        "revision": condition.get("revision") or ouro.get("revision")
                    or OURO_REVISION_DEFAULT,
        "adapter": str(condition.get("adapter") or ouro.get("adapter")
                       or OURO_ADAPTER_DEFAULT),
        "adapter_weight_sha256_expected":
            condition.get("adapter_weight_sha256_expected")
            or ouro.get("adapter_weight_sha256_expected"),
        "snapshot_config_sha256_expected":
            condition.get("snapshot_config_sha256_expected")
            or ouro.get("snapshot_config_sha256_expected"),
        "template": str(condition.get("template") or ouro.get("template")
                        or OURO_TEMPLATE_DEFAULT),
        "template_sha256": (condition.get("template_sha256")
                            or ouro.get("template_sha256")),
        "require_adapter": bool(condition.get("require_adapter", True)),
        "depth": condition.get("depth"),
        "precision": condition.get("precision") or ouro.get("precision")
                     or "fp16",
        "early_exit_threshold": 1.0,
    }


OURO_ENV_PYTHONPATH = (r"C:\deepseek\fwmap-loop-r6\env\libs-ouro;"
                        r"C:\deepseek\libs-train;"
                        r"C:\deepseek\libs-bnb")
OURO_ENV_REPORT = r"C:\deepseek\fwmap-loop-r6\reports\env-ouro.json"
OURO_ENV_EXPECTED = {"transformers": "4.56.2", "tokenizers": "0.22.2"}


def env_status() -> dict:
    """不 import 重型库，只查 Python 环境是否装好（真正加载在 load() 里）。

    实测结论（ouro-runtime：reports/env-ouro.json）：固定 revision 的
    modeling_ouro.py 在 transformers 4.54.1/4.55.0 会因 UniversalTransformerCache
    与 Cache property 冲突失败，5.10.2 也不兼容；**实测可用组合是 transformers
    4.56.2 + tokenizers 0.22.2**（模型卡“<4.56”与代码矛盾，以实测为准）。
    """
    found = {name: importlib.util.find_spec(name) is not None
             for name in ("torch", "transformers", "peft", "safetensors",
                          "tokenizers")}
    return {
        "python": None,
        "packages": {name: pkg_version(name) for name in
                     ("torch", "transformers", "peft", "safetensors",
                      "tokenizers")},
        "importable": found,
        "expected": dict(OURO_ENV_EXPECTED),
        "env_report": OURO_ENV_REPORT,
        "pythonpath_expected": OURO_ENV_PYTHONPATH,
        "hint": ("Ouro 实测可用组合：transformers 4.56.2 + tokenizers 0.22.2"
                 "（见 reports/env-ouro.json；模型卡 <4.56 与代码矛盾，以实测为准）。"
                 "Ouro 条件必须在子进程里以 PYTHONPATH=" + OURO_ENV_PYTHONPATH +
                 " 运行；run.py 不修改/覆盖 PYTHONPATH，也不重排 sys.path 中"
                 "已注入的库路径。"),
    }


def probe(condition: dict, manifest: dict) -> dict:
    """运行前探测 Ouro 产物是否就绪（冻结阶段只记录，不因未就绪而失败）。

    就绪条件：
    - 集成层 ``backends/ouro_impl.py`` 存在（BACKEND.md 可稍后交付）；
    - 本地快照目录存在（revision 已在 manifest 记录 SHA/提交号）；
    - 若 require_adapter（默认是），适配器目录存在；
    - ouro_template.py 存在；
    - Python 环境可 import torch/transformers（不一定在这里 import，真加载时再报阶段）。
    任何一项不满足 -> available=False，reason 写清缺什么；run.py 把该条件写入
    blocked_conditions，不生成伪失败记录。
    """
    ref = model_ref(condition, manifest)
    md = backend_md_path(manifest)
    out = {"kind": "ouro", "available": False, "stage": "probe",
           "reason": "", "condition": condition.get("name"),
           "requested_depth": ref["depth"],
           "snapshot": ref["snapshot"], "revision": ref["revision"],
           "adapter": ref["adapter"], "template": ref["template"],
           "snapshot_exists": Path(ref["snapshot"]).is_dir(),
           "adapter_exists": Path(ref["adapter"]).is_dir(),
           "template_exists": Path(ref["template"]).is_file(),
           "backend_md": str(md), "backend_md_exists": md.is_file(),
           "backend_md_meta": file_meta(md),
           "impl": str(IMPL_PATH), "impl_exists": IMPL_PATH.is_file(),
           "env": env_status(),
           "expected": {
               "adapter_weight_sha256": ref[
                   "adapter_weight_sha256_expected"],
               "snapshot_config_sha256": ref[
                   "snapshot_config_sha256_expected"]},
           "require_adapter": ref["require_adapter"],
           "early_exit_threshold": ref["early_exit_threshold"],
           "depth_values": [2, 4]}
    problems, missing = [], []
    if not IMPL_PATH.is_file():
        problems.append(f"集成层 {IMPL_PATH.name} 尚未实现")
    if not Path(ref["template"]).is_file():
        problems.append(f"ouro_template.py 不存在：{ref['template']}")
    if not Path(ref["snapshot"]).is_dir():
        missing.append(f"快照目录未就绪：{ref['snapshot']}")
    if ref["require_adapter"] and not Path(ref["adapter"]).is_dir():
        missing.append(f"适配器目录未就绪：{ref['adapter']}")
    env = out["env"]
    if not env["importable"].get("torch"):
        problems.append("当前环境无法 import torch")
    if not env["importable"].get("transformers"):
        problems.append("当前环境无法 import transformers（Ouro 需实测组合 transformers 4.56.2 + tokenizers 0.22.2；见 reports/env-ouro.json）")
    if problems or missing:
        out["reason"] = "；".join(problems + missing)
        if missing:
            out["stage"] = "artifacts"
        return out
    out["available"] = True
    out["reason"] = ("产物与环境探测就绪；真正加载在 load() 中校验 revision/模板/"
                     "适配器 SHA，失败阶段写 import_env/snapshot/load_base/"
                     "load_adapter/template/generate")
    return out


def _load_impl():
    if not IMPL_PATH.is_file():
        raise LoopStudyError(f"集成层不存在：{IMPL_PATH}", stage="ouro-impl",
                             paths=[IMPL_PATH])
    # ouro_impl.py 使用包内相对导入（from .. import ...），必须作为
    # lab.loop_study.backends.ouro_impl 导入；按文件路径 exec 会触发
    # "attempted relative import with no known parent package"。
    try:
        import importlib as _il
        return _il.import_module("lab.loop_study.backends.ouro_impl")
    except Exception:  # noqa: BLE001  回退到文件加载（兼容无包上下文调用）
        pass
    spec = importlib.util.spec_from_file_location(
        "_loop_study_ouro_impl", str(IMPL_PATH))
    if spec is None or spec.loader is None:
        raise LoopStudyError(f"无法加载集成层：{IMPL_PATH}", stage="ouro-impl",
                             paths=[IMPL_PATH])
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:                                 # noqa: BLE001
        raise LoopStudyError(
            f"集成层加载失败：{IMPL_PATH}（{type(exc).__name__}: {exc}）",
            stage="ouro-impl", paths=[IMPL_PATH]) from exc
    return mod


class OuroBackend(BackendSession):
    kind = "ouro"
    supports_depth = True

    def __init__(self, condition, manifest, *, seed=0):
        super().__init__(condition, manifest, seed=seed)
        self.impl_session = None
        self._md = backend_md_path(manifest)
        self.ref = model_ref(condition, manifest)

    def load(self) -> dict:
        status = probe(self.condition, self.manifest)
        if not status["available"]:
            raise BackendUnavailable(
                "ouro", status["reason"],
                stage=status.get("stage", "backend"),
                condition=self.condition.get("name"),
                paths=[status["snapshot"], status["adapter"],
                       status["template"], status.get("backend_md")])
        impl = _load_impl()
        if not hasattr(impl, "load_session"):
            raise BackendUnavailable(
                "ouro",
                f"{IMPL_PATH.name} 缺少 load_session(condition, manifest)；"
                "接口见 lab/loop_study/backends/ouro.py 文档",
                stage="backend", condition=self.condition.get("name"),
                paths=[IMPL_PATH])
        try:
            self.impl_session = impl.load_session(dict(self.condition),
                                                  self.manifest)
        except BackendUnavailable:
            raise
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"load_session 失败：{type(exc).__name__}: {exc}",
                stage="load", condition=self.condition.get("name"),
                paths=[IMPL_PATH]) from exc
        self._loaded = True
        ident = {}
        try:
            if hasattr(self.impl_session, "identity"):
                ident = dict(self.impl_session.identity() or {})
        except Exception as exc:                             # noqa: BLE001
            ident = {"identity_error": f"{type(exc).__name__}: {exc}"}
        self._identity = {
            "kind": "ouro", "condition": self.condition.get("name"),
            "model": ident.get("model") or self.ref["snapshot"],
            "revision": ident.get("revision") or self.ref["revision"],
            "weights": ident.get("weights"),
            "weight_sha256": ident.get("weight_sha256"),
            "snapshot_config_sha256": ident.get("snapshot_config_sha256"),
            "snapshot_config_sha256_expected":
                self.ref["snapshot_config_sha256_expected"],
            "revision_checked": ident.get("revision_checked"),
            "download_meta": ident.get("download_meta"),
            "adapter": ident.get("adapter") or (
                self.ref["adapter"] if self.ref["require_adapter"] else None),
            "adapter_weight_sha256": ident.get("adapter_weight_sha256"),
            "adapter_weight_sha256_expected":
                self.ref["adapter_weight_sha256_expected"],
            "requested_depth": self.condition.get("depth"),
            "actual_depth": ident.get("actual_depth"),
            "early_exit_threshold": self.ref["early_exit_threshold"],
            "precision": ident.get("precision") or self.ref["precision"],
            "template": ident.get("template") or self.ref["template"],
            "template_sha256": (ident.get("template_sha256")
                                or self.ref.get("template_sha256")),
            "template_fingerprint": ident.get("template_fingerprint"),
            "backend_md": str(self._md),
            "backend_md_sha256": file_meta(self._md).get("sha256"),
            "cache_policy": ident.get("cache_policy")
                            or {"name": "ouro-fresh-input-per-generate",
                                "method": "见 backends/ouro_impl.py"},
            "cache_stats": ident.get("cache_stats"),
            "cache_reset_verified": ident.get("cache_reset_verified"),
            "versions": ident.get("versions"),
            "note": ("Ouro 后端（requested_depth/actual_depth 由 run 记录；"
                     "actual_depth 来自共享块 forward 计数，不能拿层数/生成长度冒充）"),
            "impl_identity": ident,
        }
        return self._identity

    def generate(self, messages: list[dict], *, phase: str = "answer") -> dict:
        if not self._loaded or self.impl_session is None:
            raise BackendUnavailable("ouro", "后端尚未 load()", stage="backend",
                                     condition=self.condition.get("name"))
        try:
            out = self.impl_session.generate(messages)
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"生成失败：{type(exc).__name__}: {exc}",
                stage="generate", condition=self.condition.get("name")) from exc
        if not isinstance(out, dict) or "raw" not in out:
            raise BackendUnavailable(
                "ouro",
                "集成层 generate 返回不符合契约（应含 raw/latency_s/prompt_tokens/"
                "new_tokens/requested_depth/actual_depth/error_stage）",
                stage="backend", condition=self.condition.get("name"))
        out.setdefault("latency_s", 0.0)
        out.setdefault("prompt_tokens", 0)
        out.setdefault("new_tokens", 0)
        out.setdefault("requested_depth", self.condition.get("depth"))
        out.setdefault("actual_depth", None)
        out.setdefault("error_stage", None)
        # 逐事件深度回到运行记录：backend.identity() 在 session 结束时被 run.py 读取，
        # 这里同步最近一次 generate 的实测深度（select_candidate 会逐事件校验）。
        self._identity["actual_depth"] = out.get("actual_depth")
        self._identity["requested_depth"] = out.get("requested_depth")
        self._identity["depth_stats"] = out.get("depth_stats")
        self._identity["depth_verified"] = (
            (out.get("depth_stats") or {}).get("verified"))
        return out

    def identity(self) -> dict:
        if self._identity and self.impl_session is not None:
            try:
                impl_ident = self.impl_session.identity() or {}
                for key in ("cache_policy", "cache_stats",
                            "cache_reset_verified", "actual_depth",
                            "depth_verified", "last_depth_stats",
                            "snapshot_config_sha256", "revision_checked",
                            "download_meta", "adapter_weight_sha256",
                            "template_fingerprint"):
                    if key in impl_ident:
                        self._identity[key] = impl_ident[key]
            except Exception:                                # noqa: BLE001
                pass
        return super().identity()

    def reset_between_cases(self) -> dict:
        if self.impl_session is not None and hasattr(
                self.impl_session, "reset_between_cases"):
            return self.impl_session.reset_between_cases() or {}
        return {}

    def vram_peak(self) -> dict | None:
        try:
            if self.impl_session is not None and hasattr(self.impl_session,
                                                         "vram_peak"):
                return self.impl_session.vram_peak()
        except Exception:                                    # noqa: BLE001
            return None
        return None

    def close(self) -> None:
        try:
            if self.impl_session is not None and hasattr(self.impl_session,
                                                         "close"):
                self.impl_session.close()
        finally:
            self.impl_session = None
            self._loaded = False


def integration_status() -> dict:
    """给 README/回执用的当前集成状态。"""
    return {
        "backend_md": str(OURO_BACKEND_MD),
        "backend_md_exists": OURO_BACKEND_MD.is_file(),
        "impl": str(IMPL_PATH),
        "impl_exists": IMPL_PATH.is_file(),
        "template": str(OURO_TEMPLATE_DEFAULT),
        "template_exists": OURO_TEMPLATE_DEFAULT.is_file(),
        "snapshot_default": str(OURO_SNAPSHOT_DEFAULT),
        "snapshot_exists": OURO_SNAPSHOT_DEFAULT.is_dir(),
        "adapter_default": str(OURO_ADAPTER_DEFAULT),
        "adapter_exists": OURO_ADAPTER_DEFAULT.is_dir(),
        "env": env_status(),
        "contract": ("ouro_impl.load_session(condition, manifest) -> session，"
                     "session.generate(messages) -> 统一字典；"
                     "requested_depth=2/4，actual_depth 由 forward hook 实测；"
                     "冻结 manifest 只记录路径/revision/期望 SHA，运行前才校验产物。"),
    }


if __name__ == "__main__":
    print(json.dumps(integration_status(), ensure_ascii=False, indent=1))
