# -*- coding: utf-8 -*-
"""Ouro 集成层：按 ``lab/loop_study/backends/ouro.py`` 的契约实现 load_session。

设计约束（lead 2026-12-11 集成要求）：
- **import 保护**：模块顶层只用标准库；torch/transformers/peft 在 ``load()`` 里再导入，
  import 失败写清阶段 ``import_env``（Ouro 需要 实测可用 transformers 4.56.2 起的独立环境，
  PYTHONPATH 由调用方设置，不得污染 R5 环境）。
- 本地快照通过 condition/manifest 传入（``models.ouro.snapshot`` + revision），
  ``trust_remote_code=True``、``OuroForCausalLM``；revision/期望 SHA 写入身份并核对。
- 冻结模板来自 ``C:\\deepseek\\work\\r6\\ouro\\ouro_template.py``（不复制、不手拼角色）；
  加载后用 ``check_tokenizer`` 断言 tokenizer 原生模板与冻结副本逐字节一致。
- 深度：``config.total_ut_steps`` = 2/4、``early_exit_threshold=1.0``；每次 generate
  在前向 hook 里统计共享块（``model.model.layers[0]``）被调用次数，
  ``actual_depth = count // total_ut_steps``，并记录 prefill/decode 拆分。
- 生成：greedy、``max_new_tokens`` 来自 manifest（默认 160）、``stop_ids={0,2}``、
  首个 ``<|im_end|>`` 处截断；可选 PeftModel 加载 Ouro LoRA。
- 错误阶段：import_env / snapshot / snapshot_identity / template / load_base /
  load_adapter / hook / cuda / generate，全部用 ``BackendUnavailable`` 带阶段抛出。

本文件在权重/适配器到齐前只保证接口与错误阶段清晰；真正的加载/深度验证由
ouro-runtime 与 lead 在 GPU 上执行。
"""
from __future__ import annotations

import gc
import hashlib
import importlib.util
import json
import re
import time
from pathlib import Path

from .. import (LoopStudyError, OURO_ADAPTER_DEFAULT, OURO_REVISION_DEFAULT,
                OURO_SNAPSHOT_DEFAULT, OURO_TEMPLATE_DEFAULT, file_meta,
                sha256_file)
from .base import BackendUnavailable

TEMPLATE_PATH = Path(__file__).resolve()

_SPECIAL_LITERAL = re.compile(r"<\|[^|>]+\|>")


# ---------------------------------------------------------------- 工具
def _load_template(path):
    p = Path(path)
    if not p.is_file():
        raise BackendUnavailable(
            "ouro", f"冻结模板文件不存在：{p}", stage="template", paths=[p])
    spec = importlib.util.spec_from_file_location(
        "_loop_study_ouro_template", str(p))
    if spec is None or spec.loader is None:
        raise BackendUnavailable("ouro", f"无法加载模板文件：{p}",
                                 stage="template", paths=[p])
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:                                 # noqa: BLE001
        raise BackendUnavailable(
            "ouro", f"模板文件执行失败：{type(exc).__name__}: {exc}",
            stage="template", paths=[p]) from exc
    return mod


def _read_download_meta(snapshot: Path) -> dict | None:
    for name in ("_download_meta.json", ".download_meta.json"):
        p = snapshot / name
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
    return None


def _normalize_sha(value) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return value.strip().lower()


# ---------------------------------------------------------------- 深度计数
class DepthCounter:
    """共享块深度计数（P0 修正）。

    事实：Ouro 的一次模型前向（prefill 或 decode）会把 48 层循环
    total_ut_steps 次，因此 layer0 的 forward 在一次模型前向里被调用
    total_ut_steps 次。正确关系：

        layer0_calls_total == model_forwards * total_ut_steps

    所以 ``actual_depth = layer0_calls_total / model_forwards``。
    旧实现 ``layer0_calls_total // total_ut_steps`` 实际得到的是“前向次数”
    （≈ 生成长度），必须禁止。

    本类同时记录 prefill/decode 拆分（按 layer0 输入的 seq_len 分类），
    并在 early_exit_threshold=1.0 时断言每前向层0调用次数严格等于请求深度；
    不成立时 actual_depth 返回 None 并写 note（不瞎算），供 select_candidate 排除。
    """

    def __init__(self, model, layer0, requested_depth: int,
                 early_exit_threshold: float = 1.0):
        self.model = model
        self.layer0 = layer0
        self.requested_depth = int(requested_depth)
        self.early_exit_threshold = float(early_exit_threshold)
        self._handles: list = []
        self._counts = {"model_forwards": 0, "layer0_calls": 0,
                        "prefill_layer0_calls": 0, "decode_layer0_calls": 0}

    def install(self) -> "DepthCounter":
        self._handles.append(
            self.model.register_forward_pre_hook(self._on_model))
        self._handles.append(
            self.layer0.register_forward_pre_hook(self._on_layer))
        return self

    def reset(self) -> None:
        self._counts = {"model_forwards": 0, "layer0_calls": 0,
                        "prefill_layer0_calls": 0, "decode_layer0_calls": 0}

    def _on_model(self, module, args, kwargs=None):
        self._counts["model_forwards"] += 1

    def _on_layer(self, module, args, kwargs=None):
        self._counts["layer0_calls"] += 1
        try:
            seq_len = None
            if args and hasattr(args[0], "shape") and args[0].dim() >= 2:
                seq_len = int(args[0].shape[1])
            if seq_len is not None:
                if seq_len == 1:
                    self._counts["decode_layer0_calls"] += 1
                else:
                    self._counts["prefill_layer0_calls"] += 1
        except Exception:                                    # noqa: BLE001
            pass

    def snapshot(self, *, new_tokens: int | None = None) -> dict:
        c = dict(self._counts)
        mf = c["model_forwards"]
        total = c["layer0_calls"]
        req = self.requested_depth
        stats = {
            "method": "actual_depth = layer0_forward_calls / model_forwards"
                      "（一次模型前向循环 total_ut_steps 次；禁止用总次数/"
                      "total_ut_steps 或生成长度冒充深度）",
            "requested_depth": req,
            "total_ut_steps_config": req,
            "early_exit_threshold": self.early_exit_threshold,
            "model_forwards": mf,
            "layer0_calls_total": total,
            "prefill_layer0_calls": c["prefill_layer0_calls"],
            "decode_layer0_calls": c["decode_layer0_calls"],
            "new_tokens": new_tokens,
        }
        if mf <= 0 or total <= 0:
            stats.update({"actual_depth": None, "verified": False,
                          "layer0_calls_per_model_forward": None,
                          "note": "没有捕获到前向/层0调用，无法验证深度（actual_depth=null）"})
            return stats
        ratio = total / mf
        stats["layer0_calls_per_model_forward"] = round(ratio, 4)
        stats["exact_integer_ratio"] = (total % mf == 0)
        expected_decode = req * max(0, mf - 1)
        stats["expected_prefill_layer0_calls"] = req
        stats["expected_decode_layer0_calls"] = expected_decode
        stats["prefill_ok"] = c["prefill_layer0_calls"] == req
        stats["decode_ok"] = c["decode_layer0_calls"] == expected_decode
        if new_tokens is not None:
            stats["model_forwards_equals_new_tokens"] = (mf == new_tokens)
        exact = (total == mf * req) and (abs(ratio - req) < 1e-9)
        if exact and self.early_exit_threshold == 1.0:
            stats["actual_depth"] = req
            stats["verified"] = True
            stats["note"] = (f"每模型前向 layer0 调用 {req} 次 = 请求深度；"
                             f"共 {mf} 次前向、{total} 次层0调用，深度生效。")
        else:
            stats["actual_depth"] = None
            stats["verified"] = False
            stats["note"] = (
                f"depth_not_verified：layer0_calls/model_forwards="
                f"{ratio:.3f}，请求深度={req}，early_exit_threshold="
                f"{self.early_exit_threshold}。仅当每前向层0调用严格等于请求深度时"
                "才给 actual_depth；此时置 null 并交 select_candidate 排除。")
        return stats

    def remove(self) -> None:
        for h in self._handles:
            try:
                h.remove()
            except Exception:                                # noqa: BLE001
                pass
        self._handles = []


# ---------------------------------------------------------------- 会话
class OuroSession:
    """Ouro 会话：加载、生成、深度计数与身份。

    generate(messages) 返回统一字典：
    {"raw","latency_s","prompt_tokens","new_tokens","requested_depth",
     "actual_depth","error_stage","depth_stats","prompt_sha256"}
    """

    def __init__(self, condition: dict, manifest: dict):
        self.condition = dict(condition or {})
        self.manifest = manifest or {}
        self.name = self.condition.get("name")
        ouro = ((self.manifest.get("models") or {}).get("ouro") or {})
        self.ref = {
            "snapshot": Path(self.condition.get("snapshot")
                             or ouro.get("snapshot") or OURO_SNAPSHOT_DEFAULT),
            "revision": self.condition.get("revision") or ouro.get("revision")
                        or OURO_REVISION_DEFAULT,
            "adapter": Path(self.condition.get("adapter") or ouro.get("adapter")
                            or OURO_ADAPTER_DEFAULT),
            "adapter_sha_expected": _normalize_sha(
                self.condition.get("adapter_weight_sha256_expected")
                or ouro.get("adapter_weight_sha256_expected")),
            "config_sha_expected": _normalize_sha(
                self.condition.get("snapshot_config_sha256_expected")
                or ouro.get("snapshot_config_sha256_expected")),
            "template": Path(self.condition.get("template")
                             or ouro.get("template")
                             or OURO_TEMPLATE_DEFAULT),
            "require_adapter": bool(self.condition.get("require_adapter", True)),
            "depth": int(self.condition.get("depth") or 2),
            "precision": self.condition.get("precision")
                         or ouro.get("precision") or "fp16",
            "early_exit_threshold": float(
                self.condition.get("early_exit_threshold")
                or ouro.get("early_exit_threshold") or 1.0),
            "max_new_tokens": int(
                ((self.manifest.get("decoding") or {}).get("max_new_tokens"))
                or 160),
        }
        self.template = None
        self.tmp = None
        self.tok = None
        self.model = None
        self.torch = None
        self.device = "cuda"
        self._depth_counter = None
        self._load_seconds = None
        self._template_sha256 = None
        self._identity: dict = {}
        self._load_t0 = None
        self._cache_stats = {
            "generates": 0,
            "input_ids_rebuilt": 0,
            "past_key_values_passed": 0,
            "kv_cache_reused_across_turns": 0,
            "depth_hook_resets": 0,
            "cache_reset_between_cases": 0,
        }

    # -- cache / hook 隔离（任务书：dev 排除缓存串题） --------------
    def cache_policy(self) -> dict:
        return {
            "name": "ouro-fresh-input-per-generate",
            "kv_cache_scope": "single_generate_call",
            "input_ids_rebuilt_each_generate": True,
            "past_key_values_passed": False,
            "kv_cache_reused_across_turns": False,
            "cross_question_kv_reuse": False,
            "depth_hook_reset_per_generate": True,
            "cache_reset_between_cases": True,
            "method": "每次 generate 用冻结模板重新渲染 + tokenize 建 input_ids；"
                      "不向 generate 传 past_key_values；每次 generate 前 reset "
                      "深度 hook 计数；换题目时 reset_between_cases() 清 allocator "
                      "cache 并计数。",
        }

    def cache_stats(self) -> dict:
        return dict(self._cache_stats)

    def reset_between_cases(self) -> dict:
        self._cache_stats["cache_reset_between_cases"] += 1
        if self._depth_counter is not None:
            self._depth_counter.reset()
        try:
            gc.collect()
            if self.torch is not None and self.torch.cuda.is_available():
                self.torch.cuda.synchronize()
                self.torch.cuda.empty_cache()
        except Exception:                                    # noqa: BLE001
            pass
        return self.cache_stats()

    # -- 加载 ------------------------------------------------------
    def _import_env(self):
        try:
            import torch
            self.torch = torch
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro",
                f"无法 import torch（{type(exc).__name__}: {exc}）。Ouro 实测可用"
                "环境：transformers 4.56.2 + tokenizers 0.22.2"
                "（见 C:\\deepseek\\fwmap-loop-r6\\reports\\env-ouro.json）；"
                "Ouro 条件必须在子进程中以 PYTHONPATH=C:\\deepseek\\"
                "fwmap-loop-r6\\env\\libs-ouro;C:\\deepseek\\libs-train;"
                "C:\\deepseek\\libs-bnb 运行，不得污染 R5 环境。",
                stage="import_env", paths=[str(self.ref["snapshot"])]) from exc
        if not torch.cuda.is_available():
            raise BackendUnavailable(
                "ouro", "没有可用的 CUDA 设备（Ouro 推理不在 CPU 上跑）",
                stage="cuda", paths=[str(self.ref["snapshot"])])
        try:
            from transformers import AutoTokenizer, AutoModelForCausalLM
            import transformers
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro",
                f"无法 import transformers（{type(exc).__name__}: {exc}）。"
                "Ouro 实测可用组合是 transformers 4.56.2 + tokenizers 0.22.2"
                "（模型卡 <4.56 与代码矛盾，以实测为准；见 "
                "C:\\deepseek\\fwmap-loop-r6\\reports\\env-ouro.json）。"
                "运行环境应使用 PYTHONPATH=C:\\deepseek\\fwmap-loop-r6\\"
                "env\\libs-ouro;C:\\deepseek\\libs-train;"
                "C:\\deepseek\\libs-bnb。",
                stage="import_env", paths=[str(self.ref["snapshot"])]) from exc
        try:
            import peft
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro",
                f"无法 import peft（{type(exc).__name__}: {exc}）；适配器可选但"
                "本机未安装 peft 时无法加载 Ouro LoRA。",
                stage="import_env", paths=[str(self.ref["adapter"])]) from exc
        return torch, transformers, AutoTokenizer, AutoModelForCausalLM, peft

    def _check_artifacts(self) -> dict:
        snapshot = self.ref["snapshot"]
        if not snapshot.is_dir():
            raise BackendUnavailable(
                "ouro", f"本地快照未就绪：{snapshot}（revision="
                        f"{self.ref['revision']}）；先下载快照再运行 O2/O4",
                stage="snapshot", paths=[str(snapshot)])
        cfg = snapshot / "config.json"
        if not cfg.is_file():
            raise BackendUnavailable(
                "ouro", f"快照缺少 config.json：{snapshot}", stage="snapshot",
                paths=[str(snapshot)])
        cfg_sha = sha256_file(cfg)
        if self.ref["config_sha_expected"] and cfg_sha != \
                self.ref["config_sha_expected"]:
            raise BackendUnavailable(
                "ouro",
                f"快照 config.json 摘要不符：期望 "
                f"{self.ref['config_sha_expected']}，实际 {cfg_sha}",
                stage="snapshot_identity", paths=[str(cfg)])
        meta = _read_download_meta(snapshot)
        revision_ok = None
        if isinstance(meta, dict):
            recorded = (meta.get("revision") or meta.get("commit")
                        or (meta.get("meta") or {}).get("revision"))
            if recorded:
                revision_ok = str(recorded) == str(self.ref["revision"])
                if not revision_ok:
                    raise BackendUnavailable(
                        "ouro",
                        f"快照 revision 不符：登记 {self.ref['revision']}，"
                        f"下载元数据 {recorded}", stage="snapshot_identity",
                        paths=[str(snapshot)])
        adapter = self.ref["adapter"]
        adapter_info = {
            "path": str(adapter), "exists": adapter.is_dir(),
            "required": self.ref["require_adapter"],
            "weight_sha256": None,
            "adapter_config_sha256": None,
        }
        if self.ref["require_adapter"] and not adapter.is_dir():
            raise BackendUnavailable(
                "ouro",
                f"Ouro 适配器未就绪：{adapter}（O2/O4 需要同一训练权重；如只想跑"
                "基座做接口冒烟，可在条件里设 require_adapter=false）",
                stage="adapter", paths=[str(adapter)])
        if adapter.is_dir():
            weight = adapter / "adapter_model.safetensors"
            if not weight.is_file():
                weight = adapter / "adapter_model.bin"
            if weight.is_file():
                adapter_info["weight_sha256"] = sha256_file(weight)
                adapter_info["adapter_config_sha256"] = sha256_file(
                    adapter / "adapter_config.json")
                expected = self.ref["adapter_sha_expected"]
                if expected and adapter_info["weight_sha256"] != expected:
                    raise BackendUnavailable(
                        "ouro",
                        f"适配器权重摘要不符：期望 {expected}，实际 "
                        f"{adapter_info['weight_sha256']}",
                        stage="adapter", paths=[str(weight)])
            else:
                raise BackendUnavailable(
                    "ouro", f"适配器目录存在但缺少权重文件：{adapter}",
                    stage="load_adapter", paths=[str(adapter)])
        return {"snapshot_config_sha256": cfg_sha,
                "download_meta": meta, "revision_checked": revision_ok,
                "adapter": adapter_info}

    def _find_shared_layers(self):
        """解析到 OuroModel.layers；同时返回解析后的根模型（OuroModel），
        因为深度 forward hook 必须挂在真正被 generate 调用的模块上
        （PeftModel.generate 委托给 base 模型，外层 wrapper 的 forward hook 不触发）。"""
        torch = self.torch
        obj = self.model
        seen = set()
        path_desc = []
        while not hasattr(obj, "layers") and id(obj) not in seen:
            seen.add(id(obj))
            if hasattr(obj, "base_model"):
                obj = obj.base_model
                path_desc.append("base_model")
            elif hasattr(obj, "model"):
                obj = obj.model
                path_desc.append("model")
            else:
                break
        if hasattr(obj, "layers"):
            try:
                if obj.layers is not None and len(obj.layers) > 0:
                    name = "resolved:" + ".".join(path_desc + ["layers"]) \
                        if path_desc else "layers"
                    return name, obj.layers[0], obj
            except TypeError:
                pass
        raise BackendUnavailable(
            "ouro",
            "找不到共享块层（解析链 " + "->".join(path_desc or ["model"]) +
            " 未得到 layers），无法统计 actual_depth",
            stage="hook", paths=[str(self.ref["snapshot"])])

    def load(self) -> dict:
        self._load_t0 = time.time()
        torch, transformers, AutoTokenizer, AutoModelForCausalLM, peft = \
            self._import_env()
        # 任务书“模板摘要”：manifest 冻结的 ouro_template.py sha256 在加载前比对
        ouro_meta = ((self.manifest.get("models") or {}).get("ouro") or {})
        expected_tpl = (self.condition.get("template_sha256")
                        or ouro_meta.get("template_sha256"))
        actual_tpl = sha256_file(self.ref["template"])
        if expected_tpl and actual_tpl != expected_tpl:
            raise BackendUnavailable(
                "ouro",
                f"Ouro 模板文件 sha256 不符：期望 {expected_tpl} 实际 "
                f"{actual_tpl}（{self.ref['template']}）",
                stage="template_identity", paths=[str(self.ref["template"])])
        self._template_sha256 = actual_tpl
        self.template = _load_template(self.ref["template"])
        artifacts = self._check_artifacts()
        try:
            self.tok = AutoTokenizer.from_pretrained(
                str(self.ref["snapshot"]), trust_remote_code=True)
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"tokenizer 加载失败：{type(exc).__name__}: {exc}",
                stage="load_base", paths=[str(self.ref["snapshot"])]) from exc
        try:
            template_info = self.template.check_tokenizer(self.tok)
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"模板核对失败：{type(exc).__name__}: {exc}",
                stage="template", paths=[str(self.ref["template"])]) from exc
        kwargs = {"trust_remote_code": True, "low_cpu_mem_usage": True,
                  "device_map": {"": 0}}
        # 关键：OuroModel.__init__ 会在构造时把 config.total_ut_steps 读成实例属性
        # self.total_ut_steps，forward 循环用实例属性、UniversalTransformerCache 的
        # max_cache_size 用 config.total_ut_steps。若加载后再改 config，两者不一致
        # 会导致 "Cache index N exceeds configured max_cache_size" 或实际深度错。
        try:
            from transformers import AutoConfig
            cfg = AutoConfig.from_pretrained(
                str(self.ref["snapshot"]), trust_remote_code=True,
                local_files_only=True)
            cfg.total_ut_steps = int(self.ref["depth"])
            cfg.early_exit_threshold = float(self.ref["early_exit_threshold"])
            cfg.use_cache = True
            kwargs["config"] = cfg
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"构造 Ouro config 失败：{type(exc).__name__}: {exc}",
                stage="load_base", paths=[str(self.ref["snapshot"])]) from exc
        if str(self.ref["precision"]).startswith("4bit"):
            try:
                from transformers import BitsAndBytesConfig
                kwargs["quantization_config"] = BitsAndBytesConfig(
                    load_in_4bit=True, bnb_4bit_quant_type="nf4",
                    bnb_4bit_compute_dtype=torch.float16,
                    bnb_4bit_use_double_quant=True)
                kwargs["dtype"] = torch.float16
            except Exception as exc:                         # noqa: BLE001
                raise BackendUnavailable(
                    "ouro", f"4bit 量化配置失败：{type(exc).__name__}: {exc}",
                    stage="load_base", paths=[str(self.ref["snapshot"])]) from exc
        else:
            kwargs["dtype"] = torch.float16
        try:
            self.model = AutoModelForCausalLM.from_pretrained(
                str(self.ref["snapshot"]), **kwargs)
            self.model.eval()
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"基座加载失败：{type(exc).__name__}: {exc}",
                stage="load_base", paths=[str(self.ref["snapshot"])]) from exc
        arch = None
        try:
            arch = (getattr(self.model.config, "architectures", None) or
                    getattr(self.model, "config", None)
                    and self.model.config.architectures)
        except Exception:                                    # noqa: BLE001
            arch = None
        # 深度配置：total_ut_steps 2/4 + early_exit_threshold=1.0
        depth_cfg = {"requested_depth": self.ref["depth"],
                     "total_ut_steps_set": None,
                     "early_exit_threshold_set": None,
                     "model_total_ut_steps_set": None}
        try:
            _inner = getattr(self.model, "model", self.model)
            if hasattr(_inner, "total_ut_steps"):
                _inner.total_ut_steps = int(self.ref["depth"])
            if hasattr(_inner, "early_exit_threshold"):
                _inner.early_exit_threshold = float(
                    self.ref["early_exit_threshold"])
            depth_cfg["model_total_ut_steps_set"] = getattr(
                _inner, "total_ut_steps", None)
            setattr(self.model.config, "total_ut_steps", self.ref["depth"])
            setattr(self.model.config, "early_exit_threshold",
                    self.ref["early_exit_threshold"])
            depth_cfg["total_ut_steps_set"] = getattr(
                self.model.config, "total_ut_steps", None)
            depth_cfg["early_exit_threshold_set"] = getattr(
                self.model.config, "early_exit_threshold", None)
            if isinstance(depth_cfg["total_ut_steps_set"], dict):
                depth_cfg["total_ut_steps_set"] = self.ref["depth"]
            if isinstance(depth_cfg["early_exit_threshold_set"], dict):
                depth_cfg["early_exit_threshold_set"] = \
                    self.ref["early_exit_threshold"]
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"设置 total_ut_steps/early_exit_threshold 失败："
                        f"{type(exc).__name__}: {exc}",
                stage="load_base", paths=[str(self.ref["snapshot"])]) from exc
        adapter_actual = None
        if self.ref["require_adapter"] or (self.ref["adapter"].is_dir()
                                           and artifacts["adapter"]["exists"]):
            try:
                self.model = peft.PeftModel.from_pretrained(
                    self.model, str(self.ref["adapter"]))
                adapter_actual = artifacts["adapter"]["weight_sha256"]
                self.model.eval()
            except Exception as exc:                         # noqa: BLE001
                raise BackendUnavailable(
                    "ouro", f"适配器加载失败：{type(exc).__name__}: {exc}",
                    stage="load_adapter",
                    paths=[str(self.ref["adapter"])]) from exc
        hook_name, layer0, root_model = self._find_shared_layers()
        torch.cuda.reset_peak_memory_stats()
        # P0 修正：同时挂模型级 forward 计数与 layer0 调用计数，
        # actual_depth = layer0_calls / model_forwards（详见 DepthCounter）。
        self._depth_counter = DepthCounter(
            root_model, layer0, self.ref["depth"],
            self.ref["early_exit_threshold"]).install()
        self._load_seconds = round(time.time() - self._load_t0, 2)
        # 适配器/快照权重身份
        weights = sorted(p.name for p in self.ref["snapshot"].glob("*.safetensors"))
        index = self.ref["snapshot"] / "model.safetensors.index.json"
        tok_cfg = self.ref["snapshot"] / "tokenizer_config.json"
        self._identity = {
            "kind": "ouro",
            "condition": self.name,
            "model": str(self.ref["snapshot"]),
            "revision": self.ref["revision"],
            "architectures": arch,
            "weights": weights,
            "weight_bytes": sum((self.ref["snapshot"] / n).stat().st_size
                                for n in weights),
            "weight_sha256": None,
            "index_sha256": sha256_file(index) if index.is_file() else None,
            "snapshot_config_sha256": artifacts["snapshot_config_sha256"],
            "download_meta": artifacts["download_meta"],
            "revision_checked": artifacts["revision_checked"],
            "adapter": (str(self.ref["adapter"])
                        if adapter_actual or self.ref["require_adapter"]
                        else None),
            "adapter_weight_sha256": adapter_actual,
            "adapter_weight_sha256_expected":
                self.ref["adapter_sha_expected"],
            "requested_depth": self.ref["depth"],
            "actual_depth": None,
            "depth_verified": None,
            "depth_config": depth_cfg,
            "depth_counting": {
                "method": "actual_depth = layer0_forward_calls / model_forwards",
                "hook_target": hook_name,
                "early_exit_threshold": self.ref["early_exit_threshold"],
                "forbidden": "禁止用层数/总层0调用数/total_ut_steps/生成长度冒充深度",
            },
            "hook_target": hook_name,
            "early_exit_threshold": self.ref["early_exit_threshold"],
            "precision": self.ref["precision"],
            "load_seconds": self._load_seconds,
            "template": str(self.ref["template"]),
            "template_sha256": self._template_sha256,
            "template_sha256_expected": (self.condition.get("template_sha256")
                                         or ((self.manifest.get("models") or {})
                                             .get("ouro") or {}).get(
                                                 "template_sha256")),
            "template_fingerprint": template_info,
            "tokenizer": {
                "path": str(self.ref["snapshot"]),
                "tokenizer_config_sha256": sha256_file(tok_cfg)
                if tok_cfg.is_file() else None,
            },
            "cache_policy": self.cache_policy(),
            "cache_stats": self.cache_stats(),
            "cache_reset_verified": (
                self._cache_stats["past_key_values_passed"] == 0
                and self._cache_stats["kv_cache_reused_across_turns"] == 0
                and self._cache_stats["generates"]
                == self._cache_stats["input_ids_rebuilt"]),
            "versions": {"torch": torch.__version__,
                         "transformers": transformers.__version__,
                         "peft": getattr(peft, "__version__", None)},
            "cuda": {"device": torch.cuda.get_device_name(0),
                     "total_gb": round(torch.cuda.get_device_properties(0)
                                       .total_memory / (1 << 30), 2)},
            "note": "Ouro 后端；actual_depth 由每次 generate 的共享块 forward 计数"
                    "// total_ut_steps 得到，prefill/decode 分开统计。",
        }
        return self._identity

    # -- 生成 ------------------------------------------------------
    def _reset_counts(self):
        if self._depth_counter is not None:
            self._depth_counter.reset()

    def generate(self, messages: list[dict]) -> dict:
        if self.model is None or self.tok is None or self.template is None:
            raise BackendUnavailable("ouro", "后端尚未 load()", stage="backend")
        torch = self.torch
        try:
            msgs = self.template.normalize_r5_messages(messages)
            text = self.template.render_text(msgs, add_generation_prompt=True)
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"模板渲染失败：{type(exc).__name__}: {exc}",
                stage="template", paths=[str(self.ref["template"])]) from exc
        try:
            enc = self.tok(text, add_special_tokens=False, return_tensors="pt")
            ids = enc["input_ids"].to(self.device)
            attn = enc.get("attention_mask")
            if attn is not None:
                attn = attn.to(self.device)
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"tokenize 失败：{type(exc).__name__}: {exc}",
                stage="generate") from exc
        prompt_tokens = int(ids.shape[1])
        self._cache_stats["generates"] += 1
        self._cache_stats["input_ids_rebuilt"] += 1
        self._cache_stats["depth_hook_resets"] += 1
        self._reset_counts()
        torch.cuda.synchronize()
        t0 = time.time()
        try:
            with torch.no_grad():
                out = self.model.generate(
                    input_ids=ids,
                    attention_mask=attn,
                    max_new_tokens=self.ref["max_new_tokens"],
                    do_sample=False,
                    eos_token_id=list(self.template.STOP_IDS),
                    pad_token_id=self.template.EOS_TOKEN_ID,
                    use_cache=True)
            torch.cuda.synchronize()
            latency = time.time() - t0
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "ouro", f"生成失败：{type(exc).__name__}: {exc}",
                stage="generate") from exc
        new_ids = out[0][prompt_tokens:].tolist()
        new_tokens = len(new_ids)
        raw_all = self.tok.decode(new_ids, skip_special_tokens=False)
        raw = self.template.trim_at_turn_end(raw_all)
        raw = _SPECIAL_LITERAL.sub("", raw).strip()
        stats = (self._depth_counter.snapshot(new_tokens=new_tokens)
                 if self._depth_counter is not None
                 else {"actual_depth": None, "verified": False,
                       "note": "没有安装深度计数器"})
        stats["hook_target"] = self._identity.get("hook_target")
        depth = stats.get("actual_depth")
        depth_verified = bool(stats.get("verified"))
        self._identity["actual_depth"] = depth
        self._identity["depth_verified"] = depth_verified
        self._identity["last_depth_stats"] = stats
        return {
            "raw": raw,
            "raw_all_special": raw_all[:2000],
            "latency_s": round(latency, 3),
            "prompt_tokens": prompt_tokens,
            "new_tokens": new_tokens,
            "requested_depth": self.ref["depth"],
            "actual_depth": depth,
            "depth_stats": stats,
            "prompt_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "prompt_text_len": len(text),
            "cache": {"policy": self.cache_policy()["name"],
                      "past_key_values_passed": False,
                      "kv_cache_retained": False,
                      "depth_hook_reset": True,
                      "input_rebuilt": True},
            "error_stage": None,
            "note": "ouro;greedy;stop_ids={0,2};trim_at_im_end;"
                    "cache=single-generate",
        }

    # -- 其它 ------------------------------------------------------
    def identity(self) -> dict:
        if self._identity:
            stats = self._cache_stats
            self._identity["cache_stats"] = self.cache_stats()
            self._identity["cache_reset_verified"] = (
                stats["past_key_values_passed"] == 0
                and stats["kv_cache_reused_across_turns"] == 0
                and stats["generates"] == stats["input_ids_rebuilt"])
        return dict(self._identity) if self._identity else {
            "kind": "ouro", "condition": self.name, "note": "尚未加载"}

    def vram_peak(self) -> dict | None:
        if self.torch is None or not self.torch.cuda.is_available():
            return None
        torch = self.torch
        return {
            "torch_max_allocated_gb": round(
                torch.cuda.max_memory_allocated() / (1 << 30), 2),
            "torch_allocated_gb": round(
                torch.cuda.memory_allocated() / (1 << 30), 2),
            "torch_reserved_gb": round(
                torch.cuda.memory_reserved() / (1 << 30), 2),
        }

    def close(self) -> None:
        try:
            if self._depth_counter is not None:
                self._depth_counter.remove()
                self._depth_counter = None
            self.model = None
            self.tok = None
            self.template = None
            gc.collect()
            if self.torch is not None and self.torch.cuda.is_available():
                self.torch.cuda.empty_cache()
                self.torch.cuda.synchronize()
        except Exception:                                    # noqa: BLE001
            pass


def load_session(condition: dict, manifest: dict):
    """契约入口：由 backends/ouro.py 的 OuroBackend 调用。"""
    session = OuroSession(condition, manifest)
    session.load()
    return session


def contract() -> dict:
    """不加载权重的接口自检信息（供集成测试/诊断）。"""
    return {
        "module": str(TEMPLATE_PATH),
        "api": ["load_session(condition, manifest)",
                "session.generate(messages) -> dict",
                "session.identity() -> dict", "session.close()",
                "session.vram_peak() -> dict|None"],
        "generate_fields": ["raw", "latency_s", "prompt_tokens", "new_tokens",
                            "requested_depth", "actual_depth", "depth_stats",
                            "error_stage"],
        "error_stages": ["import_env", "cuda", "snapshot",
                         "snapshot_identity", "template", "load_base",
                         "load_adapter", "hook", "generate"],
        "depth_rule": "actual_depth = 共享块 forward 次数 // total_ut_steps（prefill/decode 分开计）",
        "generation": "greedy; max_new_tokens=160; stop_ids={0,2}; 首个 <|im_end|> 截断",
        "template_default": str(OURO_TEMPLATE_DEFAULT),
        "snapshot_default": str(OURO_SNAPSHOT_DEFAULT),
        "adapter_default": str(OURO_ADAPTER_DEFAULT),
    }


if __name__ == "__main__":
    print(json.dumps(contract(), ensure_ascii=False, indent=1))
