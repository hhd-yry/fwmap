# -*- coding: utf-8 -*-
"""Qwen 7B 后端：Qwen2.5-Coder-7B-Instruct + R5 adapter-r5（4bit NF4 + fp16）。

与第五轮 round5_run.load_model/generate 逐字同构：
- AutoTokenizer(use_fast=True)，pad=eos；
- BitsAndBytesConfig(load_in_4bit, nf4, compute fp16, double_quant)；
- AutoModelForCausalLM(dtype=fp16, device_map={"":0}, low_cpu_mem_usage, sdpa)；
- PeftModel.from_pretrained(adapter)；
- generate: apply_chat_template → max_new_tokens=160, do_sample=False,
  pad_token_id=eos；返回 raw/latency/prompt_tokens/new_tokens。

身份校验复用 fwmap.special_review 的 base_identity/adapter_identity：
适配器登记的 base_model_name_or_path 与当前基座不一致时拒绝加载。
本模块只在 load() 里 import torch/transformers/peft；构建 manifest/探测时不加载。
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

from .. import (LoopStudyError, QWEN_ADAPTER_DEFAULT, QWEN_BASE_DEFAULT,
                ensure_repo_on_path, pkg_version, sha256_file)
from .base import BackendSession, BackendUnavailable


def _paths(condition: dict, manifest: dict) -> tuple[Path, Path | None]:
    models = manifest.get("models") or {}
    qwen = models.get("qwen") or {}
    base = Path(condition.get("base") or qwen.get("base")
                or QWEN_BASE_DEFAULT)
    use_adapter = condition.get("use_adapter", True)
    adapter = None
    if use_adapter:
        adapter = Path(condition.get("adapter") or qwen.get("adapter")
                       or QWEN_ADAPTER_DEFAULT)
    return base, adapter


def probe(condition: dict, manifest: dict) -> dict:
    """不加载模型，只查文件与依赖是否就位。"""
    base, adapter = _paths(condition, manifest)
    out = {"kind": "qwen", "available": False, "stage": "probe",
           "reason": "", "base": str(base), "adapter": str(adapter)
           if adapter else None,
           "torch": pkg_version("torch"),
           "transformers": pkg_version("transformers"),
           "peft": pkg_version("peft"),
           "cuda_checked": False}
    problems = []
    if not (base / "config.json").is_file():
        problems.append(f"基座缺少 config.json：{base}")
    if not list(base.glob("*.safetensors")) and not list(base.glob("*.bin")):
        problems.append(f"基座缺少权重文件：{base}")
    if adapter is not None:
        if not (adapter / "adapter_config.json").is_file():
            problems.append(f"适配器缺少 adapter_config.json：{adapter}")
        if not (adapter / "adapter_model.safetensors").is_file():
            problems.append(f"适配器缺少 adapter_model.safetensors：{adapter}")
    for pkg in ("torch", "transformers", "peft"):
        if pkg_version(pkg) is None:
            problems.append(f"缺少 Python 包：{pkg}")
    if problems:
        out["reason"] = "；".join(problems)
        return out
    out["available"] = True
    out["reason"] = "文件与依赖就位；CUDA 在 load() 时校验"
    return out


class QwenBackend(BackendSession):
    kind = "qwen"
    supports_depth = False

    def __init__(self, condition, manifest, *, seed=0):
        super().__init__(condition, manifest, seed=seed)
        self.model = None
        self.tok = None
        self.base = None
        self.adapter = None
        self.load_seconds = None
        self._torch = None
        self._cache_stats = {
            "generates": 0, "input_ids_rebuilt": 0,
            "past_key_values_passed": 0, "kv_cache_reused_across_turns": 0,
            "cache_reset_between_cases": 0,
        }

    # -- cache 隔离（任务书：dev 要排除“缓存串题”） -----------------
    @staticmethod
    def cache_policy() -> dict:
        return {
            "name": "qwen-fresh-input-per-generate",
            "kv_cache_scope": "single_generate_call",
            "input_ids_rebuilt_each_generate": True,
            "past_key_values_passed": False,
            "kv_cache_reused_across_turns": False,
            "cross_question_kv_reuse": False,
            "cache_reset_between_cases": True,
            "method": "每次 generate 用完整 messages 重新 tokenize 建 input_ids；"
                      "不向 generate 传 past_key_values；换题目时 "
                      "reset_between_cases() 清 allocator cache 并计数；"
                      "不保存/复用任何跨回合 KV cache。",
        }

    def cache_stats(self) -> dict:
        return dict(self._cache_stats)

    def reset_between_cases(self) -> dict:
        stats = self._cache_stats
        stats["cache_reset_between_cases"] += 1
        if self._torch is not None:
            try:
                self._torch.cuda.synchronize()
                self._torch.cuda.empty_cache()
            except Exception:                                # noqa: BLE001
                pass
        return self.cache_stats()

    def _identity_paths(self) -> tuple[dict, dict]:
        ensure_repo_on_path()
        from fwmap import special_review as SR
        base_id = SR.base_identity(str(self.base))
        adapter_id = SR.adapter_identity(str(self.adapter)) \
            if self.adapter is not None else {"exists": False}
        return base_id, adapter_id

    def load(self) -> dict:
        self.base, self.adapter = _paths(self.condition, self.manifest)
        # 加载前身份校验：适配器登记基座必须与当前基座一致（不通过不载入模型）。
        base_id, adapter_id = self._identity_paths()
        # 任务书“权重摘要”：manifest 冻结的基座权重分片 SHA 在加载前比对
        qwen_meta = ((self.manifest.get("models") or {}).get("qwen") or {})
        expected_weights = qwen_meta.get("weights_sha256") or {}
        weights_verified = None
        actual_weights = {}
        if expected_weights:
            for name, want in expected_weights.items():
                path = self.base / name
                got = sha256_file(path) if path.is_file() else None
                actual_weights[name] = got
                if got != want:
                    raise BackendUnavailable(
                        "qwen",
                        f"基座权重分片摘要不符：{name} 期望 {want} 实际 {got}",
                        stage="weights_sha", condition=self.condition.get("name"),
                        paths=[path])
            weights_verified = True
        self._weights_sha256_verified = weights_verified
        self._weights_sha256 = actual_weights or expected_weights
        if self.adapter is not None:
            recorded = adapter_id.get("base_model_name_or_path") or ""
            if not recorded:
                raise BackendUnavailable(
                    "qwen", "适配器没有记录 base_model_name_or_path，拒绝加载",
                    stage="base_identity", condition=self.condition.get("name"),
                    paths=[self.adapter])
            from . import _norm_path
            if _norm_path(recorded) != _norm_path(str(self.base)):
                raise BackendUnavailable(
                    "qwen",
                    f"基座身份不符：适配器记录 {recorded}，当前基座 {self.base}",
                    stage="base_identity", condition=self.condition.get("name"),
                    paths=[self.adapter, self.base])
        try:
            import torch
            self._torch = torch
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "qwen", f"无法导入 torch：{type(exc).__name__}: {exc}",
                stage="import", condition=self.condition.get("name"))
        if not torch.cuda.is_available():
            raise BackendUnavailable(
                "qwen", "没有可用的 CUDA 设备（本工具不做 CPU 推理）",
                stage="cuda", condition=self.condition.get("name"))
        if not hasattr(torch, "float8_e8m0fnu"):
            torch.float8_e8m0fnu = torch.float8_e4m3fn
        try:
            from transformers import (AutoTokenizer, AutoModelForCausalLM,
                                      BitsAndBytesConfig)
            from peft import PeftModel
            from transformers import __version__ as tf_version
            import peft
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "qwen", f"无法导入 transformers/peft：{type(exc).__name__}: {exc}",
                stage="import", condition=self.condition.get("name"))
        t0 = time.time()
        try:
            self.tok = AutoTokenizer.from_pretrained(str(self.base), use_fast=True)
            if self.tok.pad_token is None:
                self.tok.pad_token = self.tok.eos_token
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "qwen", f"tokenizer 加载失败：{type(exc).__name__}: {exc}",
                stage="load_base", condition=self.condition.get("name"),
                paths=[self.base]) from exc
        try:
            bnb = BitsAndBytesConfig(load_in_4bit=True,
                                     bnb_4bit_quant_type="nf4",
                                     bnb_4bit_compute_dtype=torch.float16,
                                     bnb_4bit_use_double_quant=True)
            self.model = AutoModelForCausalLM.from_pretrained(
                str(self.base), quantization_config=bnb, dtype=torch.float16,
                device_map={"": 0}, low_cpu_mem_usage=True,
                attn_implementation="sdpa")
            if self.adapter is not None:
                self.model = PeftModel.from_pretrained(self.model,
                                                       str(self.adapter))
            self.model.eval()
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "qwen", f"模型加载失败：{type(exc).__name__}: {exc}",
                stage="load_adapter" if self.adapter is not None else "load_base",
                condition=self.condition.get("name"),
                paths=[self.base] + ([self.adapter] if self.adapter else [])) from exc
        self.load_seconds = round(time.time() - t0, 2)
        torch.cuda.reset_peak_memory_stats()
        self._loaded = True
        self._identity = {
            "kind": "qwen", "condition": self.condition.get("name"),
            "model": str(self.base),
            "weights": base_id.get("weight_files"),
            "weights_sha256": self._weights_sha256,
            "weights_sha256_verified": self._weights_sha256_verified,
            "base_config_sha256": base_id.get("config_sha256"),
            "adapter": str(self.adapter) if self.adapter else None,
            "adapter_config_sha256": adapter_id.get("config_sha256"),
            "adapter_weight_sha256": adapter_id.get("weight_sha256"),
            "weight_sha256": adapter_id.get("weight_sha256"),
            "requested_depth": None, "actual_depth": None,
            "precision": "4bit-nf4+fp16",
            "load_seconds": self.load_seconds,
            "versions": {"torch": torch.__version__,
                         "transformers": tf_version,
                         "peft": peft.__version__},
            "cuda": {"device": torch.cuda.get_device_name(0),
                     "total_gb": round(torch.cuda.get_device_properties(0)
                                       .total_memory / (1 << 30), 2)},
            "cache_policy": self.cache_policy(),
            "cache_stats": self.cache_stats(),
            "cache_reset_verified": (
                self._cache_stats["past_key_values_passed"] == 0
                and self._cache_stats["kv_cache_reused_across_turns"] == 0
                and self._cache_stats["generates"]
                == self._cache_stats["input_ids_rebuilt"]),
            "note": ("已核对适配器登记的基座身份；" if self.adapter else "仅基座；") +
                    "每次 generate 重建完整输入、"
                    "不跨回合复用 KV cache。",
        }
        return self._identity

    def identity(self) -> dict:
        if self._identity:
            stats = self._cache_stats
            self._identity["cache_stats"] = self.cache_stats()
            self._identity["cache_reset_verified"] = (
                stats["past_key_values_passed"] == 0
                and stats["kv_cache_reused_across_turns"] == 0
                and stats["generates"] == stats["input_ids_rebuilt"])
        return super().identity()

    def generate(self, messages: list[dict], *, phase: str = "answer") -> dict:
        if not self._loaded or self.model is None:
            raise BackendUnavailable(
                "qwen", "后端尚未 load()", stage="backend",
                condition=self.condition.get("name"))
        torch = self._torch
        max_new = int(self.manifest.get("decoding", {}).get(
            "max_new_tokens", 160))
        stats = self._cache_stats
        try:
            text = self.tok.apply_chat_template(messages, tokenize=False,
                                                add_generation_prompt=True)
            ids = self.tok(text, return_tensors="pt").to("cuda")
            stats["generates"] += 1
            stats["input_ids_rebuilt"] += 1
            if "past_key_values" in ids:
                stats["past_key_values_passed"] += 1
            torch.cuda.synchronize()
            t0 = time.time()
            with torch.no_grad():
                out = self.model.generate(
                    **ids, max_new_tokens=max_new, do_sample=False,
                    pad_token_id=self.tok.eos_token_id)
            torch.cuda.synchronize()
            latency = time.time() - t0
            prompt_tokens = int(ids["input_ids"].shape[1])
            n_new = int(out.shape[1] - prompt_tokens)
            raw = self.tok.decode(out[0][prompt_tokens:],
                                  skip_special_tokens=True)
            del out, ids
        except Exception as exc:                             # noqa: BLE001
            raise BackendUnavailable(
                "qwen", f"生成失败：{type(exc).__name__}: {exc}",
                stage="generate", condition=self.condition.get("name")) from exc
        return {"raw": raw, "latency_s": round(latency, 3),
                "prompt_tokens": prompt_tokens, "new_tokens": n_new,
                "requested_depth": None, "actual_depth": None,
                "depth_stats": None,
                "cache": {"policy": self.cache_policy()["name"],
                          "past_key_values_passed": False,
                          "kv_cache_retained": False,
                          "input_rebuilt": True},
                "error_stage": None,
                "note": f"{phase};greedy;max_new={max_new};cache=single-generate"}

    def vram_peak(self) -> dict | None:
        if self._torch is None or not self._torch.cuda.is_available():
            return None
        torch = self._torch
        return {
            "torch_max_allocated_gb": round(
                torch.cuda.max_memory_allocated() / (1 << 30), 2),
            "torch_allocated_gb": round(
                torch.cuda.memory_allocated() / (1 << 30), 2),
            "torch_reserved_gb": round(
                torch.cuda.memory_reserved() / (1 << 30), 2),
        }

    def close(self) -> None:
        self.model = None
        self.tok = None
        self._loaded = False
        try:
            import gc
            gc.collect()
            if self._torch is not None and self._torch.cuda.is_available():
                self._torch.cuda.empty_cache()
                self._torch.cuda.synchronize()
        except Exception:                                    # noqa: BLE001
            pass
