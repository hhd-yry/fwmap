# -*- coding: utf-8 -*-
"""后端接口与 Fake 后端（自测用，不依赖 GPU）。

统一返回（generate）::

    {"raw": str, "latency_s": float, "prompt_tokens": int, "new_tokens": int,
     "requested_depth": int|None, "actual_depth": int|None,
     "error_stage": None|str, "note": str}

统一身份（identity）::

    {"kind","model","weights","adapter","weight_sha256","requested_depth",
     "actual_depth","precision","versions","note"}

错误必须带阶段：import/cuda/load_base/load_adapter/generate/vram/backend。
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from .. import LoopStudyError


class BackendUnavailable(LoopStudyError):
    def __init__(self, kind: str, message: str, *, stage: str = "backend",
                 paths=None, condition: str = ""):
        self.kind = kind
        self.condition = condition
        super().__init__(f"[{kind}] {message}", stage=stage, paths=paths)


class BackendSession:
    """后端会话基类；run.py 只通过本接口驱动模型。"""

    kind = "base"
    supports_depth = False

    def __init__(self, condition: dict, manifest: dict, *, seed: int = 0):
        self.condition = condition
        self.manifest = manifest
        self.seed = int(seed or 0)
        self._loaded = False
        self._identity: dict = {}

    # -- 生命周期 --------------------------------------------------
    def load(self) -> dict:                      # pragma: no cover - 抽象
        raise NotImplementedError

    def generate(self, messages: list[dict], *, phase: str = "answer") -> dict:
        raise NotImplementedError

    def vram_peak(self) -> dict | None:
        return None

    def close(self) -> None:
        self._loaded = False

    # -- 信息 ------------------------------------------------------
    def identity(self) -> dict:
        if not self._identity:
            self._identity = {"kind": self.kind,
                              "condition": self.condition.get("name"),
                              "note": "尚未加载"}
        return self._identity


def _truncate(text: str, limit: int = 160) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + "…"


class FakeBackend(BackendSession):
    """确定性假后端：解析提示里的选项/材料，模拟读取与提交，用于打通流水线。

    不加载任何模型、不读 GPU；只依赖提示文本，所以能验证宿主会话、恢复、评分、
    对照页与筛选逻辑。**不是模型效果证据**，cannot 用于任何结论。
    """

    kind = "fake"

    def cache_policy(self) -> dict:
        return {"name": "fake-no-kv-cache",
                "kv_cache_scope": "none",
                "cross_question_kv_reuse": False,
                "cache_reset_between_cases": True,
                "method": "假后端不涉及 KV cache；只为流水线字段完整性提供占位。"}

    def cache_stats(self) -> dict:
        return {"generates": self._fake_generates if hasattr(self, "_fake_generates") else 0,
                "cache_reset_between_cases": 0}

    def reset_between_cases(self) -> dict:
        return self.cache_stats()

    def identity(self) -> dict:
        ident = super().identity()
        if ident:
            ident.setdefault("cache_policy", self.cache_policy())
            ident.setdefault("cache_reset_verified", True)
            ident.setdefault("cache_stats", self.cache_stats())
        return ident

    def load(self) -> dict:
        self._loaded = True
        self._identity = {
            "kind": "fake", "condition": self.condition.get("name"),
            "model": "fake-deterministic", "weights": None, "adapter": None,
            "weight_sha256": None, "requested_depth": None,
            "actual_depth": None, "precision": "none",
            "versions": {"python": "fake"},
            "note": "自测用确定性假后端；输出不构成任何模型效果证据",
        }
        return self._identity

    # -- 提示解析 --------------------------------------------------
    @staticmethod
    def _first_user(messages) -> str:
        for m in messages:
            if m.get("role") == "user":
                return m.get("content") or ""
        return ""

    @staticmethod
    def _options(user: str) -> list[str]:
        m = re.search(r"选项：(.+)", user)
        if not m:
            return []
        return [x.strip() for x in m.group(1).split(" / ") if x.strip()]

    @staticmethod
    def _direct_ids(user: str) -> list[str]:
        ids = []
        for line in user.splitlines():
            m = re.match(r"\s{2}([^\s:：]+): \{", line)
            if m and m.group(1) not in ids:
                ids.append(m.group(1))
        return ids

    @staticmethod
    def _catalog_ids(user: str) -> list[str]:
        ids = []
        for line in user.splitlines():
            m = re.match(r"\s{2}([^\s（(]+)（", line)
            if m and m.group(1) not in ids:
                ids.append(m.group(1))
        return ids

    @staticmethod
    def _count_tool_returns(messages) -> int:
        return sum(1 for m in messages
                   if m.get("role") == "user"
                   and str(m.get("content") or "").startswith("工具返回："))

    @staticmethod
    def _is_retry(messages) -> bool:
        return any(m.get("role") == "user" and "只输出一个 JSON 对象" in
                   str(m.get("content") or "")
                   for m in messages[-2:])

    @staticmethod
    def _is_review(messages) -> bool:
        return bool(messages) and messages[-1].get("role") == "user" and \
            "请复核你上一份答案" in str(messages[-1].get("content") or "")

    def _hash_pick(self, salt: str, n: int) -> int:
        if n <= 0:
            return 0
        key = f"{self.condition.get('name')}|{self.seed}|{salt}"
        return int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % n

    def _final_json(self, choices, ids, *, phase: str) -> str:
        if not choices:
            choices = ["无法确认"]
        if not ids:
            ids = ["r1"]
        pick = self._hash_pick("claim|" + phase, len(choices))
        n_cites = 1 + self._hash_pick("cites|" + phase, 2)
        cites = ids[:max(1, min(n_cites, len(ids)))]
        return json.dumps({
            "claim": choices[pick],
            "citations": cites,
            "reason": f"（fake 自测）依据 {','.join(cites)} 的登记内容作演示性回答，"
                      "不构成模型效果证据。",
        }, ensure_ascii=False)

    def generate(self, messages: list[dict], *, phase: str = "answer") -> dict:
        t0 = time.time()
        user = self._first_user(messages)
        choices = self._options(user)
        is_select = "本次可读记录目录" in user
        ids = self._catalog_ids(user) if is_select else self._direct_ids(user)
        review = self._is_review(messages)
        salt = user[:80]
        # 少量 run 第一次故意返回噪声，用来验证“只纠正一次格式”的宿主路径。
        noise = (not self._is_retry(messages) and not review
                 and self._hash_pick("noise|" + salt, 17) == 0)
        if noise:
            raw = "（fake）这一轮不是 JSON；下一轮纠正。"
        elif review:
            raw = self._final_json(choices, ids, phase="review")
        elif is_select:
            n_tools = self._count_tool_returns(messages)
            if n_tools < 1:
                rid = ids[0] if ids else "r1"
                raw = json.dumps({"read": rid}, ensure_ascii=False)
            else:
                raw = self._final_json(choices, ids, phase="final")
        else:
            raw = self._final_json(choices, ids, phase="final")
        latency = round(time.time() - t0, 4)
        return {"raw": raw, "latency_s": latency,
                "prompt_tokens": max(1, len(user) // 2),
                "new_tokens": max(1, len(raw) // 2),
                "requested_depth": self.condition.get("depth"),
                "actual_depth": None, "error_stage": None,
                "note": "fake"}

    def vram_peak(self) -> dict | None:
        return {"torch_max_allocated_gb": None, "nvidia_smi": None,
                "note": "fake 后端不占显存"}
