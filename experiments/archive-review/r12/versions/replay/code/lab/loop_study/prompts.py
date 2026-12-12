# -*- coding: utf-8 -*-
"""协议常量层：逐字复用 R5 的 round5_prompts.py，并冻结 B+ 复核提示。

复用方式：按文件路径 importlib 加载 ``<r5-dir>/scripts/round5_prompts.py``，
直接拿 SYSTEM / EXTRA / 直给模板 / 选读模板 / BUDGET_USER / FINAL_FORMAT_RETRY /
READ_BUDGET / MAX_STEPS / MAX_NEW_TOKENS。本模块不复制文本，不重写协议，
只在外面加一层“指纹 + 冻结校验 + 消息构造”。

R5 冻结指纹（见 acceptance/freeze.json 的 prompt 段）：
  system_sha256           20823a6a5c14510a8ba347fad7e357dc2e781a4c3c75f41f82773de60f5d6d0c
  extra_sha256            f711f5340a5e38bd23832483cd43b0b015c9d13f5db8a42a4ae23b3582d8d56a
  direct_user_tmpl_sha256 71b3c687d5637ad8e2420d1eaad40f644d5fdabf5b8ef0e4de7493fc4c05e8cc
  select_user_tmpl_sha256 33b601cce48dcd4fe8641b6b9f4ba96136ab6dc9b56422b3484375db288cf319
  budget_user_sha256      b64c8b35c59b1ff38721d913b4b0c99306a02f1b69934d1e41678f444a0b2fa1
  read_budget 3, max_new_tokens 160, max_steps 10
指纹不一致时 ``frozen_match=False`` 并列出漂移项；run.py 默认拒绝开跑，
replay/compare 会在页面与 replay-check.json 里明确写出“协议漂移”。
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from . import (LoopStudyError, R5_DEFAULT, sha256_file, sha256_text,
               load_json)

PROTOCOL_REL = "scripts/round5_prompts.py"

# R5 发布时冻结的提示指纹（acceptance/freeze.json / 各 condition meta）
FROZEN_PROMPT = {
    "system_sha256": "20823a6a5c14510a8ba347fad7e357dc2e781a4c3c75f41f82773de60f5d6d0c",
    "extra_sha256": "f711f5340a5e38bd23832483cd43b0b015c9d13f5db8a42a4ae23b3582d8d56a",
    "direct_user_tmpl_sha256": "71b3c687d5637ad8e2420d1eaad40f644d5fdabf5b8ef0e4de7493fc4c05e8cc",
    "select_user_tmpl_sha256": "33b601cce48dcd4fe8641b6b9f4ba96136ab6dc9b56422b3484375db288cf319",
    "budget_user_sha256": "b64c8b35c59b1ff38721d913b4b0c99306a02f1b69934d1e41678f444a0b2fa1",
    "read_budget": 3,
    "max_new_tokens": 160,
}

# B+ 复核提示：R5 没有这个条件，R6 新增并在此冻结。
# 规则（任务书 89 行）：首份合法答案后不追加读取，用已读证据复核一次；
# 保留初稿与复核稿，复核无效算失败；无剩余回合则保留初稿并注明。
REVIEW_USER = (
    "请复核你上一份答案。不得追加读取任何记录；只能使用已读到的记录和本轮题面。"
    "逐项检查：claim 是否为选项原文且有材料支持；citations 是否恰好覆盖结论所需的全部"
    "已读记录；reason 是否只陈述已读记录能支持的事实。若有不一致，输出修正后的最终 JSON；"
    "若确认无误，原样输出上一份 JSON。只输出一个 JSON 对象，不要输出其他内容。"
)
REVIEW_USER_SHA256 = sha256_text(REVIEW_USER)


class ProtocolUnavailable(LoopStudyError):
    pass


def find_r5_dir(r5_dir=None) -> Path:
    root = Path(r5_dir) if r5_dir else R5_DEFAULT
    if not root.is_dir():
        raise ProtocolUnavailable(
            f"R5 只读目录不存在：{root}", stage="r5_dir", paths=[root])
    return root


def load_protocol(r5_dir=None) -> dict:
    """加载并冻结 R5 协议常量。返回 dict（含 module 供函数级逐字复用）。"""
    root = find_r5_dir(r5_dir)
    path = root / PROTOCOL_REL
    if not path.is_file():
        raise ProtocolUnavailable(f"找不到 R5 协议文件：{path}",
                                  stage="protocol", paths=[path])
    modname = "_loop_study_round5_prompts"
    spec = importlib.util.spec_from_file_location(modname, str(path))
    if spec is None or spec.loader is None:
        raise ProtocolUnavailable(f"无法加载 R5 协议文件：{path}",
                                  stage="protocol", paths=[path])
    module = importlib.util.module_from_spec(spec)
    # 注意：round5_prompts 顶层读取 R2 的 SYSTEM 文件，路径不存在会抛异常。
    try:
        sys.modules[modname] = module
        spec.loader.exec_module(module)
    except Exception as exc:                                 # noqa: BLE001
        sys.modules.pop(modname, None)
        raise ProtocolUnavailable(
            f"加载 R5 协议常量失败：{path}（{type(exc).__name__}: {exc}）",
            stage="protocol", paths=[path]) from exc

    fp = dict(module.prompt_fingerprint())
    drift = []
    for key, expected in FROZEN_PROMPT.items():
        actual = fp.get(key)
        if actual != expected:
            drift.append({"field": key, "expected": expected, "actual": actual})

    system_file = Path(getattr(module, "SYSTEM_FILE", "")) if getattr(
        module, "SYSTEM_FILE", None) else None
    protocol = {
        "r5_dir": str(root.resolve()),
        "source": str(path.resolve()),
        "source_sha256": sha256_file(path),
        "fingerprint": fp,
        "frozen": FROZEN_PROMPT,
        "frozen_match": not drift,
        "drift": drift,
        "system": module.SYSTEM,
        "system_sha256": sha256_text(module.SYSTEM),
        "system_source": str(system_file) if system_file else None,
        "system_source_sha256": sha256_file(system_file) if system_file else None,
        "extra": module.EXTRA,
        "extra_sha256": sha256_text(module.EXTRA),
        "direct_user_tmpl": module.DIRECT_USER_TMPL,
        "direct_user_tmpl_sha256": sha256_text(module.DIRECT_USER_TMPL),
        "select_user_tmpl": module.SELECT_USER_TMPL,
        "select_user_tmpl_sha256": sha256_text(module.SELECT_USER_TMPL),
        "budget_user": module.BUDGET_USER,
        "budget_user_sha256": sha256_text(module.BUDGET_USER),
        "final_format_retry": module.FINAL_FORMAT_RETRY,
        "final_format_retry_sha256": sha256_text(module.FINAL_FORMAT_RETRY),
        "read_budget": int(module.READ_BUDGET),
        "max_steps": int(module.MAX_STEPS),
        "max_new_tokens": int(module.MAX_NEW_TOKENS),
        "decoding": "greedy",
        "review_user": REVIEW_USER,
        "review_user_sha256": REVIEW_USER_SHA256,
        "module": module,
    }
    return protocol


_CACHE: dict = {}


def get_protocol(r5_dir=None) -> dict:
    key = str(Path(r5_dir).resolve()) if r5_dir else "__default__"
    if key not in _CACHE:
        _CACHE[key] = load_protocol(r5_dir)
    return _CACHE[key]


def protocol_summary(protocol: dict) -> dict:
    """可写入 manifest / 页面的协议摘要（不含 module 对象）。"""
    keys = ("r5_dir", "source", "source_sha256", "fingerprint", "frozen_match",
            "drift", "system_sha256", "system_source", "system_source_sha256",
            "extra_sha256", "direct_user_tmpl_sha256",
            "select_user_tmpl_sha256", "budget_user_sha256",
            "final_format_retry_sha256", "read_budget", "max_steps",
            "max_new_tokens", "decoding", "review_user_sha256")
    return {k: protocol.get(k) for k in keys}


def assert_frozen(protocol: dict, *, allow_drift: bool = False) -> None:
    if protocol.get("frozen_match") or allow_drift:
        return
    raise LoopStudyError(
        "R5 协议常量与第五轮冻结指纹不一致，拒绝开跑（如确需放宽加 "
        "--allow-protocol-drift 并记录原因）："
        + "; ".join(f"{d['field']} expected={d['expected']} actual={d['actual']}"
                    for d in protocol.get("drift") or []),
        stage="protocol-drift", paths=[protocol.get("source")])


# ---------------------------------------------------------------- 消息构造
def case_prompt_view(case: dict) -> dict:
    """把统一 case 转成 round5_prompts 需要的 {question, choices, records}。"""
    return {"question": case["question"], "choices": list(case["choices"]),
            "records": case["records"]}


def direct_messages(case: dict, protocol: dict) -> list[dict]:
    P = protocol["module"]
    user = P.user_with_extra(P.direct_user(case_prompt_view(case),
                                           record_order=case.get("record_order")))
    return [{"role": "system", "content": P.SYSTEM},
            {"role": "user", "content": user}]


def select_messages(case: dict, protocol: dict) -> list[dict]:
    P = protocol["module"]
    order = case.get("record_order") or list(case["records"])
    user = P.user_with_extra(P.select_user(case_prompt_view(case), order))
    return [{"role": "system", "content": P.SYSTEM},
            {"role": "user", "content": user}]


def fixed_evidence_messages(case: dict, protocol: dict) -> list[dict]:
    """固定证据条件：只把允许的已读材料按直给模板给出，禁止任何读取。"""
    P = protocol["module"]
    view = case_prompt_view(case)
    allowed = case.get("fixed_read_ids")
    order = [rid for rid in (case.get("record_order") or list(view["records"]))
             if rid in set(allowed or [])]
    user = P.user_with_extra(P.direct_user(view, record_order=order))
    return [{"role": "system", "content": P.SYSTEM},
            {"role": "user", "content": user}]


def review_message(protocol: dict) -> dict:
    return {"role": "user", "content": protocol["review_user"]}


def messages_for(case: dict, mode: str, protocol: dict) -> list[dict]:
    if case.get("fixed_read_ids"):
        return fixed_evidence_messages(case, protocol)
    if mode == "direct":
        return direct_messages(case, protocol)
    if mode == "select":
        return select_messages(case, protocol)
    raise LoopStudyError(f"未知模式：{mode}", stage="mode")


def prompt_fingerprint(protocol: dict) -> dict:
    return dict(protocol["fingerprint"])


def prompt_text_fingerprint(messages: list[dict]) -> str:
    import json
    return sha256_text(json.dumps(messages, ensure_ascii=False))


def freeze_report(protocol: dict) -> dict:
    """给页面/manifest 用的提示“当时文本 + 摘要”摘要。"""
    return {
        "system": protocol["system"],
        "system_sha256": protocol["system_sha256"],
        "extra": protocol["extra"],
        "extra_sha256": protocol["extra_sha256"],
        "direct_user_tmpl": protocol["direct_user_tmpl"],
        "select_user_tmpl": protocol["select_user_tmpl"],
        "budget_user": protocol["budget_user"],
        "final_format_retry": protocol["final_format_retry"],
        "review_user": protocol["review_user"],
        "review_user_sha256": protocol["review_user_sha256"],
        "fingerprint": protocol["fingerprint"],
        "frozen": protocol["frozen"],
        "frozen_match": protocol["frozen_match"],
        "drift": protocol["drift"],
        "source": protocol["source"],
        "source_sha256": protocol["source_sha256"],
        "system_source": protocol["system_source"],
        "system_source_sha256": protocol["system_source_sha256"],
    }
