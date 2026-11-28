"""把 fwmap 的**生产决策循环**接成被测工具（run_subject 适配器）。

为什么这样接：`fwmap plan` 的决策函数是 `fwmap.agent.loop._decide(state, chat)`
——模型可用就用模型、否则退回 `_heuristic`，返回带 `_source` 的动作。
这里不重写决策，**直接调它**；只做两件适配：

1. 把 bench 的记录 id 映射成 fwmap 眼里的"候选端点"（`/e2`），
   `probe` 动作落到只读后端 `read_record`；
2. 把 fwmap 的产出（读了哪些记录、走了哪个分支）映射成 bench 的提交格式。

因此本适配器的分数标 `adapted`：**决策是生产的，执行是评测器的**。
"""

from __future__ import annotations

import os

from . import SubjectBase

__all__ = ["FwmapAgentSubject"]



def _model_submit(case, read: dict, chat) -> tuple[dict | None, str, str | None]:
    """让模型在**它自己读到的记录**上给出结论与引用。

    返回 `(提交字段 | None, 模型原始回复, 失败原因)`。
    不合规就返回 None —— **不替模型抽取，也不替它删错引**：
    引用了没读过的编号要原样交给评分器判（`citation_not_read`），
    在这里静默过滤会把不合格的提交洗成合格的。
    """
    import json as _json
    import re as _re

    lines = [f"  {rid}: {_json.dumps(rec, ensure_ascii=False)}"
             for rid, rec in read.items()]
    # 格式说明只写字段名、类型与约束，**不出现本批题目的任何答案值**。
    # （早期版本在这里放了 claim="running"/citations=["e3"]/sample_time="10:01:00"，
    #   那正好是 c072 的金标：只要读到了 e3，照抄示例就能"答对"。）
    prompt = ("任务：" + case.task + "\n\n你读到的记录：\n" + "\n".join(lines) +
              "\n\n只输出一个 JSON 对象描述你的结论，不要写解释。字段与类型：\n"
              "  claim        字符串，一个词，只写状态值本身（不要整句）\n"
              "  citations    字符串数组，元素必须是上面出现过的记录编号，至少一个\n"
              "  subject      字符串，题目里被问的对象\n"
              "  sample_time  字符串，题目里被问的采样时刻\n"
              "各项的值依据题目和你读到的记录填写，不要照抄这段说明。")
    # 合法取值集合是题型的一部分（相当于选项），必须给出：
    # 不给的话模型会写 "可以"/"false"/"yes" 这类词，成绩就被格式问题拖住了。
    allowed = [str(c).strip() for c in (case.claims or []) if str(c).strip()]
    if allowed:
        prompt += "\nclaim 必须**恰好等于**下面某一个值（其它写法一律无效）：\n  " + \
                  " | ".join(allowed)
    try:
        reply = chat([{"role": "user", "content": prompt}], max_new_tokens=160) or ""
    except Exception as exc:                                  # noqa: BLE001
        return None, "", f"chat_error:{type(exc).__name__}"
    m = _re.search(r"\{.*\}", reply, _re.S)
    if not m:
        return None, reply, "no_json_object"
    try:
        obj = _json.loads(m.group(0))
    except ValueError:
        return None, reply, "invalid_json"
    if not isinstance(obj, dict):
        return None, reply, "not_an_object"
    claim = str(obj.get("claim") or "").strip()
    # 严格契约：claim 必须是单个词。整句不算数 —— 不替模型做抽取，避免把
    # "模型说对了"和"适配器猜对了"混起来。
    if len(claim.split()) != 1:
        return None, reply, "claim_not_single_word"
    cites = [str(c).strip() for c in (obj.get("citations") or []) if str(c).strip()]
    if not claim or not cites:
        return None, reply, "missing_claim_or_citations"
    return ({"claim": claim, "citations": cites[:4],
             "subject": obj.get("subject") or None,
             "sample_time": obj.get("sample_time") or None}, reply, None)

class FwmapAgentSubject(SubjectBase):
    subject_id = "fwmap-agent"
    version = "0.1.0"
    capability = "record-triage"
    requires = "fwmap（本仓库）"
    supports_interactive = True

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            from fwmap.agent import loop  # noqa: F401
            return True, ""
        except Exception as exc:                             # noqa: BLE001
            return False, f"导入 fwmap.agent.loop 失败：{type(exc).__name__}"

    def info(self) -> dict:
        """在清单里记下**配置的是哪份权重** —— 光有 subject_id 无法证明跑的是哪个模型。"""
        base = super().info()
        try:
            from fwmap.agent import llm
            if llm.endpoint():
                base["llm"] = {"mode": "endpoint", "endpoint": llm.endpoint()}
            else:
                path = llm.find_model(None)
                base["llm"] = {"mode": "local", "path": path,
                               "weights_gb": round(llm.model_size_gb(path), 2)}
            base["strict"] = os.environ.get("FWMAP_LLM_STRICT") == "1"
        except Exception:                                    # noqa: BLE001
            pass
        return base

    def inspect_elf(self, data: bytes) -> dict:              # 不声明 elf-meta 能力
        return {"ok": False, "error": "unsupported", "fields": {}}

    # ------------------------------------------------------------------
    def run_interactive(self, case, backend, limits: dict, chat=None) -> dict:
        """返回 {events, submission, stop_reason, decisions, tool_calls}。"""
        from fwmap.agent import loop

        ids = [c["id"] for c in case.catalog]
        # 公开字段原样交给决策循环：题干、候选顺序、每条记录的类型。
        # 评测要求两组在看同样的信息下选择——只给编号等于让模型瞎猜。
        cand_meta = {f"/{c['id']}": [str(c.get("type") or "")]
                     for c in case.catalog}
        state = {
            "binary": "bench-subject", "rootfs": None, "arch": "",
            "task": case.task,
            "routes": len(ids), "handlers": 0,
            "history": [{"action": "pages", "ok": True},
                        {"action": "routes", "ok": True}],
            "budget": limits["decisions"],
            "candidates": [f"/{i}" for i in ids],
            "probed": {}, "cand_meta": cand_meta, "evidence": {},
            "probe_ready": True, "rejects": [], "last_reject": "",
            "anonymize": False, "model_enabled": chat is not None,
            "findings": [], "alias": {},
        }

        events, submission = [], None
        stop_reason, used_tools = "budget_exhausted", 0
        for step in range(1, limits["decisions"] + 1):
            state["budget"] = limits["decisions"] - step + 1
            act = loop._decide(state, chat)                  # ← 生产决策
            src = act.pop("_source", "model")
            mode = act.pop("_mode", "action")
            why = str(act.get("why") or "")

            if act.get("action") == "done":
                events.append({"type": "decision", "action": "done",
                               "proposed_by": src, "executed_by_policy": src,
                               "fallback_reason": why or None, "mode": mode})
                stop_reason = "done"
                break

            if act.get("action") != "probe":
                # 生产循环还能选 pages/routes；bench 只有只读记录，记下来不执行
                events.append({"type": "decision",
                               "action": str(act.get("action")),
                               "proposed_by": src, "executed_by_policy": None,
                               "fallback_reason": "unsupported_action_by_bench",
                               "mode": mode})
                continue

            if used_tools >= limits["tool_calls"]:
                events.append({"type": "decision", "action": "probe",
                               "proposed_by": src, "executed_by_policy": None,
                               "fallback_reason": "tool_budget_exhausted"})
                continue

            uri = str(act["args"].get("uri"))
            rid = uri.lstrip("/")
            result = backend.dispatch({"tool": "read_record", "id": rid})
            used_tools += 1
            events.append({"type": "decision", "action": f"read:{rid}",
                           "proposed_by": src, "executed_by_policy": src,
                           "mode": mode})
            events.append({"type": "tool_result", "tool": "read_record",
                           "ok": bool(result.get("ok")),
                           "evidence_ids": result.get("evidence_ids") or [],
                           "error": result.get("error"),
                           "content": result.get("content")})
            if result.get("ok"):
                rec = result.get("content") or {}
                state["probed"][uri] = "read"
                state["evidence"][uri] = {"verdict": "read", "len": 1,
                                          "status": None,
                                          "snippet": str(rec.get("message") or "")[:40]}

        # 输出映射：谁读过、哪条记录的主体与任务一致，就按它作答
        read = {e["evidence_ids"][0]: e.get("content") or {}
                for e in events if e["type"] == "tool_result" and e.get("ok")}
        claim, cites, subject, when = None, [], None, None
        for rid, rec in read.items():
            subj = str(rec.get("subject") or "")
            if rec.get("state") and subj and subj in case.task:
                claim, cites, subject = rec["state"], [rid], subj
                when = rec.get("sample_time")
                break
        # 如果配置要求"自己提交结论"，就让模型在读过的材料上下判断；
        # 否则退回适配器按任务主体匹配（并如实标注）。
        model_error = None
        if chat is not None and str(limits.get("submit") or "") == "model":
            got, raw, model_error = _model_submit(case, read, chat)
            # 模型失败与系统最终结果分开记：这条事件只描述"模型这次提交没被采纳"。
            events.append({"type": "submission_attempt", "by": "model",
                           "ok": got is not None, "error": model_error,
                           "raw_reply": (raw or "")[-600:]})
            if got:
                submission = {"outcome": "answered", **got,
                              "claim_source": "model"}
                events.append({"type": "submission", "submission": submission,
                               "proposed_by": "model"})
                n_decisions = sum(1 for e in events if e["type"] == "decision")
                n_model = sum(1 for e in events if e["type"] == "decision"
                              and e.get("proposed_by") == "model")
                return {"events": events, "submission": submission,
                        "stop_reason": stop_reason, "decisions": n_decisions,
                        "model_proposals": n_model, "tool_calls": used_tools}

        # **结论由适配器生成**：被测循环只负责选读哪条记录。
        # 这一点必须显式标注，否则会被读成"模型自己形成了结论"。
        submission = ({"outcome": "answered", "claim": claim, "subject": subject,
                       "sample_time": when, "citations": cites,
                       "claim_source": "adapter"}
                      if claim else
                      {"outcome": "abstained", "claim": None, "subject": None,
                       "sample_time": None, "citations": [],
                       "claim_source": "adapter"})
        events.append({"type": "submission", "submission": submission,
                       "proposed_by": "adapter",
                       "model_attempt_failed": model_error,
                       "note": "结论与引文由适配器按任务主体匹配生成，非模型判断"})
        # 决策成本按 decision 事件重算，不能用事件总数
        n_decisions = sum(1 for e in events if e["type"] == "decision")
        n_model = sum(1 for e in events if e["type"] == "decision"
                      and e.get("proposed_by") == "model")
        return {"events": events, "submission": submission,
                "stop_reason": stop_reason,
                "decisions": n_decisions,
                "model_proposals": n_model,
                "tool_calls": used_tools}
