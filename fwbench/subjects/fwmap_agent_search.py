"""同 `fwmap-agent`，但多一个只读检索入口，并把"检索唯一命中必须读取"做成**协议约束**。

与 `fwmap-agent` 的差别只有两点：

1. 第一步可以让模型选 `search(subject, sample_time)`（只搜本题目录、计 1 次调用、不返回正文）；
2. 检索若**唯一命中**，第二次调用**强制读取该编号**——不看模型怎么答，也不给它"再检索一次"
   的机会。这一条不靠提示词，靠代码，所以两代模型在同一根轨道上比较。

结论与引用仍由 `_model_submit` 生成；不合规则退回适配器并如实标注 `claim_source=adapter`。
"""

from __future__ import annotations

import json
import re

from . import SubjectBase
from .fwmap_agent import FwmapAgentSubject, _model_submit

__all__ = ["FwmapAgentSearchSubject"]


class FwmapAgentSearchSubject(FwmapAgentSubject):
    subject_id = "fwmap-agent-search"
    version = "0.1.0"
    capability = "record-triage"
    requires = "fwmap（本仓库）"
    supports_interactive = True

    # ------------------------------------------------------------------
    @staticmethod
    def _ask(case, read: dict, hits, left: int, chat) -> dict | None:
        """窄问题：下一步是 search 还是 read。答不成就返回 None（这次算白费）。"""
        if chat is None:
            return None
        cands = "\n".join(f"  {c['id']}: {c['type']}" for c in case.catalog)
        seen = "\n".join(f"  {rid}: {json.dumps(rec, ensure_ascii=False)}"
                         for rid, rec in read.items()) or "  （还没读）"
        block = ""
        if hits is not None:
            block = (f"\n上一次检索命中：{'、'.join(hits) or '（无）'}\n"
                     "（要拿到正文必须读取其中一条）\n")
        prompt = (
            f"任务：{case.task}\n\n候选记录（编号: 类型）：\n{cands}\n\n"
            f"已读到的记录：\n{seen}\n{block}"
            f"\n还能调用 {left} 次工具。可用动作：\n"
            "  search —— 按主体与采样时刻联合检索（只返回编号，不返回正文）\n"
            "  read   —— 读取某条记录的正文\n"
            "只输出一个 JSON：\n"
            '  {"action": "search", "subject": "...", "sample_time": "..."}\n'
            '  {"action": "read", "id": "..."}')
        try:
            reply = chat([{"role": "user", "content": prompt}], max_new_tokens=120) or ""
        except Exception:                                    # noqa: BLE001
            return None
        m = re.search(r"\{.*\}", reply, re.S)
        if not m:
            return None
        try:
            obj = json.loads(m.group(0))
        except ValueError:
            return None
        if not isinstance(obj, dict) or obj.get("action") not in ("search", "read"):
            return None
        return obj

    # ------------------------------------------------------------------
    def run_interactive(self, case, backend, limits: dict, chat=None) -> dict:
        events, read = [], {}
        catalog_ids = [c["id"] for c in case.catalog]
        max_calls = int(limits["tool_calls"])
        calls = 0
        hits = None

        def _read(rid: str, by: str, note: str | None = None) -> None:
            nonlocal calls
            res = backend.dispatch({"tool": "read_record", "id": rid})
            calls += 1
            ev = {"type": "decision", "action": f"read:{rid}",
                  "proposed_by": by, "executed_by_policy": by}
            if note:
                ev["note"] = note
            events.append(ev)
            events.append({"type": "tool_result", "tool": "read_record",
                           "ok": bool(res.get("ok")),
                           "evidence_ids": res.get("evidence_ids") or [],
                           "error": res.get("error"),
                           "content": res.get("content")})
            if res.get("ok"):
                read[rid] = res.get("content") or {}

        while calls < max_calls:
            # 协议约束：检索唯一命中 -> 直接读，不给模型"再检索一次"的机会
            if hits and len(hits) == 1 and hits[0] not in read:
                _read(hits[0], "protocol", "检索唯一命中，按协议强制读取")
                continue

            act = self._ask(case, read, hits, max_calls - calls, chat)
            if act is None:
                events.append({"type": "decision", "action": "invalid_action",
                               "proposed_by": "model", "executed_by_policy": None,
                               "fallback_reason": "action_not_parsable"})
                break

            if act["action"] == "search":
                res = backend.dispatch({
                    "tool": "search_records",
                    "subject": str(act.get("subject") or ""),
                    "sample_time": str(act.get("sample_time") or ""),
                    "catalog": catalog_ids,
                })
                calls += 1
                hits = res.get("hits") or []
                events.append({"type": "decision", "action": "search",
                               "proposed_by": "model", "executed_by_policy": "model",
                               "search_subject": str(act.get("subject") or ""),
                               "search_time": str(act.get("sample_time") or ""),
                               "hits": hits})
                continue

            rid = str(act.get("id") or "")
            if rid not in catalog_ids:
                events.append({"type": "decision", "action": f"read:{rid}",
                               "proposed_by": "model", "executed_by_policy": None,
                               "fallback_reason": "id_not_in_catalog"})
                break
            _read(rid, "model")

        # ---- 提交：与 fwmap-agent 完全相同的口径 ----
        model_error = None
        if chat is not None and str(limits.get("submit") or "") == "model":
            got, raw, model_error = _model_submit(case, read, chat)
            events.append({"type": "submission_attempt", "by": "model",
                           "ok": got is not None, "error": model_error,
                           "raw_reply": (raw or "")[-600:]})
            if got:
                submission = {"outcome": "answered", **got, "claim_source": "model"}
                events.append({"type": "submission", "submission": submission,
                               "proposed_by": "model"})
                return self._out(events, submission, calls)

        claim, cites, subject, when = None, [], None, None
        for rid, rec in read.items():
            subj = str(rec.get("subject") or "")
            if rec.get("state") and subj and subj in case.task:
                claim, cites, subject = rec["state"], [rid], subj
                when = rec.get("sample_time")
                break
        submission = ({"outcome": "answered", "claim": claim, "subject": subject,
                       "sample_time": when, "citations": cites,
                       "claim_source": "adapter"}
                      if claim else
                      {"outcome": "abstained", "claim": None, "citations": [],
                       "claim_source": "adapter"})
        events.append({"type": "submission", "submission": submission,
                       "proposed_by": "adapter",
                       "model_attempt_failed": model_error,
                       "note": "结论与引文由适配器按任务主体匹配生成，非模型判断"})
        return self._out(events, submission, calls)

    @staticmethod
    def _out(events, submission, calls) -> dict:
        n_dec = sum(1 for e in events if e["type"] == "decision")
        n_model = sum(1 for e in events
                      if e["type"] == "decision" and e.get("proposed_by") == "model")
        return {"events": events, "submission": submission,
                "stop_reason": "submitted", "decisions": n_dec,
                "model_proposals": n_model, "tool_calls": calls}
