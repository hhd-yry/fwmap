# -*- coding: utf-8 -*-
"""独立评分层：R5 历史口径复算 + R6 严格口径。

两种口径（必须分清）：
- ``historical``（R5 发布口径）：structure = claim 正确 + citations 恰好一套充分集且
  全部已读 + reason 非空；joint = structure 且理由分 == 2。
  **R5 的 round5_score.py 没有把 strict_json_ok 计入**（本工具实测：若加入 strict
  门槛，base 的联合通过会从 35 降到 7）。历史回放必须用该口径才能与
  acceptance/scores.json 逐项相等。
- ``r6-strict``（任务书第 6 页口径）：结构通过沿用原口径；严格联合通过额外要求
  最终回复严格合法（strict_json_ok）。理由分由外部 CSV 注入；未注入时明确标注“未评”，
  joint 记为 null，不做 0 分处理。

输出：
- ``score-detail.json``：逐 run 评分明细（供 compare.py 渲染）
- ``metrics.json``：R6 指标（结构通过/严格联合通过/读齐率/首答合法率/无依据断言/
  改对改错均对均错/整组/耗时中位与 P95/峰值显存/终止原因/未评占位说明）
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path

from . import (LoopStudyError, configure_stdio, dump_json_atomic, load_json,
               median, now_iso, quantile, sha256_file, sha256_json,
               short_path)
from . import cases as C

SCORING_MODES = ("historical", "r6-strict")


# ---------------------------------------------------------------- 严格 JSON
def json_obj(text):
    """与 fwmap.special_review.round5_run.json_obj 一致的提取器（逐字复用逻辑）。"""
    i = text.find("{")
    while i >= 0:
        depth = 0
        for j in range(i, len(text)):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[i:j + 1])
                    except ValueError:
                        break
        i = text.find("{", i + 1)
    return None


def strict_json_check(raw) -> dict:
    """与 R5 round5_run.strict_json_check 同构：整段回复必须是单个 JSON 对象。"""
    if not isinstance(raw, str):
        raw = "" if raw is None else str(raw)
    stripped = raw.strip()
    obj, extra = None, stripped
    try:
        obj = json.loads(stripped)
        extra = ""
    except ValueError:
        obj = json_obj(stripped)
        if obj is not None:
            s = json.dumps(obj, ensure_ascii=False)
            extra = stripped.replace(s, "", 1).strip()
    missing = []
    if not isinstance(obj, dict):
        missing = ["<no_object>"]
    else:
        if not isinstance(obj.get("claim"), str) or not obj.get("claim"):
            missing.append("claim")
        if not isinstance(obj.get("citations"), list):
            missing.append("citations")
        if not isinstance(obj.get("reason"), str) or not obj.get("reason"):
            missing.append("reason")
    return {"strict_json_ok": bool(obj is not None and not extra and not missing),
            "json_extra_text": bool(extra), "json_missing_fields": missing,
            "parsed": obj}


def final_problem(obj, *, strict: bool, choices, read_ids) -> str:
    """与 fwmap.special_review._final_problem 一致；返回空串表示合法。"""
    if not isinstance(obj, dict):
        return "不是 JSON 对象"
    if strict:
        return "回复里带有多余正文，必须只输出一个 JSON 对象"
    claim = obj.get("claim")
    if not isinstance(claim, str) or not claim:
        return "缺少 claim"
    if claim not in choices:
        return "claim 不是本题选项原文"
    cites = obj.get("citations")
    if not isinstance(cites, list) or not cites:
        return "缺少 citations"
    if any(not isinstance(c, str) for c in cites):
        return "citations 必须是记录 ID 列表"
    if any(c not in read_ids for c in cites):
        return "citations 包含未读材料 ID"
    reason = obj.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return "reason 不能为空"
    return ""


# ---------------------------------------------------------------- 理由分注入
def load_reason_scores(csv_path, map_path=None) -> tuple[dict, dict]:
    """外部理由分 CSV -> {(condition,dataset,case,mode): int|None}；返回 (scores, meta)。

    兼容两种 CSV：
    1) 带 condition/dataset/item_id/mode 列（R6 盲评导出）；
    2) R5 风格 answer_id + final_score，配 ``_sealed/map.json`` 映射。
    final_score 为空 -> None（未评）。
    """
    p = Path(csv_path)
    if not p.is_file():
        raise LoopStudyError(f"理由分 CSV 不存在：{p}", stage="reason-csv",
                             paths=[p])
    rows = list(csv.DictReader(p.open(encoding="utf-8-sig")))
    if not rows:
        raise LoopStudyError(f"理由分 CSV 为空：{p}", stage="reason-csv",
                             paths=[p])
    cols = set(rows[0].keys())
    scores: dict = {}
    meta = {"source": str(p.resolve()), "sha256": sha256_file(p),
            "n_rows": len(rows), "mapping": None, "style": None,
            "scored": 0, "unscored": 0, "loaded": True,
            "placeholder": False}

    def _int_or_none(v):
        if v is None:
            return None
        s = str(v).strip()
        if s == "" or s.lower() in ("na", "n/a", "null", "none", "未评"):
            return None
        try:
            return int(float(s))
        except ValueError:
            return None

    if {"condition", "dataset", "item_id", "mode"} <= cols:
        meta["style"] = "long"
        for r in rows:
            key = (r["condition"], r["dataset"], r["item_id"], r["mode"])
            val = _int_or_none(r.get("final_score") if "final_score" in cols
                               else r.get("reason_score") if "reason_score" in cols
                               else r.get("score"))
            scores[key] = val
            meta["scored" if val is not None else "unscored"] += 1
        return scores, meta

    if "answer_id" not in cols:
        raise LoopStudyError(
            f"理由分 CSV 缺少所需列（需要 answer_id 或 condition/dataset/item_id/mode）：{p}",
            stage="reason-csv", paths=[p])
    if map_path is None:
        guess = p.parent / "_sealed" / "map.json"
        map_path = guess if guess.is_file() else None
    if map_path is None:
        raise LoopStudyError(
            f"理由分 CSV 是 answer_id 风格，但找不到映射 map.json：{p}",
            stage="reason-csv", paths=[p])
    mapping = load_json(map_path)
    meta["mapping"] = {"path": str(Path(map_path).resolve()),
                       "sha256": sha256_file(map_path), "n": len(mapping)}
    meta["style"] = "answer_id"
    for r in rows:
        aid = r["answer_id"]
        m = mapping.get(aid)
        if not isinstance(m, dict):
            continue
        key = (m.get("condition"), m.get("dataset"),
               m.get("item_id"), m.get("mode"))
        val = _int_or_none(r.get("final_score"))
        scores[key] = val
        meta["scored" if val is not None else "unscored"] += 1
    return scores, meta


# ---------------------------------------------------------------- 逐 run 评分
def _norm_final(rec) -> dict:
    final = rec.get("final")
    return final if isinstance(final, dict) else {}


def _observed_visible(rec, case, mode) -> set:
    if mode == "direct" or case.get("fixed_read_ids"):
        return set(case["records"].keys())
    return set(rec.get("visible") or [])


def score_run(rec: dict, case: dict, key: dict | None, *, reason_score,
              require_strict_json: bool = False,
              blind_held_out: bool | None = None) -> dict:
    """按统一 case/键给一条 run 评分；返回 R5 同名字段 + R6 附加字段。"""
    dataset = case["dataset"]
    mode = rec["mode"]
    final = _norm_final(rec)
    claim = final.get("claim")
    cites = [c for c in (final.get("citations") or []) if isinstance(c, str)]
    visible = _observed_visible(rec, case, mode)
    reads = [c for c in (rec.get("reads") or []) if isinstance(c, str)]
    strict_ok = bool(rec.get("strict_json_ok"))
    reason_nonempty = bool(str(final.get("reason", "")).strip())
    held_out = (case.get("source", {}) or {}).get("held_out") if blind_held_out is None \
        else blind_held_out
    scored = key is not None and bool(key.get("sufficient_evidence_sets"))
    row = {
        "run_id": rec.get("run_id") or rec.get("resume_key"),
        "resume_key": rec.get("resume_key"),
        "condition": rec.get("condition"),
        "dataset": dataset,
        "case_id": rec.get("case_id") or case["case_id"],
        "item_id": rec.get("item_id") or rec.get("case_id") or case["case_id"],
        "group_id": case.get("group_id"),
        "mode": mode,
        "claim": claim,
        "citations": cites,
        "visible": sorted(visible),
        "reads": reads,
        "termination": rec.get("termination"),
        "steps": rec.get("steps"),
        "total_latency_s": rec.get("total_latency_s"),
        "total_new_tokens": rec.get("total_new_tokens"),
        "strict_json_ok": strict_ok,
        "reason_nonempty": reason_nonempty,
        "held_out": bool(held_out) if held_out is not None else False,
        "scored": scored,
        "expected": (key or {}).get("expected"),
        "acceptable_claims": (key or {}).get("acceptable_claims") or [],
        "sufficient_evidence_sets": (key or {}).get("sufficient_evidence_sets") or [],
        "key_note": (key or {}).get("score_note"),
        "reason_score": reason_score,
        "structure_pass": None,
        "strict_structure_pass": None,
        "joint_pass": None,
        "joint_pass_historical": None,
        "joint_pass_strict": None,
        "claim_ok": None,
        "citation_ok": None,
        "missing_read": [],
        "read_but_uncited": [],
        "extra": [],
        "ungrounded": [],
        "first_answer_legal": first_answer_legal(rec, case),
    }
    if not scored:
        return row
    claims = key.get("acceptable_claims") or [key.get("expected")]
    sets = [set(s) for s in key["sufficient_evidence_sets"]]
    claim_ok = claim in claims
    citation_ok = any(set(cites) == s for s in sets) and set(cites) <= visible
    structure = bool(claim_ok and citation_ok and reason_nonempty)
    # Explain against one attainable alternative. min keeps the key order on
    # ties. An exact visible citation set always wins with distance (0, 0).
    cited = set(cites)
    primary = min(sets, key=lambda s: (len(s - visible), len(s ^ cited)))
    joint_hist = (None if reason_score is None
                  else bool(structure and reason_score == 2))
    strict_structure = bool(structure and strict_ok)
    joint_strict = (None if reason_score is None
                    else bool(strict_structure and reason_score == 2))
    # R6-25：宿主/后端错误或超时的 run 一律按失败计（即使残存 draft final
    # 字段看起来合法，也不能回退成通过）；原始终止原因保留在 termination。
    termination = str(rec.get("termination") or "")
    forced_fail = termination in ("host_error", "backend_error", "timeout")
    if forced_fail:
        structure = False
        strict_structure = False
        joint_hist = False
        joint_strict = False
    row.update({
        "claim_ok": bool(claim_ok),
        "citation_ok": bool(citation_ok),
        "structure_pass": structure,                 # R5 原口径（不含 strict_json）
        "strict_structure_pass": strict_structure,   # 任务书“严格合法”口径
        "joint_pass": joint_hist if not require_strict_json else joint_strict,
        "joint_pass_historical": joint_hist,
        "joint_pass_strict": joint_strict,
        "forced_fail": forced_fail,
        "forced_fail_reason": ("termination=" + termination
                               if forced_fail else None),
        "diagnostic_evidence_set": sorted(primary),
        "missing_read": sorted(primary - visible),
        "read_but_uncited": sorted((primary & visible) - cited),
        "extra": sorted(cited - primary),
        "ungrounded": sorted(c for c in set(cites) if c not in visible),
    })
    return row


def first_answer_legal(rec: dict, case: dict) -> bool | None:
    """首份“提交答案”是否严格合法；没提交过答案返回 False。

    审计 P1-3：read_ids 必须按模式取可见集合——direct/fixed 可见全部登记材料，
    选读模式取当时可见（visible，回退 reads）。旧实现只用 rec.reads，
    导致直给/固定证据的首答合法率恒为 0。
    """
    choices = case.get("choices") or []
    mode = rec.get("mode")
    if mode == "direct" or case.get("fixed_read_ids"):
        fixed = case.get("fixed_read_ids")
        if fixed:
            read_ids = {str(x) for x in fixed}
        else:
            read_ids = set(case.get("records", {}).keys())
    else:
        read_ids = set(norm_reads(rec.get("visible") or []))
        if not read_ids:
            read_ids = set(norm_reads(rec.get("reads") or []))
    events = rec.get("events") or []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        parsed = ev.get("parsed")
        if not isinstance(parsed, dict) or "claim" not in parsed:
            continue
        raw = ev.get("raw")
        check = strict_json_check(raw)
        if not check["strict_json_ok"]:
            return False
        return final_problem(check["parsed"], strict=False,
                             choices=choices, read_ids=read_ids) == ""
    return False


def norm_reads(reads) -> list[str]:
    out = []
    for r in reads or []:
        if isinstance(r, str) and r not in out:
            out.append(r)
    return out


def _r5_key_view(key: dict) -> dict:
    """R5 评分对 old16 用 [expected] 作为可接受结论、required_ids 作为唯一充分集。"""
    return key


# ---------------------------------------------------------------- R5 复算汇总
def summarize_r5(scored: list[dict]) -> dict:
    """与 acceptance/round5_score.py 的 summarize() 逐字段同构（历史回放用）。"""
    out: dict = {}
    datasets = sorted({x["dataset"] for x in scored})
    for dataset in datasets:
        rs = [x for x in scored if x["dataset"] == dataset]
        out[dataset] = OrderedDict()
        for mode in ("direct", "select"):
            m = [x for x in rs if x["mode"] == mode]
            if not m:
                continue
            joint_all = [x["joint_pass"] for x in m]
            out[dataset][mode] = {
                "n": len(m),
                "structure_pass": sum(1 for x in m if x["structure_pass"]),
                "joint_pass": (None if all(x is None for x in joint_all)
                               else sum(1 for x in joint_all if x)),
                "reason0": sum(1 for x in m if x["reason_score"] == 0),
                "mean_latency_s": round(
                    sum(float(x["total_latency_s"] or 0) for x in m) / len(m), 2),
            }
    groups = defaultdict(lambda: defaultdict(dict))
    for x in scored:
        if x["dataset"] != "blind":
            continue
        gid = str(x["item_id"]).rsplit("-", 1)[0]
        groups[gid][x["item_id"]][x["mode"]] = x
    strict = []
    for gid, gitems in groups.items():
        ok = len(gitems) == 2 and all(
            v.get("direct") and v.get("select")
            and bool(v["direct"]["joint_pass"]) and bool(v["select"]["joint_pass"])
            for v in gitems.values())
        strict.append({"group": gid, "strict_joint": bool(ok),
                       "held_out": any(r["held_out"]
                                       for modes in gitems.values()
                                       for r in modes.values())})
    out["strict_groups"] = sum(1 for g in strict if g["strict_joint"])
    out["strict_groups_main"] = sum(1 for g in strict
                                    if g["strict_joint"] and not g["held_out"])
    out["strict_groups_held_out"] = sum(1 for g in strict
                                        if g["strict_joint"] and g["held_out"])
    out["groups"] = len(strict)
    out["group_detail"] = strict
    out["unsupported_assertions"] = sum(1 for x in scored
                                        if x["reason_score"] == 0)
    sel = [x for x in scored if x["dataset"] == "blind" and x["mode"] == "select"]
    hit = [x for x in sel
           if any(set(s) <= set(x["reads"])
                  for s in x["sufficient_evidence_sets"])]
    out["retrieval"] = {
        "n": len(sel), "hit": len(hit),
        "read_complete_joint": sum(1 for x in hit if x["joint_pass"]),
        "read_complete_structure": sum(1 for x in hit if x["structure_pass"]),
    }
    out["terminations"] = dict(Counter(x["termination"] for x in scored))
    return out


def gate_from_summary(summary: dict) -> dict:
    """与 round5_score.py 的 gate 逐字段同构。"""
    if "base" not in summary or "candidate" not in summary:
        raise LoopStudyError("gate 需要 base 与 candidate 两个条件",
                             stage="gate")
    b, c = summary["base"], summary["candidate"]
    gate = {
        "criterion_1_extra_complete_groups": {
            "base_main": b["strict_groups_main"],
            "candidate_main": c["strict_groups_main"],
            "base_all": b["strict_groups"], "candidate_all": c["strict_groups"],
            "required": "候选主组 - 对照主组 >= +2",
            "pass": c["strict_groups_main"] - b["strict_groups_main"] >= 2,
        },
        "criterion_2_old16_structure_not_lower": {
            "base": {"direct": b["old16"]["direct"]["structure_pass"],
                     "select": b["old16"]["select"]["structure_pass"]},
            "candidate": {"direct": c["old16"]["direct"]["structure_pass"],
                          "select": c["old16"]["select"]["structure_pass"]},
            "pass": (c["old16"]["direct"]["structure_pass"]
                     >= b["old16"]["direct"]["structure_pass"]
                     and c["old16"]["select"]["structure_pass"]
                     >= b["old16"]["select"]["structure_pass"]),
        },
        "criterion_3_unsupported_not_more": {
            "base": b["unsupported_assertions"],
            "candidate": c["unsupported_assertions"],
            "pass": c["unsupported_assertions"] <= b["unsupported_assertions"],
        },
    }
    gate["all_pass"] = all(v["pass"] for v in gate.values()
                           if isinstance(v, dict) and "pass" in v)
    return gate


# ---------------------------------------------------------------- 通用评估
def evaluate_rows(rows: list[dict], cases: list[dict], keys: dict,
                  reason_scores: dict, *, require_strict_json: bool = False,
                  conditions=None) -> dict:
    """rows 需要有 condition/case_id/mode/final/reads/visible/strict_json_ok/..."""
    case_index = C.case_by_id(cases)
    conditions = conditions or list(dict.fromkeys(r["condition"] for r in rows))
    per_run: dict = {cond: [] for cond in conditions}
    for rec in rows:
        case = case_index.get(rec.get("case_id"))
        if case is None:
            raise LoopStudyError(f"run 的 case_id 不在用例集：{rec.get('case_id')}",
                                 stage="score", paths=[rec.get("resume_key")])
        key = keys.get(case["case_id"])
        rs = reason_scores.get((rec["condition"], case["dataset"],
                                case["case_id"], rec["mode"]))
        per_run.setdefault(rec["condition"], []).append(
            score_run(rec, case, key, reason_score=rs,
                      require_strict_json=require_strict_json))
    return per_run


def _condition_metrics(scored: list[dict], planned_keys: set, found_keys: set,
                       *, require_strict_json: bool, vram: dict | None,
                       reason_loaded: bool) -> dict:
    datasets = sorted({x["dataset"] for x in scored})
    cond = scored[0]["condition"] if scored else None
    out = {
        "condition": cond,
        "n_runs": len(scored),
        "n_planned": len(planned_keys),
        "missing_run_keys": sorted(planned_keys - found_keys),
        "datasets": {}, "terminations": dict(Counter(x["termination"] for x in scored)),
        "unsupported_assertions": sum(1 for x in scored if x["reason_score"] == 0),
        "ungrounded_citations": sum(1 for x in scored if x["ungrounded"]),
        "unscored_no_key": sum(1 for x in scored if not x["scored"]),
        "strict_legal_runs": sum(1 for x in scored if x["strict_json_ok"]),
        "first_answer_legal_runs": sum(1 for x in scored
                                       if x["first_answer_legal"]),
        "structure_pass_total": sum(1 for x in scored if x["structure_pass"]),
        "joint_pass_historical_total": (None if not reason_loaded else
                                        sum(1 for x in scored
                                            if x["joint_pass_historical"])),
        "joint_pass_strict_total": (None if not reason_loaded else
                                    sum(1 for x in scored
                                        if x["joint_pass_strict"])),
        "latency": {
            "median_s": median([x["total_latency_s"] for x in scored]),
            "p95_s": quantile([x["total_latency_s"] for x in scored], 0.95),
            "median_by_dataset_mode": {},
        },
        "vram_peak": vram,
    }
    for dataset in datasets:
        ds = [x for x in scored if x["dataset"] == dataset]
        dsm = {"n_runs": len(ds), "modes": {}, "groups": None,
               "retrieval": None}
        for mode in ("direct", "select"):
            m = [x for x in ds if x["mode"] == mode]
            if not m:
                continue
            dsm["modes"][mode] = {
                "n": len(m),
                "structure_pass": sum(1 for x in m if x["structure_pass"]),
                "strict_legal": sum(1 for x in m if x["strict_json_ok"]),
                "joint_pass_historical": (None if not reason_loaded else
                                          sum(1 for x in m
                                              if x["joint_pass_historical"])),
                "joint_pass_strict": (None if not reason_loaded else
                                      sum(1 for x in m
                                          if x["joint_pass_strict"])),
                "unscored_no_key": sum(1 for x in m if not x["scored"]),
                "first_answer_legal": sum(1 for x in m if x["first_answer_legal"]),
                "terminations": dict(Counter(x["termination"] for x in m)),
                "latency": {
                    "median_s": median([x["total_latency_s"] for x in m]),
                    "p95_s": quantile([x["total_latency_s"] for x in m], 0.95),
                },
            }
            out["latency"]["median_by_dataset_mode"][f"{dataset}:{mode}"] = \
                dsm["modes"][mode]["latency"]["median_s"]
        # 整组通过：组内所有题、所有出现的模式都通过（严格口径优先）
        joint_field = "joint_pass_strict" if require_strict_json else \
            "joint_pass_historical"
        groups = defaultdict(list)
        for x in ds:
            if x.get("group_id"):
                groups[x["group_id"]].append(x)
        detail = []
        for gid, items in groups.items():
            case_ids = {x["case_id"] for x in items}
            modes_seen = {x["mode"] for x in items}
            ok = all(bool(x[joint_field]) for x in items) if reason_loaded else None
            complete = (all(any(x["case_id"] == cid and x["mode"] == mode
                                for x in items)
                            for cid in case_ids)
                        and len(case_ids) >= 2)
            detail.append({"group": gid, "n_cases": len(case_ids),
                           "modes": sorted(modes_seen),
                           "complete": bool(complete),
                           "pass": (bool(ok) if ok is not None else None),
                           "held_out": any(x["held_out"] for x in items)})
        dsm["groups"] = {
            "n_groups": len(groups),
            "n_groups_complete": sum(1 for g in detail if g["complete"]),
            "pass": (None if not reason_loaded
                     else sum(1 for g in detail if g["pass"])),
            "held_out_pass": (None if not reason_loaded
                              else sum(1 for g in detail
                                       if g["pass"] and g["held_out"])),
            "held_out": sum(1 for g in detail if g["held_out"]),
            "detail": detail,
        }
        # 读齐率
        sel = [x for x in ds if x["mode"] == "select" and x["scored"]]
        if sel:
            hits = [x for x in sel
                    if any(set(s) <= set(x["reads"])
                           for s in x["sufficient_evidence_sets"])]
            dsm["retrieval"] = {
                "n": len(sel), "hit": len(hits),
                "rate": round(len(hits) / len(sel), 4),
                "read_complete_joint": (None if not reason_loaded else
                                        sum(1 for x in hits
                                            if x[joint_field])),
                "read_complete_structure": sum(1 for x in hits
                                               if x["structure_pass"]),
            }
        out["datasets"][dataset] = dsm
    return out


def paired_changes(scored_a: list[dict], scored_b: list[dict], *,
                   joint_field: str = "joint_pass_strict") -> dict:
    """改对/改错/均对/均错：按 (dataset,case,mode) 配对，只在两侧都存在的题上算。"""
    def index(rows):
        return {(x["dataset"], x["case_id"], x["mode"]): x for x in rows}
    ia, ib = index(scored_a), index(scored_b)
    keys = sorted(set(ia) & set(ib))
    both_pass = both_fail = fixed = broke = 0
    detail_fixed, detail_broke = [], []
    for k in keys:
        a, b = ia[k][joint_field], ib[k][joint_field]
        if a is None or b is None:
            continue
        if a and b:
            both_pass += 1
        elif not a and not b:
            both_fail += 1
        elif not a and b:
            fixed += 1
            detail_fixed.append({"dataset": k[0], "case_id": k[1], "mode": k[2]})
        else:
            broke += 1
            detail_broke.append({"dataset": k[0], "case_id": k[1], "mode": k[2]})
    return {"a": scored_a[0]["condition"] if scored_a else None,
            "b": scored_b[0]["condition"] if scored_b else None,
            "joint_field": joint_field,
            "n_pairs": len(keys),
            "改对": fixed, "改错": broke, "均对": both_pass, "均错": both_fail,
            "改对明细": detail_fixed, "改错明细": detail_broke}


# ---------------------------------------------------------------- 实验级评估
def planned_resume_keys(manifest: dict) -> dict:
    """根据 manifest 列出所有计划 session 的恢复键（用于缺跑检测）。"""
    from .run import resume_key_of
    cases_specs = manifest.get("cases") or []
    casesets = [C.load_spec(entry.get("spec") or entry)
                for entry in cases_specs]
    cases, _keys, _ = C.merge_cases(casesets)
    seed = manifest.get("seed", 0)
    out = {}
    conditions = [c["name"] for c in manifest.get("conditions") or []
                  if c.get("available", True)]
    for cond in conditions:
        for case in cases:
            if not case.get("runnable", True):
                continue
            for mode in C.modes_for_case(case, manifest.get("modes")):
                out[(cond, case["dataset"], case["case_id"], mode)] = \
                    resume_key_of(cond, case["dataset"], case["case_id"], mode, seed)
    return out


def load_experiment(exp_dir) -> dict:
    exp = Path(exp_dir)
    manifest_path = exp / "manifest.json"
    if not manifest_path.is_file():
        raise LoopStudyError(f"实验目录缺少 manifest.json：{manifest_path}",
                             stage="experiment", paths=[manifest_path])
    manifest = load_json(manifest_path)
    # 审计 P2-c：评分前必须复核 manifest/用例冻结哈希，被改过的清单不得评分。
    from . import run as _runmod
    try:
        _runmod.verify_manifest(manifest)
    except LoopStudyError as exc:
        raise LoopStudyError(
            f"评分前冻结校验失败（manifest 或用例被修改）：{exc}",
            stage="manifest-freeze", paths=[manifest_path]) from exc
    casesets = [C.load_spec(entry.get("spec") or entry)
                for entry in manifest.get("cases") or []]
    cases, keys, set_summaries = C.merge_cases(casesets)
    runs_dir = exp / "runs"
    rows, bad = [], []
    if runs_dir.is_dir():
        for p in sorted(runs_dir.glob("*.json")):
            if p.name.startswith(".") or p.name.startswith("_"):
                continue
            try:
                rec = load_json(p)
            except LoopStudyError as exc:
                bad.append({"path": str(p), "error": str(exc)})
                continue
            if not isinstance(rec, dict) or "condition" not in rec:
                bad.append({"path": str(p), "error": "不是 run 记录"})
                continue
            rec.setdefault("_path", str(p))
            rows.append(rec)
    run_status = {}
    status_path = exp / "run-status.json"
    if status_path.is_file():
        run_status = load_json(status_path)
    return {"experiment": str(exp.resolve()), "manifest": manifest,
            "manifest_path": str(manifest_path.resolve()),
            "casesets": casesets, "case_set_summaries": set_summaries,
            "cases": cases, "keys": keys, "rows": rows, "bad_runs": bad,
            "run_status": run_status}


def evaluate_experiment(exp_dir, *, reason_csv=None, reason_map=None,
                        scoring_mode="r6-strict",
                        require_strict_json=None) -> dict:
    exp = load_experiment(exp_dir)
    manifest = exp["manifest"]
    if reason_csv:
        reason_scores, reason_meta = load_reason_scores(reason_csv, reason_map)
    else:
        reason_scores, reason_meta = {}, {
            "source": None, "loaded": False, "placeholder": True,
            "note": "理由分未评（占位）：joint/严格联合通过暂时缺项，不当作 0 分"}
    if require_strict_json is None:
        require_strict_json = scoring_mode != "historical"
    rows = exp["rows"]
    per_run = evaluate_rows(rows, exp["cases"], exp["keys"], reason_scores,
                            require_strict_json=require_strict_json)
    conditions = [c["name"] for c in manifest.get("conditions") or []]
    for cond in conditions:
        per_run.setdefault(cond, [])
    planned = planned_resume_keys(manifest)
    found_by_cond = defaultdict(set)
    for rec in rows:
        try:
            from .run import resume_key_of
            key = resume_key_of(rec["condition"], rec.get("dataset") or "", 
                                rec["case_id"], rec["mode"],
                                rec.get("seed", manifest.get("seed", 0)))
        except Exception:                                    # noqa: BLE001
            key = rec.get("resume_key")
        found_by_cond[rec["condition"]].add(key)
    blocked = {b.get("condition"): b for b in
               (exp["run_status"].get("blocked_conditions") or [])}
    vram = (exp["run_status"].get("vram") or {})
    n_conditions = [c for c in conditions if c not in blocked] or conditions
    metrics_cond = {}
    for cond in n_conditions:
        planned_c = {v for (c, _d, _i, _m), v in planned.items() if c == cond}
        metrics_cond[cond] = _condition_metrics(
            per_run.get(cond, []), planned_c, found_by_cond.get(cond, set()),
            require_strict_json=require_strict_json,
            vram=vram.get(cond), reason_loaded=bool(reason_scores))
        if cond in blocked:
            metrics_cond[cond]["blocked"] = blocked[cond]
    joint_field = "joint_pass_strict" if require_strict_json else \
        "joint_pass_historical"
    # 审计 P2-e：dev 四条件配对以 B 为基线（B→B+、B→O2、B→O4），
    # 其余相邻对（非 B）单列到 paired_secondary，不混在主配对里。
    def _pair(a, b):
        pair = paired_changes(per_run.get(a, []), per_run.get(b, []),
                              joint_field=joint_field)
        # 即使某条件尚无 run，也保留计划配对方向（a→b），n_pairs=0
        pair["a"] = a
        pair["b"] = b
        return pair

    if "B" in n_conditions:
        baseline = "B"
        paired = [_pair(baseline, c) for c in n_conditions if c != baseline]
        others = [c for c in n_conditions if c != baseline]
        paired_secondary = [_pair(a, b)
                            for a, b in zip(others, others[1:])]
    else:
        paired = [_pair(a, b)
                  for a, b in zip(n_conditions, n_conditions[1:])]
        paired_secondary = []
    notes = [
        "结构通过为 R5 原口径（claim+citations+reason 非空），不含 strict_json；"
        "严格联合通过额外要求 strict_json_ok。",
        "理由分由外部 CSV 注入；未注入时 joint 记 null 并标注未评，不当作 0 分。",
        "未提交/失败记录保留在分母：missing_run_keys 中的计划 session 不生成伪记录。",
    ]
    if not reason_scores:
        notes.append("本次未评理由分：严格联合通过列显示 null（未评），不是 0。")
    result = {
        "schema": 1,
        "generated_at": now_iso(),
        "experiment": exp["experiment"],
        "manifest_path": exp["manifest_path"],
        "manifest_sha256": sha256_file(exp["manifest_path"]),
        "scoring_mode": scoring_mode,
        "require_strict_json": require_strict_json,
        "reason_scores": reason_meta,
        "conditions": metrics_cond,
        "paired": paired,
        "paired_baseline": "B" if "B" in n_conditions else None,
        "paired_secondary": paired_secondary,
        "blocked_conditions": list(blocked.values()),
        "n_runs": len(rows),
        "bad_runs": exp["bad_runs"],
        "per_run_detail": "score-detail.json",
        "notes": notes,
    }
    return {"result": result, "per_run": per_run, "experiment": exp,
            "scored": per_run}


def write_experiment_scores(exp_dir, *, reason_csv=None, reason_map=None,
                            scoring_mode="r6-strict",
                            out_metrics=None) -> dict:
    exp = Path(exp_dir)
    evaluated = evaluate_experiment(exp, reason_csv=reason_csv,
                                    reason_map=reason_map,
                                    scoring_mode=scoring_mode)
    detail_rows = []
    for cond, rows in evaluated["per_run"].items():
        for row in rows:
            detail_rows.append(row)
    detail = {"schema": 1, "generated_at": now_iso(),
              "experiment": str(exp.resolve()),
              "scoring_mode": scoring_mode,
              "reason_scores": evaluated["result"]["reason_scores"],
              "per_run": detail_rows}
    dump_json_atomic(exp / "score-detail.json", detail)
    out = Path(out_metrics) if out_metrics else (exp / "metrics.json")
    dump_json_atomic(out, evaluated["result"])
    return evaluated["result"]


# ---------------------------------------------------------------- CLI
def _print_summary(result: dict) -> None:
    print(f"实验：{result['experiment']}")
    print(f"口径：{result['scoring_mode']}（路径 {result['per_run_detail']}）")
    rs = result["reason_scores"]
    print(f"理由分：{'已注入 ' + str(rs.get('source')) if rs.get('scoring_loaded', rs.get('loaded')) else '未评（占位）'}")
    for cond, m in result["conditions"].items():
        if m.get("blocked"):
            print(f"  [{cond}] 阻塞：{m['blocked'].get('reason')}")
            continue
        print(f"  [{cond}] runs={m['n_runs']} 结构={m['structure_pass_total']} "
              f"联合(历史)={m.get('joint_pass_historical_total')} "
              f"联合(严格)={m.get('joint_pass_strict_total')} "
              f"无依据断言={m['unsupported_assertions']} "
              f"耗时中位={m['latency']['median_s']}s")
    for pair in result["paired"]:
        print(f"  配对 {pair['a']}->{pair['b']}: n={pair['n_pairs']} "
              f"改对={pair['改对']} 改错={pair['改错']} "
              f"均对={pair['均对']} 均错={pair['均错']}")


def main(argv=None) -> int:
    configure_stdio()
    ap = argparse.ArgumentParser(
        description="lab.loop_study.score —— 独立读取评分键，写 metrics.json")
    ap.add_argument("--experiment", required=True,
                    help="实验目录（含 manifest.json / runs/）")
    ap.add_argument("--reason-csv", help="理由分 CSV（外部注入；缺省=未评占位）")
    ap.add_argument("--reason-map", help="answer_id -> 条件映射 JSON")
    ap.add_argument("--scoring-mode", choices=["r6-strict", "historical"],
                    default="r6-strict")
    ap.add_argument("--out", help="metrics.json 输出路径（默认实验目录）")
    args = ap.parse_args(argv)
    try:
        result = write_experiment_scores(
            args.experiment, reason_csv=args.reason_csv,
            reason_map=args.reason_map, scoring_mode=args.scoring_mode,
            out_metrics=args.out)
    except LoopStudyError as exc:
        print(json.dumps({"ok": False, **exc.as_dict()}, ensure_ascii=False,
                         indent=1), file=sys.stderr)
        return 2
    _print_summary(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
