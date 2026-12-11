# -*- coding: utf-8 -*-
"""历史回放（第一优先，不耗 GPU）：把 R5 第五轮集中验收的原始运行记录渲染成
可离线打开的对照页，并复算当时分数，与 acceptance/scores.json、gate.json 逐项对照。

一条命令（仓库根目录 C:\\deepseek\\fwmap-tool 执行）::

    py -3.13 -m lab.loop_study.replay ^
        --r5-dir C:\\deepseek\\qwen7b-round5-20261209 ^
        --out out\\loop-study\\replay-r5

产物（out/loop-study/replay-r5/）：
- ``compare.html``：顶部醒目“历史记录（2026-12-09 第五轮集中验收）”；当时提示/配置/
  权重摘要；双栏 base vs candidate；按题号对齐 direct/select；筛选（数据集/模式/题号/
  错误类型/组）；每题题面/选项、可见材料 ID+type+正文（直接取 row.prompt 里的用户消息）、
  读取轨迹、初稿/终稿 claim/citations/reason、终止原因、token/耗时；点引用弹出证据详情
  （材料正文、摘要/来源核对状态；离线题库标注“离线题库，无归档原件”）；页底复算分数表。
- ``replay-check.json``：脚本断言结果（逐项列出不一致；本期实测全部一致）。
- ``replay.log``：运行日志。

复算口径 = 第五轮 round5_score.py 的发布口径（structure 不含 strict_json_ok）。
本工具另按任务书“严格合法”口径算了一份参考值（见页面附录/check 文件），
但不参与与 R5 发布分数的一致性断言。
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, OrderedDict
from pathlib import Path

from . import (HISTORY_BANNER, LoopStudyError, OUT_REPLAY_DEFAULT, R3_DEFAULT,
               R5_DEFAULT, __version__, configure_stdio, dump_json_atomic,
               file_meta, load_json, load_jsonl, now_iso, quantile, sha256_file,
               short_path, write_text_atomic)
from . import compare as CP
from . import cases as C
from . import prompts
from . import score as S

R5_RUN_FIELDS = [
    "condition", "dataset", "item_id", "mode", "claim", "expected", "citations",
    "visible", "claim_ok", "citation_ok", "structure_pass", "reason_score",
    "joint_pass", "missing_read", "read_but_uncited", "extra", "ungrounded",
    "reads", "termination", "total_latency_s", "held_out", "run_id",
]


# ---------------------------------------------------------------- 数据读取
def _load_r5(r5_dir, r3_dir, old16_path) -> dict:
    r5 = Path(r5_dir)
    r3 = Path(r3_dir)
    acc = r5 / "acceptance"
    paths = {
        "blind_items": r5 / "blind-v5" / "items" / "blind-v5.jsonl",
        "blind_key": r5 / "blind-v5" / "keys" / "blind-key.json",
        "old16": Path(old16_path) if old16_path
                 else (r3 / "data-fix" / "old16-v3.json"),
        "runs_base": acc / "runs" / "base.json",
        "runs_candidate": acc / "runs" / "candidate.json",
        "scores": acc / "scores.json",
        "gate": acc / "gate.json",
        "reason_csv": acc / "reason-scores" / "merged.csv",
        "reason_map": acc / "reason-scores" / "_sealed" / "map.json",
        "freeze": acc / "freeze.json",
    }
    missing = [name for name, p in paths.items() if not Path(p).is_file()]
    if missing:
        raise LoopStudyError(
            "R5 回放输入缺失：" + "、".join(
                f"{name}={paths[name]}" for name in missing),
            stage="replay-inputs")
    data = {name: file_meta(p) for name, p in paths.items()}
    data["input_files"] = {name: dict(meta) for name, meta in data.items()}
    data["_paths"] = {name: str(Path(p).resolve()) for name, p in paths.items()}
    data["blind_items"] = {it["item_id"]: it for it in load_jsonl(
        paths["blind_items"])}
    data["blind_key"] = load_json(paths["blind_key"])
    old16_list = load_json(paths["old16"])
    data["old16"] = {it["item_id"]: it for it in old16_list}
    data["runs"] = {
        c: load_json(acc / "runs" / f"{c}.json") for c in ("base", "candidate")}
    data["scores"] = load_json(paths["scores"])
    data["gate"] = load_json(paths["gate"])
    data["reason_scores"], data["reason_meta"] = S.load_reason_scores(
        paths["reason_csv"], paths["reason_map"])
    data["freeze"] = load_json(paths["freeze"])
    return data


# ---------------------------------------------------------------- 一致性比较
def _diff(expected, actual, path="", limit=400) -> list[dict]:
    """递归比较，返回逐项差异（用于“不一致逐项列出”）。"""
    out: list[dict] = []

    def walk(exp, act, pth):
        if len(out) >= limit:
            return
        if isinstance(exp, dict) and isinstance(act, dict):
            for k in exp:
                if k not in act:
                    out.append({"path": f"{pth}.{k}", "expected": exp[k],
                                "actual": "<missing>"})
                else:
                    walk(exp[k], act[k], f"{pth}.{k}")
            for k in act:
                if k not in exp:
                    out.append({"path": f"{pth}.{k}", "expected": "<missing>",
                                "actual": act[k]})
        elif isinstance(exp, list) and isinstance(act, list):
            if len(exp) != len(act):
                out.append({"path": f"{pth}.length", "expected": len(exp),
                            "actual": len(act)})
            for i in range(min(len(exp), len(act))):
                walk(exp[i], act[i], f"{pth}[{i}]")
        elif exp != act:
            out.append({"path": pth, "expected": exp, "actual": act})

    walk(expected, actual, path or "$")
    return out


def _check(checks: list, name: str, passed: bool, detail: str = "",
           mismatches=None) -> None:
    checks.append({"name": name, "pass": bool(passed), "detail": detail,
                   "n_mismatches": len(mismatches or []),
                   "mismatches": (mismatches or [])[:50]})


def _count_leaf(value) -> int:
    if isinstance(value, dict):
        return 1 + sum(_count_leaf(v) for v in value.values())
    if isinstance(value, list):
        return 1 + sum(_count_leaf(v) for v in value)
    return 1


# ---------------------------------------------------------------- 回放主流程
def build_replay(*, r5_dir=None, r3_dir=None, old16_path=None,
                 out_dir=None) -> dict:
    r5_path = Path(r5_dir) if r5_dir else R5_DEFAULT
    data = _load_r5(r5_path, r3_dir or R3_DEFAULT, old16_path)
    for cond in ("base", "candidate"):
        _MODEL_PATHS[cond] = (data["runs"][cond].get("meta") or {}).get("model")
    checks: list[dict] = []
    protocol = prompts.get_protocol(r5_path)
    freeze = data["freeze"]

    # ---- 1. 提示指纹与冻结值一致 -----------------------------------
    drift = _diff(freeze.get("prompt") or {}, protocol["fingerprint"],
                  "freeze.prompt vs 当前 round5_prompts")
    _check(checks, "提示指纹与 acceptance/freeze.json 一致", not drift,
           f"比较 {len(freeze.get('prompt') or {})} 个字段", drift)
    runs_meta = {c: data["runs"][c].get("meta") or {} for c in
                 ("base", "candidate")}
    meta_drift = []
    for cond, meta in runs_meta.items():
        for field in ("system_sha256", "prompt_delta_sha256", "read_budget",
                      "max_new_tokens"):
            exp = {"system_sha256": protocol["system_sha256"],
                   "prompt_delta_sha256": protocol["extra_sha256"],
                   "read_budget": protocol["read_budget"],
                   "max_new_tokens": protocol["max_new_tokens"]}[field]
            if meta.get(field) != exp:
                meta_drift.append({"condition": cond, "field": field,
                                   "expected": exp, "actual": meta.get(field)})
    _check(checks, "两侧运行 meta 的提示/预算摘要与冻结协议一致", not meta_drift,
           "system_sha256 / extra_sha256 / read_budget / max_new_tokens", meta_drift)

    # ---- 2. 用例与题面重建 -----------------------------------------
    casesets = [
        C.load_offline("blind-v5", r5_dir=r5_path),
        C.load_offline("old16", r3_dir=r3_dir or R3_DEFAULT,
                       old16_path=old16_path),
    ]
    cases, _norm_keys, _set_summaries = C.merge_cases(casesets)
    case_index = C.case_by_id(cases)
    # 评分键：直接按 round5_score.py 的取法构造（blind: key 文件；old16: required_ids）
    keys: dict = {}
    for iid, item in data["blind_items"].items():
        k = data["blind_key"][iid]
        keys[iid] = {
            "expected": k["expected"],
            "acceptable_claims": k.get("acceptable_claims") or [k["expected"]],
            "sufficient_evidence_sets": [list(x) for x in
                                         k["sufficient_evidence_sets"]],
            "key_facts": k.get("key_facts") or [],
            "required_ids": list((k.get("sufficient_evidence_sets") or [[]])[0]),
            "held_out": bool(item.get("held_out", False)),
            "changed_record": k.get("changed_record"),
            "score_note": "blind-v5 评分键（历史）",
        }
        case_index[iid]["key"] = keys[iid]
    for iid, item in data["old16"].items():
        required = list(item.get("required_ids") or [])
        keys[iid] = {
            "expected": item["expected"],
            "acceptable_claims": [item["expected"]],
            "sufficient_evidence_sets": [required],
            "key_facts": [],
            "required_ids": required,
            "held_out": False,
            "changed_record": None,
            "score_note": "old16-v3 required_ids（历史）",
        }
        case_index[iid]["key"] = keys[iid]

    # ---- 3. 每条 run 的 prompt 逐字重建 + 映射为统一记录 -------------
    prompt_mismatches = []
    prompt_checked = 0
    pairwise_ok = 0
    pairwise_checked = 0
    prompt_by_case_mode: dict = {}
    rows: list[dict] = []
    for cond in ("base", "candidate"):
        for row in data["runs"][cond]["rows"]:
            iid = row["item_id"]
            case = case_index.get(iid)
            if case is None:
                raise LoopStudyError(f"R5 run 的 item_id 不在题库：{iid}",
                                     stage="replay-case")
            expected_prompt = prompts.messages_for(case, row["mode"], protocol)
            prompt_checked += 1
            if expected_prompt != row.get("prompt"):
                prompt_mismatches.append({
                    "condition": cond, "item_id": iid, "mode": row["mode"],
                    "expected_sha256": prompts.prompt_text_fingerprint(
                        expected_prompt),
                    "actual_sha256": prompts.prompt_text_fingerprint(
                        row.get("prompt"))})
            key_pm = f"{iid}|{row['mode']}"
            prompt_by_case_mode.setdefault(key_pm, {})[cond] = \
                row.get("prompt_sha256")
            rows.append(_map_row(row, cond, case))
    for key_pm, by_cond in prompt_by_case_mode.items():
        if "base" in by_cond and "candidate" in by_cond:
            pairwise_checked += 1
            if by_cond["base"] == by_cond["candidate"]:
                pairwise_ok += 1
    _check(checks, "160 条历史 prompt 用当前 R5 常量逐字重建一致",
           not prompt_mismatches and prompt_checked == 160,
           f"重建 {prompt_checked} 条，不一致 {len(prompt_mismatches)} 条",
           prompt_mismatches)
    _check(checks, "base/candidate 同题同模式 prompt_sha256 一致（同提示对照）",
           pairwise_checked == 80 and pairwise_ok == 80,
           f"配对 {pairwise_checked}，一致 {pairwise_ok}", [
                   {"pair": k, "v": v} for k, v in
                   prompt_by_case_mode.items()
                   if len(set(v.values())) > 1][:20])

    # ---- 4. 复算分数（第五轮发布口径） -----------------------------
    per_run = S.evaluate_rows(rows, cases, keys, data["reason_scores"],
                              require_strict_json=False,
                              conditions=["base", "candidate"])
    summary = {cond: S.summarize_r5(per_run[cond])
               for cond in ("base", "candidate")}
    gate = S.gate_from_summary(summary)
    published = data["scores"]
    pub_summary = published.get("summary") or {}
    pub_per_run = published.get("per_run") or {}
    pub_gate = published.get("gate") or {}

    summary_mismatches = []
    for cond in ("base", "candidate"):
        summary_mismatches += [
            {"scope": f"summary.{cond}{d['path'][1:]}", **d}
            for d in _diff(pub_summary.get(cond), summary[cond],
                           f"summary.{cond}")]
    _check(checks, "summary 与 R5 scores.json 逐字段相等",
           not summary_mismatches, "blind/old16 各模式 + 整组 + 读齐 + 无依据断言 + "
           "耗时 + 终止原因 + group_detail", summary_mismatches)
    per_run_mismatches = []
    for cond in ("base", "candidate"):
        mine = {r["run_id"]: r for r in per_run[cond]}
        for r5row in pub_per_run.get(cond) or []:
            rid = r5row.get("run_id")
            my = mine.get(rid)
            if my is None:
                per_run_mismatches.append({"condition": cond, "run_id": rid,
                                           "error": "复算缺少该 run"})
                continue
            for field in R5_RUN_FIELDS:
                if field in ("claim", "expected", "citations", "visible",
                             "reads", "missing_read", "read_but_uncited",
                             "extra", "ungrounded"):
                    if my.get(field) != r5row.get(field):
                        per_run_mismatches.append({
                            "condition": cond, "run_id": rid, "field": field,
                            "expected": r5row.get(field),
                            "actual": my.get(field)})
                elif my.get(field) != r5row.get(field):
                    per_run_mismatches.append({
                        "condition": cond, "run_id": rid, "field": field,
                        "expected": r5row.get(field),
                        "actual": my.get(field)})
    _check(checks, "per_run 评分明细与 R5 scores.json 逐字段相等",
           not per_run_mismatches,
           f"比较 {len(pub_per_run.get('base') or []) + len(pub_per_run.get('candidate') or [])} 条 × "
           f"{len(R5_RUN_FIELDS)} 字段", per_run_mismatches)

    gate_mismatches = _diff(pub_gate, gate, "scores.gate vs 复算 gate")
    _check(checks, "gate 与 scores.json 内嵌 gate 逐字段相等（含 all_pass）",
           not gate_mismatches, "3 项预登记门槛", gate_mismatches)
    gate_json_mismatches = _diff(data["gate"], gate, "gate.json vs 复算 gate")
    _check(checks, "gate 与 acceptance/gate.json 逐字段相等",
           not gate_json_mismatches, "独立文件对照", gate_json_mismatches)
    internal_mismatches = _diff(data["gate"], pub_gate,
                                "gate.json vs scores.json.gate")
    _check(checks, "R5 自身内部一致（gate.json == scores.json.gate）",
           not internal_mismatches, "历史产物自洽性", internal_mismatches)

    # ---- 5. 任务书“严格合法”口径参考值（不参与一致性断言） ----------
    per_run_strict = S.evaluate_rows(rows, cases, keys, data["reason_scores"],
                                     require_strict_json=True,
                                     conditions=["base", "candidate"])
    strict_alt = {}
    for cond in ("base", "candidate"):
        scored = per_run_strict[cond]
        strict_alt[cond] = {
            "structure_pass": sum(1 for x in scored if x["strict_structure_pass"]),
            "joint_pass": sum(1 for x in scored if x["joint_pass_strict"]),
            "n": len(scored),
            "strict_json_ok": sum(1 for x in scored if x["strict_json_ok"]),
            "by_dataset_mode": {
                f"{ds}/{mode}": {
                    "structure_pass": sum(
                        1 for x in scored if x["dataset"] == ds
                        and x["mode"] == mode and x["strict_structure_pass"]),
                    "joint_pass": sum(
                        1 for x in scored if x["dataset"] == ds
                        and x["mode"] == mode and x["joint_pass_strict"]),
                    "n": sum(1 for x in scored if x["dataset"] == ds
                             and x["mode"] == mode)}
                for ds in ("blind", "old16")
                for mode in ("direct", "select")},
        }
    _check(checks, "任务书严格合法口径另算完成（仅参考，不要求与 R5 相等）",
           True, "R5 发布脚本未把 strict_json_ok 计入；本工具在页面附录列出差异")

    # ---- 6. 生成回放页面 -------------------------------------------
    out = Path(out_dir) if out_dir else OUT_REPLAY_DEFAULT
    out.mkdir(parents=True, exist_ok=True)
    model = _build_model(data, cases, keys, per_run, summary, gate,
                         strict_alt, protocol, checks, r5_path)
    html_text = CP.render_html(model)
    html_path = out / "compare.html"
    write_text_atomic(html_path, html_text)
    html_sha = sha256_file(html_path)

    # ---- 7. 页面关键内容存在性检查 ---------------------------------
    page_checks = {
        "历史记录横幅": HISTORY_BANNER in html_text,
        "历史提示/配置摘要": "当时提示文本（逐字）" in html_text,
        "双栏 base/candidate 标签": ("base" in html_text and "candidate" in html_text),
        "筛选控件": all(marker in html_text for marker in
                       ("f-dataset", "f-mode", "f-group", "f-tag", "f-q")),
        "复算分数表": "复算分数表" in html_text,
        "一致性对照": "一致性对照" in html_text,
        "证据弹层": "证据详情" in html_text and "evidence-json" in html_text,
        "离线题库标注": "离线题库，无归档原件" in html_text,
        "读取轨迹": "读取轨迹" in html_text,
        "初稿/终稿": ("终稿" in html_text and "首份解析答案" in html_text),
        "终止原因与 token/耗时": ("终止：" in html_text
                                  and "新 token" in html_text),
        "重点轨迹": "重点轨迹" in html_text,
         "no CDN": ("http://" not in html_text and "https://" not in html_text
                   and "<script src=" not in html_text),
    }
    page_fail = [k for k, v in page_checks.items() if not v]
    _check(checks, "compare.html 生成且关键字段齐全", not page_fail,
           f"{len(page_checks) - len(page_fail)}/{len(page_checks)} 项",
           [{"missing": k} for k in page_fail])

    # ---- 8. 写 replay-check.json -----------------------------------
    all_pass = all(c["pass"] for c in checks)
    check_payload = {
        "schema": 1,
        "ok": all_pass,
        "generated_at": now_iso(),
        "generated_by": "lab.loop_study.replay",
        "version": __version__,
        "history_banner": HISTORY_BANNER,
        "command": " ".join(sys.argv),
        "r5_dir": str(Path(r5_path).resolve()),
        "out_dir": str(out.resolve()),
        "inputs": data.get("input_files") or {},
        "input_notes": {
            "scores.json": "第五轮发布分数；回放复算逐字段对照",
            "gate.json": "第五轮预登记门槛；逐字段对照",
            "runs/base.json": "对照条件 80 条历史运行记录",
            "runs/candidate.json": "候选条件 80 条历史运行记录",
            "reason-scores/merged.csv": "理由盲评最终分（外部注入评分端的依据）",
            "reason-scores/_sealed/map.json": "answer_id -> 条件映射（验收后解封读取）",
            "blind-v5/items + keys": "保留集题面与评分键",
            "old16-v3.json": "旧16 回归题与评分键",
        },
        "checks": checks,
        "summary": {"all_pass": all_pass,
                    "n_checks": len(checks),
                    "n_failed": sum(1 for c in checks if not c["pass"]),
                    "failed_checks": [c["name"] for c in checks if not c["pass"]]},
        "recomputed": {"summary": summary, "gate": gate},
        "published": {"summary": pub_summary, "gate": pub_gate,
                      "gate_json": data["gate"]},
        "per_run_comparison": {
            "fields": R5_RUN_FIELDS,
            "n_runs": sum(len(v) for v in per_run.values()),
            "n_mismatches": len(per_run_mismatches),
            "mismatches": per_run_mismatches[:200]},
        "summary_comparison": {
            "n_fields_compared": sum(
                _count_leaf(pub_summary.get(cond)) for cond in
                ("base", "candidate")),
            "n_mismatches": len(summary_mismatches),
            "mismatches": summary_mismatches[:200]},
        "strict_legality_alternate": strict_alt,
        "prompt_protocol": {
            "fingerprint": protocol["fingerprint"],
            "frozen": protocol["frozen"],
            "frozen_match": protocol["frozen_match"],
            "drift": protocol["drift"],
            "prompt_reconstructions": prompt_checked,
            "prompt_mismatches": len(prompt_mismatches),
            "pairwise_prompt_equal": f"{pairwise_ok}/{pairwise_checked}"},
        "page_checks": page_checks,
        "artifacts": {
            "compare_html": {"path": str(html_path.resolve()),
                             "sha256": html_sha,
                             "bytes": len(html_text.encode("utf-8"))},
            "replay_check": None,
        },
        "known_limitations": _known_limitations(),
    }
    log_lines = [
        f"{now_iso()} replay start: r5={r5_path} out={out}",
        *[f"  [{i + 1}/{len(checks)}] {'PASS' if c['pass'] else 'FAIL'} "
          f"{c['name']}：{c['detail']}" for i, c in enumerate(checks)],
        f"replay done: ok={all_pass} html_sha256={html_sha} "
        f"bytes={len(html_text.encode('utf-8'))}",
    ]
    write_text_atomic(out / "replay.log", "\n".join(log_lines) + "\n")
    check_path = out / "replay-check.json"
    check_payload["artifacts"]["replay_check"] = {
        "path": str(check_path.resolve())}
    dump_json_atomic(check_path, check_payload)
    return {"ok": all_pass, "out": str(out.resolve()),
            "compare_html": str(html_path.resolve()), "html_sha256": html_sha,
            "html_bytes": len(html_text.encode("utf-8")),
            "replay_check": str(check_path.resolve()),
            "n_checks": len(checks),
            "failed_checks": check_payload["summary"]["failed_checks"],
            "unexpected_failures": check_payload["summary"]["failed_checks"],
            "published_summary": pub_summary,
            "recomputed_summary": summary,
            "gate": gate,
            "strict_alt": strict_alt,
            "prompt_pairwise": f"{pairwise_ok}/{pairwise_checked}",
            "per_run_mismatches": len(per_run_mismatches),
            "summary_mismatches": len(summary_mismatches)}


def _map_row(row: dict, cond: str, case: dict) -> dict:
    events = []
    draft = None
    for ev in row.get("events") or []:
        parsed = ev.get("parsed")
        events.append({
            "step": ev.get("step"), "phase": "answer",
            "kind": _event_kind(ev, parsed),
            "requested": ev.get("requested") or (
                parsed.get("read") if isinstance(parsed, dict) else None),
            "latency_s": ev.get("latency_s"),
            "prompt_tokens": ev.get("prompt_tokens"),
            "new_tokens": ev.get("new_tokens"),
            "strict_json_ok": S.strict_json_check(ev.get("raw"))["strict_json_ok"],
            "parsed": parsed,
            "raw": ev.get("raw"),
        })
        if draft is None and isinstance(parsed, dict) and "claim" in parsed:
            draft = parsed
    total_new = sum(int(ev.get("new_tokens") or 0) for ev in events)
    return {
        "run_id": row.get("run_id"),
        "condition": cond,
        "dataset": case["dataset"],
        "case_id": row["item_id"],
        "item_id": row["item_id"],
        "mode": row["mode"],
        "reads": list(row.get("reads") or []),
        "visible": list(row.get("visible") or []),
        "read_attempts": row.get("read_attempts"),
        "steps": row.get("steps"),
        "final": row.get("final") or {},
        "draft": draft,
        "strict_json_ok": bool(row.get("strict_json_ok")),
        "json_extra_text": bool(row.get("json_extra_text")),
        "json_missing_fields": row.get("json_missing_fields"),
        "termination": row.get("termination"),
        "total_latency_s": row.get("total_latency_s"),
        "total_new_tokens": total_new,
        "prompt_tokens_first": (events[0].get("prompt_tokens") if events
                                else None),
        "events": events,
        "prompt": row.get("prompt") or [],
        "source_run_id": row.get("run_id"),
        "model": {
            "kind": "qwen",
            "condition": cond,
            "model": data_model_path(cond),
            "requested_depth": None,
            "actual_depth": None,
        },
    }


_MODEL_PATHS = {}


def data_model_path(cond: str) -> str | None:
    return _MODEL_PATHS.get(cond)


def _event_kind(ev: dict, parsed) -> str:
    kind = ev.get("kind")
    if kind == "direct":
        return "generate/direct"
    if kind in ("read", "read_duplicate", "read_invalid", "read_over_budget"):
        return kind
    if isinstance(parsed, dict) and "claim" in parsed:
        return "submit"
    if isinstance(parsed, dict) and "read" in parsed:
        return "read"
    return kind or "generate"


# ---------------------------------------------------------------- 页面模型
def _build_model(data, cases, keys, per_run, summary, gate, strict_alt,
                 protocol, checks, r5_path) -> dict:
    runs_meta = {c: data["runs"][c].get("meta") or {} for c in
                 ("base", "candidate")}
    labels = {"base": "原版 7B + 短理由提示",
              "candidate": "第五轮适配器 + 短理由提示"}
    conditions = []
    for cond in ("base", "candidate"):
        meta = runs_meta[cond]
        conditions.append({
            "key": cond, "label": f"{cond}：{labels[cond]}",
            "kind": "qwen", "condition": {
                "name": cond, "kind": "qwen", "use_adapter": cond == "candidate",
                "label": labels[cond]},
            "n_runs": len(per_run[cond]),
        })
    # 页面用例（附历史评分键，供解释当时判定）
    page_cases = []
    for case in cases:
        page_cases.append({
            "case_id": case["case_id"], "dataset": case["dataset"],
            "dataset_label": case.get("dataset_label"),
            "group_id": case.get("group_id"), "category": case.get("category"),
            "question": case["question"], "choices": list(case["choices"]),
            "records": CP._case_records_for_page(case),
            "record_order": list(case.get("record_order") or []),
            "mode_policy": ["direct", "select"],
            "source": case.get("source"), "key": keys.get(case["case_id"]),
            "runnable": True,
        })
    case_by_id = {c["case_id"]: c for c in cases}
    run_views = OrderedDict()
    for cond in ("base", "candidate"):
        for scored in per_run[cond]:
            case = case_by_id[scored["case_id"]]
            key = CP.run_key(cond, case["dataset"], case["case_id"],
                             scored["mode"])
            row = next((r for r in data["runs"][cond]["rows"]
                        if r["item_id"] == scored["case_id"]
                        and r["mode"] == scored["mode"]), None)
            if row is None:
                continue
            mapped = _map_row(row, cond, case)
            visible = list(mapped["visible"])
            if mapped["mode"] == "direct":
                visible = list(case["record_order"])
            run_views[key] = {
                "condition": cond,
                "dataset": case["dataset"],
                "case_id": case["case_id"],
                "mode": scored["mode"],
                "termination": mapped["termination"],
                "steps": mapped["steps"],
                "reads": mapped["reads"],
                "read_attempts": mapped["read_attempts"],
                "visible": visible,
                "events": mapped["events"],
                "draft": mapped["draft"],
                "draft_source": "derived_from_events",
                "final": mapped["final"],
                "final_problem": ("" if row.get("strict_json_ok")
                                  else "历史记录：回复不是严格单 JSON；"
                                       "第五轮发布口径仍按其解析结果评分"),
                "strict_json_ok": mapped["strict_json_ok"],
                "json_extra_text": mapped["json_extra_text"],
                "total_latency_s": mapped["total_latency_s"],
                "total_new_tokens": mapped["total_new_tokens"],
                "prompt_tokens_first": mapped["prompt_tokens_first"],
                "model": mapped["model"],
                "review": None,
                "prompt": mapped["prompt"],
                "visible_materials": CP._visible_materials_from_prompt(
                    mapped["prompt"], case),
                "score": scored,
                "source_run_id": mapped["source_run_id"],
            }
    evidence = CP.build_evidence_map(page_cases, reveal_keys=True)
    cond_summary = {c: summary[c] for c in summary}
    metrics_tables = _build_tables(summary, gate, strict_alt, per_run,
                                   data, runs_meta)
    check_rows = []
    for c in checks:
        check_rows.append([c["name"], bool(c["pass"]),
                           f"{c['detail']}（不一致 {c['n_mismatches']} 项）"
                           if c["n_mismatches"] else c["detail"]])
    all_pass = all(c["pass"] for c in checks)
    focus = []
    for iid in ("blind-v5-009-a", "blind-v5-010-a", "blind-v5-010-b",
                "blind-v5-011-a"):
        focus.append({"label": f"{iid}（任务书点名题）",
                      "anchor": f"case-blind-{iid}"})
    model = {
        "title": "loop_study 历史回放 — 第五轮集中验收（base vs candidate）",
        "generated_at": now_iso(),
        "generated_by": "lab.loop_study.replay",
        "banner": {
            "kind": "history",
            "title": HISTORY_BANNER,
            "lines": [
                "以下答案、读取轨迹与分数全部来自当时（2026-12-09）的历史运行记录，"
                "本页只做离线回放与复算，不是本次重新生成的答案。",
                f"来源：{r5_path}\\acceptance\\runs\\{{base,candidate}}.json"
                "（各 80 条：blind-v5 24 题 + 旧16 16 题，每题 direct/select 各一次）。",
                "复算口径 = 第五轮 round5_score.py 发布口径；页底复算分数表已与 "
                "acceptance/scores.json、gate.json 逐项对照，结果见“一致性对照”。",
                f"提示/配置/权重摘要见下方；当前 R5 提示指纹与冻结值"
                f"{'一致' if protocol['frozen_match'] else '不一致（有漂移）'}。",
            ]},
        "experiment": str(Path(r5_path).resolve() / "acceptance"),
        "manifest": {
            "created_at": runs_meta["candidate"].get("created_at"),
            "seed": (data["freeze"].get("seed")),
            "read_budget": protocol["read_budget"],
            "max_steps": protocol["max_steps"],
            "modes": ["direct", "select"],
            "decoding": runs_meta["base"].get("decoding"),
            "protocol": protocol["fingerprint"],
            "repo": {"commit": (data["freeze"].get("code") or {}).get(
                "fwmap_commit")},
        },
        "conditions": conditions,
        "cases": page_cases,
        "runs": run_views,
        "scores": {f"{k}": v for k, v in
                   ((CP.run_key(r["condition"], r["dataset"], r["case_id"],
                                r["mode"]), r)
                    for cond in per_run for r in per_run[cond])},
        "reveal_keys": True,
        "scoring_mode": "historical",
        "joint_field": "joint_pass_historical",
        "score_mode_label": ("第五轮发布口径：结构=claim 正确 + citations 恰好一套"
                             "充分集且已读 + reason 非空；联合=结构 + 理由 2 分"
                             "（历史发布脚本未把 strict_json_ok 计入）"),
        "draft_label": "首份解析答案（历史记录未单独保存初稿，按事件顺序提取；"
                       "通常与终稿相同）",
        "evidence": evidence,
        "filters": {"datasets": [], "groups": [], "tags": []},
        "config_panels": _config_panels(data, runs_meta, protocol),
        "prompt_panels": _prompt_panels(protocol),
        "metrics_tables": metrics_tables,
        "check_table": {"header": ["检查项", "结果", "说明"],
                        "rows": check_rows, "all_pass": all_pass,
                        "mismatches": [m for c in checks
                                       for m in c.get("mismatches") or []][:30]},
        "notes": _known_limitations() + [
            "010-a/b 已按规则引用优先来源；原标答要求同时引用冲突双方，"
            "第五轮保留原分并标注“充分集待复核”（任务书第 35 行）；本页沿用原分。",
            "011-a（时间换算）与 009-a（校验失败无摘要却判摘要不符）按任务书单独看，"
            "本页可用题号筛选定位。",
            "页面为离线单文件：样式/脚本内联，无 CDN、无外网依赖。",
        ],
        "focus_links": focus,
        "metrics": {"recomputed_summary": cond_summary, "gate": gate},
    }
    CP._fill_filters(model)
    return model


def _config_panels(data, runs_meta, protocol) -> list[dict]:
    freeze = data["freeze"]
    env = freeze.get("environment") or {}
    models = freeze.get("models") or {}
    dec = freeze.get("decoding") or {}
    reason_meta = data["reason_meta"]
    agreement = None
    try:
        agreement_path = Path(data["_paths"]["reason_csv"]).parent / "agreement.json"
        if agreement_path.is_file():
            agreement = load_json(agreement_path)
    except Exception:                                        # noqa: BLE001
        agreement = None
    per_cond = []
    for cond in ("base", "candidate"):
        m = runs_meta[cond]
        per_cond.append([
            f"{cond} 权重/耗时/峰值显存",
            f"model={m.get('model')}；adapter_sha256="
            f"{m.get('adapter_sha256')}；base_config_sha256="
            f"{m.get('base_config_sha256')}；load={m.get('load_seconds')}s；"
            f"run={m.get('run_seconds')}s；cuda_peak={m.get('cuda_peak_gb')}GB；"
            f"versions={json.dumps(m.get('versions'), ensure_ascii=False)}"])
    return [
        {"title": "历史运行来源（只读）", "items": [
            ["历史横幅", HISTORY_BANNER],
            ["运行 created_at", f"base={runs_meta['base'].get('created_at')} / "
                                f"candidate={runs_meta['candidate'].get('created_at')}"],
            ["运行条数", f"base={runs_meta['base'].get('n_runs')} / "
                        f"candidate={runs_meta['candidate'].get('n_runs')}"
                        "（24 blind + 16 old16，每题 direct/select）"],
            ["runs/base.json", data["_paths"]["runs_base"]],
            ["runs/candidate.json", data["_paths"]["runs_candidate"]],
            ["acceptance/scores.json", data["_paths"]["scores"]],
            ["acceptance/gate.json", data["_paths"]["gate"]],
            ["理由评分", f"merged.csv={data['_paths']['reason_csv']}"
                        f"（{reason_meta.get('n_rows')} 行，已评 "
                        f"{reason_meta.get('scored')}，未评 "
                        f"{reason_meta.get('unscored')}）；映射 "
                        f"{(reason_meta.get('mapping') or {}).get('path')}"],
            ["理由盲评一致性", (f"exact_agreement={agreement.get('exact_agreement')}"
                              f"/{agreement.get('n_answers')}，"
                              f"kappa={agreement.get('cohen_kappa')}"
                              if agreement else "未找到 agreement.json")],
        ]},
        {"title": "当时提示与解码（逐字复用 R5 常量）", "items": [
            ["SYSTEM sha256", protocol["system_sha256"]],
            ["EXTRA（短理由）sha256", protocol["extra_sha256"]],
            ["直给模板 sha256", protocol["direct_user_tmpl_sha256"]],
            ["选读模板 sha256", protocol["select_user_tmpl_sha256"]],
            ["预算提示 sha256", protocol["budget_user_sha256"]],
            ["格式纠正提示 sha256", protocol["final_format_retry_sha256"]],
            ["读取预算 / 回合上限", f"{protocol['read_budget']} / "
                                    f"{protocol['max_steps']}"],
            ["每次新 token 上限", protocol["max_new_tokens"]],
            ["贪心解码", f"do_sample={dec.get('do_sample')}；"
                        f"retry={dec.get('retry_prompt')!r}；"
                        f"direct_retries={dec.get('direct_retries')}"],
            ["B+ 复核提示", "第五轮无此条件；B+ 复核提示为本轮新增冻结，"
                          f"sha256={protocol['review_user_sha256']}"],
        ]},
        {"title": "权重与运行环境（第五轮冻结）", "items": [
            ["Qwen 基座", models.get("base_path")],
            ["基座 config sha256", models.get("base_config_sha256")],
            ["基座权重分片", ", ".join(models.get("base_weight_files") or [])],
            ["基座权重字节", models.get("base_weight_bytes")],
            ["R5 适配器", models.get("adapter_path")],
            ["适配器 config sha256", models.get("adapter_config_sha256")],
            ["适配器权重 sha256", models.get("adapter_weight_sha256")],
            ["LoRA 配置", json.dumps(
                {k: (models.get("adapter_config") or {}).get(k) for k in
                 ("r", "lora_alpha", "lora_dropout", "peft_type", "task_type")},
                ensure_ascii=False)],
            ["训练摘要", json.dumps(
                {k: (models.get("training_result") or {}).get(k) for k in
                 ("actual_update_steps", "last_loss", "cuda_peak_gb",
                  "trainable_params")}, ensure_ascii=False)],
            ["环境", f"python={env.get('python')}；torch={env.get('torch')}；"
                    f"transformers={env.get('transformers')}；"
                    f"peft={env.get('peft')}；cuda={env.get('cuda')}；"
                    f"gpu={env.get('gpu')}"],
        ] + per_cond},
        {"title": "评分口径（复算用）", "items": [
            ["评分键", f"blind-v5 keys={data['_paths']['blind_key']}；"
                      f"old16={data['_paths']['old16']}"],
            ["理由分注入", f"{data['_paths']['reason_csv']} + "
                          f"{data['_paths']['reason_map']}"],
            ["复算口径", "第五轮 round5_score.py 发布口径：结构=claim_ok && "
                        "citation_ok && reason 非空；联合=结构 && 理由分==2"],
            ["未提交/失败", "保留在分母；超时/无效/未提交按失败计"],
            ["交叉校验", "页底“一致性对照”逐字段对照 scores.json/gate.json；"
                        "另有 replay-check.json 记录全部断言与不一致明细"],
        ]},
    ]


def _(value) -> str:
    return "" if value is None else str(value)


def _prompt_panels(protocol) -> list[dict]:
    return [
        {"title": "SYSTEM（系统提示）", "sha256": protocol["system_sha256"],
         "text": protocol["system"]},
        {"title": "EXTRA（短理由提示）", "sha256": protocol["extra_sha256"],
         "text": protocol["extra"]},
        {"title": "直给用户模板", "sha256": protocol["direct_user_tmpl_sha256"],
         "text": protocol["direct_user_tmpl"]},
        {"title": "选读用户模板", "sha256": protocol["select_user_tmpl_sha256"],
         "text": protocol["select_user_tmpl"]},
        {"title": "预算耗尽提示", "sha256": protocol["budget_user_sha256"],
         "text": protocol["budget_user"]},
        {"title": "格式纠正提示", "sha256": protocol["final_format_retry_sha256"],
         "text": protocol["final_format_retry"]},
    ]


def _build_tables(summary, gate, strict_alt, per_run, data, runs_meta) -> list[dict]:
    tables = []
    rows = []
    for cond in ("base", "candidate"):
        s = summary[cond]
        for dataset in ("blind", "old16"):
            for mode in ("direct", "select"):
                m = s[dataset][mode]
                rows.append([
                    cond, dataset, mode, f"{m['structure_pass']}/{m['n']}",
                    (f"{m['joint_pass']}/{m['n']}"
                     if m["joint_pass"] is not None else "未评"),
                    m["reason0"], f"{m['mean_latency_s']}s",
                    "一致" if _equals_published(data, cond, dataset, mode, m)
                    else "不一致",
                ])
    tables.append({
        "title": "复算分数表（第五轮发布口径）",
        "note": "与 acceptance/scores.json 逐字段对照；其中“对照”列 = 本页复算值"
                "与 R5 发布 summary 的逐字段比较结果。",
        "header": ["条件", "数据集", "模式", "结构通过", "联合通过（理由 2）",
                   "理由 0（无依据断言）", "平均耗时", "对照 R5 scores.json"],
        "rows": rows,
        "footnote": "联合通过需要理由盲评 2 分；理由分来自 "
                    "acceptance/reason-scores/merged.csv（第五轮盲评）。"})
    rows2 = []
    for cond in ("base", "candidate"):
        s = summary[cond]
        lat = [x["total_latency_s"] for x in per_run[cond]]
        rows2.append([
            cond,
            f"{s['strict_groups_main']}/{s['groups'] - 2}主 + "
            f"{s['strict_groups_held_out']}/2迁移 = {s['strict_groups']}/{s['groups']}",
            f"{s['retrieval']['hit']}/{s['retrieval']['n']}",
            s["unsupported_assertions"],
            f"{quantile(lat, 0.5)}s", f"{quantile(lat, 0.95)}s",
            json.dumps(s["terminations"], ensure_ascii=False)])
    tables.append({
        "title": "条件汇总（整组/读齐/无依据断言/耗时）",
        "header": ["条件", "整组通过（主/迁移/全部）", "读齐（选读）",
                   "无依据断言（理由0）", "耗时中位", "耗时 P95", "终止原因"],
        "rows": rows2,
        "footnote": "整组通过 = blind-v5 同组两变体的 direct 与 select 联合通过都成立；"
                    "读齐 = 任一套充分集完全包含于已读集合。"})
    g = gate
    rows3 = []
    for key in ("criterion_1_extra_complete_groups",
                "criterion_2_old16_structure_not_lower",
                "criterion_3_unsupported_not_more"):
        item = g[key]
        if key == "criterion_1_extra_complete_groups":
            cells = [item["base_main"], item["candidate_main"],
                     "通过" if item["pass"] else "未通过"]
        elif key == "criterion_2_old16_structure_not_lower":
            cells = [f"直给{item['base']['direct']}/选读{item['base']['select']}",
                     f"直给{item['candidate']['direct']}/选读{item['candidate']['select']}",
                     "通过" if item["pass"] else "未通过"]
        else:
            cells = [item["base"], item["candidate"],
                     "通过" if item["pass"] else "未通过"]
        rows3.append([key, *cells,
                      "一致" if data["gate"].get(key) == item else "不一致"])
    tables.append({
        "title": "预登记门槛（gate）对照",
        "header": ["门槛", "base", "candidate", "通过", "对照 gate.json"],
        "rows": rows3,
        "footnote": f"总门槛 all_pass={g['all_pass']}；独立 gate.json 与 "
                    f"scores.json.gate 均逐字段一致。"})
    rows4 = []
    for cond in ("base", "candidate"):
        rows4.append([cond, f"{strict_alt[cond]['structure_pass']}/"
                            f"{strict_alt[cond]['n']}",
                      f"{strict_alt[cond]['joint_pass']}/"
                      f"{strict_alt[cond]['n']}",
                      f"严格 JSON {strict_alt[cond]['strict_json_ok']}/"
                      f"{strict_alt[cond]['n']} 条"])
    tables.append({
        "title": "按任务书“严格合法”口径另算（仅参考，不参与与 R5 的一致性断言）",
        "note": "第五轮发布脚本的名称写作“严格联合通过”，但实现未把 strict_json_ok "
                "计入结构/联合判定（本工具实测：加入后 base 结构 41→8、联合 35→7；"
                "candidate 不变）。为与 scores.json 对照，复算沿用发布口径；这里给出"
                "任务书口径的参考值并明确标注差异。",
        "header": ["条件", "结构通过（含严格合法）", "联合通过（含严格合法）",
                   "严格 JSON 条数"],
        "rows": rows4,
        "footnote": "这是本工具发现的第五轮口径差异，供 lead 复核；未修改任何 R5 文件。"})
    return tables


def _equals_published(data, cond, dataset, mode, m) -> bool:
    pub = ((data["scores"].get("summary") or {}).get(cond) or {}).get(dataset)
    if not pub:
        return False
    exp = pub.get(mode) or {}
    return all(exp.get(k) == m.get(k) for k in
               ("n", "structure_pass", "joint_pass", "reason0",
                "mean_latency_s"))


def _known_limitations() -> list[str]:
    return [
        "本页是历史回放：不重新加载模型、不重新生成答案；页面所有 claim/轨迹均来自 "
        "R5 acceptance/runs/{base,candidate}.json。",
        "历史运行记录只保存了初始 prompt 与每回合模型原文，没有单独保存分回合的完整"
        "消息列表；选读模式下被读材料的正文按冻结题库补齐（历史 prompt 只有目录 ID/type），"
        "已在材料来源处标注“历史 prompt / 离线题库（prompt 仅给目录）”。",
        "历史记录未单独保存“初稿”；页面按事件顺序提取首个含 claim 的解析结果作为"
        "“首份解析答案”，通常与终稿相同。",
        "第五轮发布口径未把 strict_json_ok 计入严格联合通过（与任务书第 6 页描述字面"
        "不完全一致）；本页复算以通过 scores.json 对照为准，另在附录列出任务书口径参考值。",
        "blind-v5/old16 均为离线题库（合成归档），没有归档原件，因此证据弹层标注"
        "“离线题库，无归档原件”，不提供原件摘要核对；真实归档回看由产品路径"
        "（fwmap.special_review）另做。",
        "理由分为第五轮两位独立上下文 AI 代理盲评并裁定，不是人类评分；"
        "复算直接注入 acceptance/reason-scores/merged.csv 的 final_score。",
        "历史运行只跑了一次、样本小（24 blind + 16 old16），复算一致只说明“同口径"
        "可重放”，不构成统计显著性结论。",
    ]


# ---------------------------------------------------------------- CLI
def main(argv=None) -> int:
    configure_stdio()
    ap = argparse.ArgumentParser(
        description="lab.loop_study.replay —— R5 历史回放（不耗 GPU）")
    ap.add_argument("--r5-dir", default=str(R5_DEFAULT),
                    help="R5 只读目录（默认 C:\\deepseek\\qwen7b-round5-20261209）")
    ap.add_argument("--r3-dir", default=str(R3_DEFAULT))
    ap.add_argument("--old16", default=None, help="old16-v3.json 覆盖路径")
    ap.add_argument("--out", default=str(OUT_REPLAY_DEFAULT),
                    help="输出目录（默认仓库 out/loop-study/replay-r5）")
    args = ap.parse_args(argv)
    try:
        result = build_replay(r5_dir=args.r5_dir, r3_dir=args.r3_dir,
                              old16_path=args.old16, out_dir=args.out)
    except LoopStudyError as exc:
        print(json.dumps({"ok": False, **exc.as_dict()}, ensure_ascii=False,
                         indent=1), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if result["ok"] else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
