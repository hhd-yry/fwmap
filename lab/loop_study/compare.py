# -*- coding: utf-8 -*-
"""离线上线对照页：双栏按题号对齐、筛选、引用证据弹层（无 CDN、无外网依赖）。

用法：
  python -m lab.loop_study.compare --experiment out/loop-study/dev
  python -m lab.loop_study.compare --experiment <dir> --left B --right B+ --out <html>

页面的同一套渲染器也供 replay.py 复用（历史回放页 = 带 banner/对照复算表的对照页）。

证据规则：
- 只打开“登记材料”：离线题库正文来自 cases/历史 prompt；真实归档正文来自
  build_catalog 冻结快照，并在打开时用 ``fwmap.special_review.locate_citation``
  重新核对源文件摘要（原件变化显示“摘要不一致”，缺失显示“字段缺失”）；
- 离线题库明确标注“离线题库，无归档原件”；
- 不读取、不嵌入任何归档之外的本地文件。
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from collections import Counter, OrderedDict
from pathlib import Path

from . import (LoopStudyError, configure_stdio, ensure_repo_on_path, load_json,
               now_iso, sha256_file, sha256_json, short_path, write_text_atomic)


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def js_json(obj) -> str:
    """嵌入 <script type="application/json"> 的安全 JSON。"""
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return text.replace("</", "<\\/").replace("\u2028", "\\u2028") \
        .replace("\u2029", "\\u2029")


# ---------------------------------------------------------------- 数据准备
def run_key(condition, dataset, case_id, mode) -> str:
    return f"{condition}|{dataset}|{case_id}|{mode}"


def _case_records_for_page(case: dict) -> OrderedDict:
    from .cases import record_text, record_type
    out = OrderedDict()
    for rid in case.get("record_order") or list(case["records"]):
        rec = case["records"][rid]
        out[rid] = {"id": rid, "type": record_type(rec),
                    "text": record_text(rec),
                    "raw_keys": sorted(rec.keys()) if isinstance(rec, dict) else []}
    return out


_ARCHIVE_CACHE: dict = {}
_LOCATE_CACHE: dict = {}


def _archive_current_digest(case: dict) -> dict | None:
    source = case.get("source") or {}
    archive = source.get("archive")
    if not archive:
        return None
    cache_key = str(archive)
    if cache_key in _ARCHIVE_CACHE:
        return _ARCHIVE_CACHE[cache_key]
    try:
        ensure_repo_on_path()
        from fwmap import special_review as SR
        if not Path(archive).is_dir():
            result = {"status": "unreadable",
                      "reason": f"归档目录不可读：{archive}"}
        else:
            cur = SR.archive_digest(archive)
            frozen = (source.get("archive_digest") or {}).get("sha256")
            match = (cur.get("sha256") == frozen) if frozen else None
            result = {"status": "match" if match else "changed",
                      "current_sha256": cur.get("sha256"),
                      "frozen_sha256": frozen,
                      "method": "archive_digest（排除 reviews/）"}
    except Exception as exc:                                 # noqa: BLE001
        result = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"}
    _ARCHIVE_CACHE[cache_key] = result
    return result


def _live_locate(case: dict, mid: str) -> dict:
    """按冻结的登记材料回源核对当前位置/摘要（只读原归档）。"""
    source = case.get("source") or {}
    archive = source.get("archive")
    if not archive or not Path(archive).is_dir():
        return {"status": "archive_missing", "reason": f"归档不可读：{archive}"}
    cache_key = f"{archive}|{mid}"
    if cache_key in _LOCATE_CACHE:
        return _LOCATE_CACHE[cache_key]
    meta = (source.get("material_meta") or {}).get(mid) or {}
    material = {"id": mid, "type": meta.get("type"), "text": meta.get("text"),
                "source": meta.get("source")}
    fields = meta.get("evidence_fields") or []
    if fields:
        material["evidence_fields"] = fields
    try:
        ensure_repo_on_path()
        from fwmap import special_review as SR
        located = SR.locate_citation(material, archive)
        result = {"status": located.get("status"),
                  "reason": located.get("reason"),
                  "source_digest": located.get("source_digest")}
    except Exception as exc:                                 # noqa: BLE001
        result = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"}
    _LOCATE_CACHE[cache_key] = result
    return result


def _evidence_entry(case: dict, mid: str, *, reveal_keys: bool) -> dict:
    rec = case["records"].get(mid)
    from .cases import record_text, record_type
    dataset = case["dataset"]
    source = case.get("source") or {}
    entry = {
        "id": mid,
        "case_id": case["case_id"],
        "dataset": dataset,
        "dataset_label": case.get("dataset_label") or dataset,
        "type": record_type(rec) if rec is not None else "未登记",
        "text": record_text(rec) if rec is not None else "",
        "in_case": rec is not None,
        "source": source.get("bank") or ("archive" if source.get("archive")
                                         else "unknown"),
        "source_note": "",
        "check": {},
    }
    if dataset == "archive" and source.get("archive"):
        meta = (source.get("material_meta") or {}).get(mid) or {}
        entry["source_note"] = f"真实归档：{source.get('archive')}"
        digest = _archive_current_digest(case) or {}
        live = _live_locate(case, mid)
        if digest.get("status") == "changed":
            label = "摘要不一致：归档原件在本页生成前后已变化"
        elif digest.get("status") in ("unreadable", "error"):
            label = f"归档不可读：{digest.get('reason')}"
        elif digest.get("status") == "match":
            label = "摘要一致：当前归档与冻结摘要相同"
        else:
            label = "未冻结摘要，无法核对"
        entry["check"] = {
            "kind": "archive_live",
            "frozen_locate_status": meta.get("locate_status"),
            "current_locate_status": live.get("status"),
            "current_locate_reason": live.get("reason"),
            "current_status_label": label,
            "fields": meta.get("evidence_fields"),
        }
    elif source.get("bank"):
        entry["source_note"] = (
            f"离线题库 {source.get('bank')}：本题无归档原件，正文来自冻结题库/历史 prompt；"
            "不提供原件摘要核对。")
        entry["check"] = {"kind": "offline_bank",
                          "status": "offline",
                          "label": "离线题库，无归档原件"}
    else:
        entry["source_note"] = "来源未登记。"
    if reveal_keys:
        key = case.get("key")
        if key:
            entry["expected"] = key.get("expected")
            entry["sufficient_evidence_sets"] = key.get(
                "sufficient_evidence_sets")
            entry["key_facts"] = key.get("key_facts")
            entry["key_note"] = key.get("score_note")
    return entry


def build_evidence_map(cases: list[dict], *, reveal_keys: bool) -> dict:
    ev = OrderedDict()
    for case in cases:
        for rid in case.get("record_order") or list(case["records"]):
            ev[f"{case['case_id']}|{rid}"] = _evidence_entry(
                case, rid, reveal_keys=reveal_keys)
    return ev


def _visible_materials_from_prompt(prompt: list[dict], case: dict) -> list[dict]:
    """从历史 prompt 的用户消息里解析可见材料（直接取当时文本）。"""
    user = ""
    for m in prompt or []:
        if m.get("role") == "user":
            user = m.get("content") or ""
            break
    from .cases import record_text, record_type
    out = []
    direct_ids = []
    for line in user.splitlines():
        m = re.match(r"\s{2}([^\s:：]+): (\{.*\})\s*$", line)
        if m:
            rid = m.group(1)
            try:
                rec = json.loads(m.group(2))
            except ValueError:
                rec = {"type": "text", "text": m.group(2)}
            out.append({"id": rid, "type": record_type(rec),
                        "text": record_text(rec), "from": "prompt"})
            direct_ids.append(rid)
    if out:
        return out
    for line in user.splitlines():
        m = re.match(r"\s{2}([^\s（(]+)（([^）)]*)）\s*$", line)
        if m:
            rid, mtype = m.group(1), m.group(2)
            rec = case["records"].get(rid)
            out.append({"id": rid, "type": mtype,
                        "text": record_text(rec) if rec is not None else "",
                        "from": "bank_via_catalog"})
    return out


def _events_view(rec: dict) -> list[dict]:
    """读取/提交轨迹：只保留可读字段，raw 放 details。"""
    out = []
    for ev in rec.get("events") or []:
        out.append({
            "step": ev.get("step"), "phase": ev.get("phase"),
            "kind": ev.get("kind"), "requested": ev.get("requested"),
            "latency_s": ev.get("latency_s"),
            "new_tokens": ev.get("new_tokens"),
            "strict_json_ok": ev.get("strict_json_ok"),
            "parsed": ev.get("parsed"),
            "raw": ev.get("raw"),
            "final_problem": ev.get("final_problem"),
        })
    for ev in ((rec.get("review") or {}).get("events") or []):
        out.append({
            "step": ev.get("step"), "phase": "review", "kind": "review",
            "latency_s": ev.get("latency_s"),
            "new_tokens": ev.get("new_tokens"),
            "strict_json_ok": ev.get("strict_json_ok"),
            "parsed": ev.get("parsed"), "raw": ev.get("raw"),
        })
    return out


def collect_experiment_model(exp_dir, *, left=None, right=None,
                             title=None, reveal_keys=False) -> dict:
    """从实验目录构建对照页模型（供 compare 页面与 replay 复用）。"""
    from . import score as S
    from . import cases as C
    exp = Path(exp_dir)
    evaluated = S.evaluate_experiment(exp, scoring_mode="r6-strict")
    result = evaluated["result"]
    consumed_metrics = None
    metrics_path = exp / "metrics.json"
    if metrics_path.is_file():
        try:
            consumed_metrics = load_json(metrics_path)
        except LoopStudyError:
            consumed_metrics = None
    if consumed_metrics:
        # 用 score.py 最近一次写入的指标（含外部理由分），避免页面对不上评分结果
        result = consumed_metrics
        result.setdefault("notes", [])
    experiment = evaluated["experiment"]
    manifest = experiment["manifest"]
    all_cases = experiment["cases"]
    keys = experiment["keys"]
    rows = experiment["rows"]
    conditions = [c["name"] for c in manifest.get("conditions") or []]
    if left or right:
        if left not in conditions:
            raise LoopStudyError(f"左侧条件不在 manifest：{left}", stage="compare")
        if right not in conditions:
            raise LoopStudyError(f"右侧条件不在 manifest：{right}", stage="compare")
        shown = [left, right]
    else:
        shown = conditions[:2]
    if len(shown) < 2:
        raise LoopStudyError("对照页需要至少两个条件（manifest conditions）",
                             stage="compare")
    # 评分明细
    detail_path = exp / "score-detail.json"
    scores = {}
    if detail_path.is_file():
        detail = load_json(detail_path)
        for row in detail.get("per_run") or []:
            scores[f"{row['condition']}|{row['dataset']}|{row['case_id']}|{row['mode']}"] = row
    # 用例/证据
    page_cases = []
    for case in all_cases:
        records = _case_records_for_page(case)
        if reveal_keys:
            case["key"] = keys.get(case["case_id"])
        else:
            case.pop("key", None)
        page_cases.append({
            "case_id": case["case_id"], "dataset": case["dataset"],
            "dataset_label": case.get("dataset_label"),
            "group_id": case.get("group_id"), "category": case.get("category"),
            "question": case["question"], "choices": list(case["choices"]),
            "records": records,
            "record_order": list(case.get("record_order") or records),
            "mode_policy": list(case.get("mode_policy") or
                                ["direct", "select"]),
            "source": case.get("source"),
            "key": case.get("key"),
            "runnable": case.get("runnable", True),
        })
    # run 视图
    run_views = {}
    for rec in rows:
        cond = rec["condition"]
        if cond not in shown:
            continue
        case = next((c for c in all_cases if c["case_id"] == rec["case_id"]), None)
        if case is None:
            continue
        key = run_key(cond, case["dataset"], case["case_id"], rec["mode"])
        visible = list(rec.get("visible") or [])
        if rec["mode"] == "direct" or case.get("fixed_read_ids"):
            visible = list(case.get("record_order") or [])
        run_views[key] = {
            "condition": cond,
            "dataset": case["dataset"],
            "case_id": case["case_id"],
            "mode": rec["mode"],
            "termination": rec.get("termination"),
            "steps": rec.get("steps"),
            "reads": list(rec.get("reads") or []),
            "read_attempts": rec.get("read_attempts"),
            "visible": visible,
            "events": _events_view(rec),
            "draft": rec.get("draft"),
            "draft_source": ("record" if rec.get("draft") else None),
            "final": rec.get("final") or {},
            "final_problem": rec.get("final_problem"),
            "strict_json_ok": rec.get("strict_json_ok"),
            "json_extra_text": rec.get("json_extra_text"),
            "total_latency_s": rec.get("total_latency_s"),
            "total_new_tokens": rec.get("total_new_tokens"),
            "prompt_tokens_first": rec.get("prompt_tokens_first"),
            "model": rec.get("model"),
            "review": rec.get("review"),
            "prompt": rec.get("prompt") or [],
            "visible_materials": _visible_materials_from_prompt(
                rec.get("prompt") or [], case),
            "score": scores.get(key),
            "source_run_id": rec.get("run_id") or rec.get("source_run_id"),
        }
    conditions_meta = []
    for name in shown:
        cond = next((c for c in manifest.get("conditions") or []
                     if c["name"] == name), {"name": name})
        conditions_meta.append({
            "key": name, "label": cond.get("label") or name,
            "kind": cond.get("kind"), "condition": cond,
            "n_runs": sum(1 for v in run_views.values() if v["condition"] == name),
        })
    model = {
        "title": title or f"loop_study 对照页 — {exp.name}",
        "generated_at": now_iso(),
        "generated_by": "lab.loop_study.compare",
        "banner": {"kind": "live",
                   "title": "实时运行记录（本轮运行，非历史回放）",
                   "lines": [f"实验目录：{exp}",
                             f"manifest：{short_path(manifest.get('manifest_path'), 120)}",
                             "页面只读 runs/ 与评分结果；没有在此页重新生成任何模型答案。"]},
        "experiment": str(exp),
        "manifest": {
            "sha256": sha256_file(exp / "manifest.json"),
            "frozen_sha256": manifest.get("frozen_sha256"),
            "created_at": manifest.get("created_at"),
            "repo": manifest.get("repo"),
            "env": manifest.get("env"),
            "models": manifest.get("models"),
            "protocol": manifest.get("protocol"),
            "seed": manifest.get("seed"),
            "timeout_s": manifest.get("timeout_s"),
            "decoding": manifest.get("decoding"),
            "read_budget": manifest.get("read_budget"),
            "max_steps": manifest.get("max_steps"),
            "modes": manifest.get("modes"),
            "cases_summary": manifest.get("cases_summary"),
        },
        "conditions": conditions_meta,
        "cases": page_cases,
        "runs": run_views,
        "scores": scores,
        "reveal_keys": reveal_keys,
        "scoring_mode": "r6-strict",
        "joint_field": "joint_pass_strict",
        "score_mode_label": "R6 严格联合通过（严格合法+claim+citations+理由 2 分）",
        "evidence": build_evidence_map(all_cases, reveal_keys=reveal_keys),
        "filters": {"datasets": [], "groups": [], "tags": []},
        "config_panels": _live_config_panels(manifest, result),
        "prompt_panels": _protocol_prompt_panels(manifest),
        "score_table": _metrics_table(result),
        "metrics_source": (str(metrics_path.resolve())
                           if consumed_metrics else "recomputed"),
        "check_table": None,
        "notes": _live_notes(result),
        "focus_links": [],
        "metrics": result,
    }
    _fill_filters(model)
    return model


def _live_config_panels(manifest: dict, metrics: dict) -> list[dict]:
    env = manifest.get("env") or {}
    models = manifest.get("models") or {}
    qwen = models.get("qwen") or {}
    proto = manifest.get("protocol") or {}
    decoding = manifest.get("decoding") or {}
    reason = metrics.get("reason_scores") or {}
    panels = [
        {"title": "清单与冻结", "items": [
            ["manifest 冻结 sha256", manifest.get("frozen_sha256")],
            ["仓库提交", (manifest.get("repo") or {}).get("commit")],
            ["仓库分支/脏", f"{(manifest.get('repo') or {}).get('branch')} / "
                            f"{(manifest.get('repo') or {}).get('dirty')}"],
            ["用例", json.dumps(manifest.get("cases_summary") or {},
                                ensure_ascii=False)],
            ["种子", manifest.get("seed")],
            ["超时（秒/次）", manifest.get("timeout_s")],
            ["恢复键规则", manifest.get("resume_key_rule")],
        ]},
        {"title": "提示与解码（动态复用 R5 常量）", "items": [
            ["系统提示 sha256", proto.get("system_sha256")],
            ["附加理由提示 sha256", proto.get("extra_sha256")],
            ["直给模板 sha256", proto.get("direct_user_tmpl_sha256")],
            ["选读模板 sha256", proto.get("select_user_tmpl_sha256")],
            ["B+ 复核提示 sha256", proto.get("review_user_sha256")],
            ["读取预算 / 回合上限", f"{manifest.get('read_budget')} / "
                                    f"{manifest.get('max_steps')}"],
            ["每次新 token 上限", decoding.get("max_new_tokens")],
            ["解码", "贪心 do_sample=false" if decoding.get("do_sample") is False
             else decoding.get("do_sample")],
            ["格式纠正次数", manifest.get("format_corrections")],
        ]},
        {"title": "权重与精度", "items": [
            ["Qwen 基座", qwen.get("base")],
            ["基座 config sha256", qwen.get("base_config_sha256")],
            ["R5 适配器", qwen.get("adapter")],
            ["适配器权重 sha256", qwen.get("adapter_weight_sha256")],
            ["精度", qwen.get("precision")],
            ["Python / torch / transformers / peft",
             f"{env.get('python')} / {pkg_join(env)}"],
        ]},
        {"title": "评分口径", "items": [
            ["评分模式", metrics.get("scoring_mode")],
            ["理由分", ("已注入：" + str(reason.get("source")))
             if reason.get("loaded") else
             (reason.get("note") or "未评（占位）")],
            ["联合通过口径", "严格合法 + claim 正确 + citations 恰好一套充分集且已读 "
                        "+ 理由 2 分"],
        ]},
    ]
    return panels


def pkg_join(env: dict) -> str:
    p = env.get("packages") or {}
    return " / ".join(str(p.get(k)) for k in ("torch", "transformers", "peft"))


def _protocol_prompt_panels(manifest: dict) -> list[dict]:
    proto = manifest.get("protocol") or {}
    texts = manifest.get("protocol_texts") or {}
    pairs = [
        ("system_text", "system_sha256", "系统提示（SYSTEM）"),
        ("extra_text", "extra_sha256", "附加理由提示（EXTRA）"),
        ("direct_user_tmpl", "direct_user_tmpl_sha256", "直给用户模板"),
        ("select_user_tmpl", "select_user_tmpl_sha256", "选读用户模板"),
        ("budget_user", "budget_user_sha256", "预算耗尽提示"),
        ("final_format_retry", "final_format_retry_sha256", "格式纠正提示"),
        ("review_user", "review_user_sha256", "B+ 复核提示（本轮新增，已冻结）"),
    ]
    panels = []
    for text_key, sha_key, title in pairs:
        text = texts.get(text_key)
        if text is None:
            continue
        panels.append({"title": title,
                       "sha256": texts.get(sha_key) or proto.get(sha_key),
                       "text": text})
    return panels


def _live_notes(metrics: dict) -> list[str]:
    notes = list(metrics.get("notes") or [])
    notes.append("本页离线可打开：样式与脚本内联，无 CDN/外网依赖。")
    notes.append("引用弹层只打开登记材料；真实归档会在打开时复核源文件摘要。")
    return notes


def _metrics_table(result: dict) -> dict | None:
    rows = []
    for cond, m in (result.get("conditions") or {}).items():
        if m.get("blocked"):
            rows.append([cond, "阻塞", m["blocked"].get("reason"), "", "", "",
                         "", ""])
            continue
        cells = m.get("datasets") or {}
        for dataset, ds in cells.items():
            modes = ds.get("modes") or {}
            for mode, mm in modes.items():
                rows.append([
                    cond, f"{dataset}/{mode}",
                    f"{mm.get('structure_pass')}/{mm.get('n')}",
                    _num(mm.get("joint_pass_strict")),
                    f"{mm.get('first_answer_legal')}/{mm.get('n')}",
                    ", ".join(f"{k}×{v}" for k, v in
                              (mm.get("terminations") or {}).items()),
                    f"{mm.get('latency', {}).get('median_s')}s / "
                    f"{mm.get('latency', {}).get('p95_s')}s",
                    json.dumps(mm.get("terminations") or {}, ensure_ascii=False),
                ])
    if not rows:
        return None
    return {"title": "运行指标（score.py 计算）",
            "header": ["条件", "数据集/模式", "结构通过", "严格联合通过",
                       "首答合法", "终止原因", "耗时 中位/P95", "终止分布"],
            "rows": rows,
            "footnote": "指标由 score.py 独立读取评分键计算；未提交/失败保留在分母。"}


def _num(v):
    return "未评" if v is None else v


def _fill_filters(model: dict) -> None:
    datasets = OrderedDict()
    groups = OrderedDict()
    tags = OrderedDict()
    for case in model["cases"]:
        datasets.setdefault(case["dataset"], case.get("dataset_label")
                            or case["dataset"])
        if case.get("group_id"):
            groups.setdefault(case["group_id"], case["group_id"])
    model["filters"]["datasets"] = [{"key": k, "label": v}
                                    for k, v in datasets.items()]
    model["filters"]["groups"] = [{"key": k, "label": v}
                                  for k, v in groups.items()]
    tag_labels = _tag_labels(model)
    for case in model["cases"]:
        pair_tags = set()
        for mode in ("direct", "select"):
            for cond in model["conditions"]:
                view = model["runs"].get(run_key(cond["key"], case["dataset"],
                                                 case["case_id"], mode))
                if view is None:
                    continue
                pair_tags.update(error_tags(view, model))
        if not pair_tags:
            pair_tags.add("no_run")
        for t in pair_tags:
            tags.setdefault(t, tag_labels.get(t, t))
    model["filters"]["tags"] = [{"key": k, "label": v}
                                for k, v in tags.items()]


def _tag_labels(model) -> dict:
    return {
        "missing": "缺失记录",
        "no_run": "无运行记录",
        "joint_pass": "联合通过",
        "joint_fail_claim": "结论错",
        "joint_fail_citation": "引用错",
        "joint_fail_read": "读未齐",
        "joint_fail_reason": "理由未满分/无依据",
        "joint_fail_strict": "格式不严格",
        "format_invalid": "格式无效",
        "unsubmitted": "未提交",
        "review_invalid": "复核无效",
        "archive_identity": "归档身份未通过",
        "ungrounded": "引用未读材料",
        "pre_model_stop": "载入模型前停止",
    }


def error_tags(view: dict, model: dict) -> set:
    tags = set()
    score = view.get("score") or {}
    joint_field = model.get("joint_field") or "joint_pass_strict"
    termination = view.get("termination")
    if termination in ("no_valid_json", "format_invalid", "max_steps",
                       "timeout", "backend_error", "host_error",
                       "submitted_with_problem"):
        if termination == "format_invalid":
            tags.add("format_invalid")
        if termination in ("max_steps", "no_valid_json", "timeout",
                           "backend_error", "host_error"):
            tags.add("unsubmitted")
    if termination == "review_invalid":
        tags.add("review_invalid")
    if termination in ("pre_model_stop_catalog", "pre_model_stop"):
        tags.add("pre_model_stop")
    if score:
        if score.get(joint_field):
            tags.add("joint_pass")
        else:
            if score.get("claim_ok") is False:
                tags.add("joint_fail_claim")
            if score.get("citation_ok") is False:
                tags.add("joint_fail_citation")
                if score.get("missing_read"):
                    tags.add("joint_fail_read")
            if score.get("reason_score") is not None and \
                    score.get("reason_score") != 2:
                tags.add("joint_fail_reason")
            if score.get("strict_json_ok") is False:
                tags.add("joint_fail_strict")
            if score.get("ungrounded"):
                tags.add("ungrounded")
    elif view.get("strict_json_ok") is False:
        tags.add("joint_fail_strict")
    return tags


# ---------------------------------------------------------------- HTML 渲染
CSS = """
:root{--bg:#f6f7fb;--card:#fff;--ink:#1f2937;--muted:#667085;--line:#d7dce7;
--left:#e8f1ff;--left-line:#9ec1f0;--right:#eefaf1;--right-line:#9fd8b0;
--bad:#b42318;--good:#067647;--warn:#b54708;--hist:#fff4e5;--hist-line:#f0b429}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:"Microsoft YaHei",
"Segoe UI",system-ui,sans-serif;font-size:14px;line-height:1.55}
header.top{padding:18px 24px 8px;background:#fff;border-bottom:1px solid var(--line)}
h1{font-size:20px;margin:0 0 6px}
h2{font-size:17px;margin:22px 0 8px}
h3{font-size:15px;margin:14px 0 6px}
.muted{color:var(--muted)} .small{font-size:12px}
.banner{margin:14px 24px 6px;padding:14px 18px;border:2px solid var(--hist-line);
background:var(--hist);border-radius:10px}
.banner.live{border-color:#9ec1f0;background:#eef6ff}
.banner .btitle{font-size:18px;font-weight:700;color:#8a4b00;margin-bottom:4px}
.banner.live .btitle{color:#12467b}
.banner ul{margin:6px 0 0 18px;padding:0}
main{padding:0 24px 60px;max-width:1560px;margin:0 auto}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:12px 16px;margin:12px 0}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid var(--line);padding:6px 8px;vertical-align:top;
text-align:left;font-size:13px}
th{background:#f1f4fa;font-weight:600}
code,.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px;
word-break:break-all}
details{margin:4px 0}
summary{cursor:pointer;color:#12467b}
.toolbar{position:sticky;top:0;z-index:20;background:#fff;border:1px solid
var(--line);border-radius:10px;padding:10px 12px;margin:12px 0;
display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.toolbar label{font-size:12px;color:var(--muted);display:flex;gap:4px;
align-items:center}
.toolbar select,.toolbar input{font-size:13px;padding:4px 6px;border:1px solid
var(--line);border-radius:6px;background:#fff;color:var(--ink)}
.pair{border:1px solid var(--line);border-radius:10px;margin:16px 0;
background:#fff;overflow:hidden}
.pair-head{padding:10px 14px;background:#f8fafc;border-bottom:1px solid var(--line)}
.pair-head .cid{font-weight:700;font-family:Consolas,monospace}
.pair-head .q{margin-top:4px}
.pair-head .opts{color:var(--muted);font-size:12px;margin-top:2px}
.modegrid{display:grid;grid-template-columns:1fr 1fr}
.cell{padding:10px 12px;border-top:1px solid var(--line);min-width:0}
.cell.left{background:var(--left);border-right:1px solid var(--left-line)}
.cell.right{background:var(--right);border-left:1px solid var(--right-line)}
.cell.missing{background:#fafafa;color:var(--muted)}
.mode-tag{display:inline-block;font-size:11px;color:#fff;background:#475467;
border-radius:10px;padding:1px 8px;margin-right:6px}
.cond-label{font-weight:700;font-size:13px;margin:0 0 4px}
.badges{margin:4px 0 6px;display:flex;gap:4px;flex-wrap:wrap}
.badge{font-size:11px;border-radius:9px;padding:1px 8px;border:1px solid var(--line);
background:#fff}
.badge.good{color:var(--good);border-color:#a6e0be;background:#eafaf0}
.badge.bad{color:var(--bad);border-color:#f3b5ae;background:#fff1ef}
.badge.warn{color:var(--warn);border-color:#f7cf9a;background:#fff7e8}
.chip{display:inline-block;font-family:Consolas,monospace;font-size:11px;
border:1px solid #9ec1f0;background:#fff;border-radius:8px;padding:0 6px;
margin:2px 3px 2px 0;cursor:pointer}
.chip:hover{background:#f0f6ff}
.chip.unread{border-style:dashed;color:var(--muted)}
.chip.cited{border-color:#067647;color:var(--good);font-weight:700}
.kv{font-size:12px;color:var(--muted)}
.kv b{color:var(--ink);font-weight:600}
.finalbox{border:1px dashed var(--line);border-radius:8px;padding:6px 8px;
margin:6px 0;background:#fff}
.finalbox .claim{font-weight:700}
.ev{display:none;position:fixed;inset:0;background:rgba(15,23,42,.45);
z-index:100;align-items:center;justify-content:center}
.ev.open{display:flex}
.ev .card{background:#fff;max-width:820px;width:92%;max-height:82vh;
overflow:auto;border-radius:12px;padding:18px 20px;border:1px solid var(--line)}
.ev table{margin-top:8px}
.ev .close{float:right;cursor:pointer;color:var(--muted);border:1px solid
var(--line);border-radius:6px;background:#fff;padding:0 8px}
.legend{display:flex;gap:10px;flex-wrap:wrap;font-size:12px;color:var(--muted)}
.ok{color:var(--good);font-weight:700}.fail{color:var(--bad);font-weight:700}
.footnote{color:var(--muted);font-size:12px;margin-top:6px}
.trace{border-left:3px solid #d7dce7;margin:4px 0 4px 4px;padding-left:10px}
.trace .step{font-size:12px;color:var(--muted)}
.evidence-list .chip{margin-top:2px}
@media (max-width:1100px){.modegrid{grid-template-columns:1fr}}
@media print{.toolbar{display:none}}
"""

JS = """
(function(){
  const EVIDENCE = JSON.parse(document.getElementById('evidence-json').textContent);
  const modal = document.getElementById('ev-modal');
  const body = document.getElementById('ev-body');
  function esc(s){return String(s===undefined||s===null?'':s).replace(/[&<>"']/g,
    c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
  function openEv(key){
    const e = EVIDENCE[key];
    if(!e){body.innerHTML='<p>未登记的引用：'+esc(key)+'</p>';modal.classList.add('open');return;}
    let h = '<h2 style="margin-top:0">证据详情 · '+esc(e.id)+' · '+esc(e.type)+'</h2>';
    h += '<p class="small muted">题：'+esc(e.case_id)+'（'+esc(e.dataset_label)+'）'
       + ' · 来源：'+esc(e.source_note||e.source)+'</p>';
    h += '<div class="finalbox"><b>登记正文</b><div>'+esc(e.text)+'</div></div>';
    h += '<h3>核对状态</h3>';
    if(e.check && e.check.kind==='archive_live'){
      h += '<p>冻结时定位状态：<b>'+esc(e.check.frozen_locate_status)+'</b></p>';
      h += '<p>当前源文件：<b>'+esc(e.check.current_status_label)+'</b></p>';
      h += '<p>当前定位状态：<b>'+esc(e.check.current_locate_status)+'</b> '
         + esc(e.check.current_locate_reason||'')+'</p>';
      if(e.check.fields) h += '<p class="small muted">'+esc(JSON.stringify(e.check.fields))+'</p>';
    } else if(e.check && e.check.kind==='offline_bank'){
      h += '<p>'+esc(e.check.label)+'：正文来自冻结题库/历史 prompt，无法回到归档原件核对摘要。</p>';
    } else {
      h += '<p>'+esc(e.source_note||'来源未登记')+'</p>';
    }
    if(e.expected!==undefined){
      h += '<h3>评分键（历史记录，供解释当时判定）</h3>';
      h += '<p>expected：<b>'+esc(e.expected)+'</b></p>';
      h += '<p>充分证据集：<code>'+esc(JSON.stringify(e.sufficient_evidence_sets))+'</code></p>';
      if(e.key_facts && e.key_facts.length) h += '<p class="small">key_facts：'+esc(e.key_facts.join('；'))+'</p>';
      if(e.key_note) h += '<p class="small muted">'+esc(e.key_note)+'</p>';
    }
    h += '<p class="small muted">本弹层只打开登记材料，不读取其他本地文件。</p>';
    body.innerHTML=h; modal.classList.add('open');
  }
  window.addEventListener('DOMContentLoaded', function(){
    document.querySelectorAll('[data-ev]').forEach(el=>{
      el.addEventListener('click', ()=>openEv(el.getAttribute('data-ev')));
    });
    document.getElementById('ev-close').addEventListener('click', ()=>modal.classList.remove('open'));
    modal.addEventListener('click', ev=>{if(ev.target===modal)modal.classList.remove('open');});
    const f = {ds:document.getElementById('f-dataset'),
               mode:document.getElementById('f-mode'),
               group:document.getElementById('f-group'),
               tag:document.getElementById('f-tag'),
               q:document.getElementById('f-q'),
               reset:document.getElementById('f-reset'),
               count:document.getElementById('f-count')};
    function apply(){
      const ds=f.ds.value, mode=f.mode.value, group=f.group.value,
            tag=f.tag.value, q=(f.q.value||'').trim().toLowerCase();
      let n=0;
      document.querySelectorAll('.pair').forEach(p=>{
        let ok = (!ds || p.dataset.dataset===ds)
              && (!group || p.dataset.group===group)
              && (!mode || (p.dataset.modes||'').split(',').indexOf(mode)>=0)
              && (!tag || (p.dataset.tags||'').split(' ').indexOf(tag)>=0)
              && (!q || (p.dataset.search||'').toLowerCase().indexOf(q)>=0);
        p.style.display = ok ? '' : 'none';
        if(ok)n++;
      });
      f.count.textContent = n;
    }
    [f.ds,f.mode,f.group,f.tag].forEach(el=>el.addEventListener('change',apply));
    f.q.addEventListener('input',apply);
    f.reset.addEventListener('click',()=>{f.ds.value='';f.mode.value='';
      f.group.value='';f.tag.value='';f.q.value='';apply();});
    apply();
  });
})();
"""


def _badge(text, kind="") -> str:
    return f'<span class="badge {kind}">{esc(text)}</span>'


def _final_block(title, final, view, scores, model) -> str:
    if not isinstance(final, dict) or not final:
        return f'<div class="finalbox"><b>{esc(title)}</b>：无</div>'
    cites = final.get("citations") or []
    chips = "".join(_citation_chip(view, c, model) for c in cites) or "（无）"
    reason = final.get("reason") or ""
    return (f'<div class="finalbox"><b>{esc(title)}</b><div class="claim">claim：'
            f'{esc(final.get("claim"))}</div><div>citations：{chips}</div>'
            f'<div class="small">reason：{esc(reason)}</div></div>')


def _citation_chip(view: dict, cid: str, model: dict) -> str:
    read = cid in set(view.get("reads") or [])
    key = f"{view['case_id']}|{cid}"
    known = key in (model.get("evidence") or {})
    cls = "chip cited" if read else "chip unread"
    title = "已读材料" if read else "未读/未登记"
    if not known:
        title += "（未登记）"
    return (f'<span class="{cls}" data-ev="{esc(key)}" title="{esc(title)}">'
            f'{esc(cid)}</span>')


def _trace_html(view: dict) -> str:
    events = view.get("events") or []
    if not events:
        return '<div class="small muted">（无生成事件）</div>'
    parts = ['<div class="trace">']
    for ev in events:
        kind = ev.get("kind") or ev.get("phase") or ""
        step = ev.get("step")
        line = f"<b>#{step}</b>"
        if ev.get("phase"):
            line += f" [{esc(ev.get('phase'))}]"
        line += f" {esc(kind)}"
        if ev.get("requested"):
            line += f" 请求 {esc(ev.get('requested'))}"
        if ev.get("strict_json_ok") is not None:
            line += (" · 严格JSON=" + ("是" if ev.get("strict_json_ok")
                                      else "否"))
        if ev.get("latency_s") is not None:
            line += f" · {ev.get('latency_s')}s"
        if ev.get("new_tokens") is not None:
            line += f" · {ev.get('new_tokens')} tok"
        parts.append(f'<div class="step">{line}</div>')
        raw = ev.get("raw")
        if raw:
            parts.append(f"<details><summary>原始输出</summary>"
                         f"<pre class='mono'>{esc(raw)}</pre></details>")
        if ev.get("final_problem"):
            parts.append(f'<div class="small fail">提交问题：'
                         f'{esc(ev.get("final_problem"))}</div>')
    parts.append("</div>")
    return "".join(parts)


def _materials_html(view: dict, model: dict) -> str:
    mats = view.get("visible_materials") or []
    if not mats:
        return '<div class="small muted">（无可见材料）</div>'
    parts = ['<div class="evidence-list">']
    for mat in mats:
        key = f"{view['case_id']}|{mat['id']}"
        origin = {"prompt": "历史 prompt", "bank_via_catalog": "离线题库（prompt 仅给目录）",
                  "run_record": "运行记录"}.get(mat.get("from"),
                                                mat.get("from") or "登记材料")
        parts.append(
            f'<div class="small" style="margin:3px 0">'
            f'<span class="chip" data-ev="{esc(key)}">{esc(mat["id"])}</span>'
            f'<span class="muted">[{esc(mat["type"])}]</span> '
            f'{esc(_truncate(mat["text"], 120))}'
            f' <span class="muted">（{esc(origin)}）</span></div>')
    parts.append("</div>")
    return "".join(parts)


def _truncate(text, limit=120) -> str:
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[:limit] + "…"


def _side_html(view, cond_meta, case, model, side) -> str:
    if not view:
        return (f'<div class="cell {side} missing"><div class="cond-label">'
                f'{esc(cond_meta["key"])}</div><div class="small">（无运行记录，'
                f'未生成或不在此页条件内）</div></div>')
    if view.get("failure"):
        failure = view["failure"]
        rows = "".join(
            f'<div class="kv"><b>{esc(k)}</b>：{esc(v)}</div>'
            for k, v in (failure.get("rows") or []))
        return (f'<div class="cell {side}"><div class="cond-label">'
                f'{esc(cond_meta["key"])} · {esc(cond_meta.get("label"))}'
                f'</div><div class="finalbox" style="border-color:#f3b5ae;'
                f'background:#fff1ef"><b class="fail">载入模型前停止：'
                f'{esc(failure.get("title"))}</b>'
                f'<div class="small">{esc(failure.get("reason"))}</div>'
                f'{rows}</div></div>')
    score = view.get("score") or {}
    joint_field = model.get("joint_field") or "joint_pass_strict"
    badges = []
    if score:
        if score.get(joint_field):
            badges.append(_badge("联合通过", "good"))
        elif score.get(joint_field) is False:
            badges.append(_badge("联合未通过", "bad"))
        else:
            badges.append(_badge("联合未评（理由未评）", "warn"))
        if score.get("structure_pass"):
            badges.append(_badge("结构通过", "good"))
        elif score.get("structure_pass") is False:
            badges.append(_badge("结构未通过", "bad"))
        if score.get("claim_ok"):
            badges.append(_badge("结论正确", "good"))
        elif score.get("claim_ok") is False:
            badges.append(_badge("结论错", "bad"))
        if score.get("citation_ok"):
            badges.append(_badge("引用=充分集", "good"))
        elif score.get("citation_ok") is False:
            badges.append(_badge("引用不符", "bad"))
        if score.get("scored"):
            badges.append(_badge(
                "读齐" if view.get("read_complete") else "读未齐",
                "good" if view.get("read_complete") else "bad"))
        if view.get("reason_score") is None:
            badges.append(_badge("理由未评", "warn"))
        else:
            badges.append(_badge(f"理由 {view.get('reason_score')}/2",
                                 "good" if view.get("reason_score") == 2
                                 else "warn"))
    if view.get("strict_json_ok") is True:
        badges.append(_badge("严格JSON", "good"))
    elif view.get("strict_json_ok") is False:
        badges.append(_badge("非严格JSON", "bad"))
    model_info = view.get("model") or {}
    depth = model_info.get("requested_depth")
    actual = model_info.get("actual_depth")
    if depth is not None or actual is not None:
        badges.append(_badge(f"深度 请求{depth}/实际{actual}",
                             "good" if depth == actual else "bad"))
    head = (f'<div class="cond-label">{esc(cond_meta["key"])} · '
            f'{esc(cond_meta["label"])}</div>'
            f'<div class="badges">{"".join(badges)}</div>')
    vram = view.get("vram") or {}
    vram_txt = vram.get("torch_max_allocated_gb")
    if vram_txt is None:
        vram_txt = vram.get("cuda_peak_gb")
    kv = (f'<div class="kv">终止：<b>{esc(view.get("termination"))}</b>'
          f' · 回合 <b>{esc(view.get("steps"))}</b>'
          f' · 读取 <b>{len(view.get("reads") or [])}</b>'
          f'（请求 {esc(view.get("read_attempts"))}）'
          f' · 耗时 <b>{esc(view.get("total_latency_s"))}s</b>'
          f' · 新 token <b>{esc(view.get("total_new_tokens"))}</b>'
          f' · 峰值显存 <b>{esc(vram_txt if vram_txt is not None else "未记录")}'
          f'</b></div>')
    extra_rows = view.get("extra_rows") or []
    if extra_rows:
        kv += "<table style='margin:6px 0'>"
        for label, value in extra_rows:
            kv += (f"<tr><th style='width:34%'>{esc(label)}</th>"
                   f"<td class='mono'>{esc(value)}</td></tr>")
        kv += "</table>"
    prompt_hash = sha256_json(view.get("prompt") or []) if view.get("prompt") else None
    parts = [f'<div class="cell {side}" id="cell-{esc(view["condition"])}-'
             f'{esc(view["case_id"])}-{esc(view["mode"])}">{head}{kv}']
    parts.append('<h3 style="font-size:13px">可见材料（ID / type / 正文）</h3>')
    parts.append(_materials_html(view, model))
    parts.append('<h3 style="font-size:13px">读取轨迹</h3>')
    parts.append(_trace_html(view))
    if view.get("draft"):
        src = (model.get("draft_label") or
               ("复核前初稿" if model.get("condition_review_map", {}).get(
                   view["condition"]) else "首份答案记录"))
        parts.append(_final_block(src, view["draft"], view, score, model))
    parts.append(_final_block("终稿", view.get("final"), view, score, model))
    review = view.get("review") or {}
    if review:
        parts.append(f'<div class="small">复核：尝试={esc(review.get("attempted"))}'
                     f' · 结果={esc(review.get("outcome"))}'
                     f' · {esc(review.get("note"))}</div>')
    if view.get("final_problem"):
        parts.append(f'<div class="small fail">终稿校验问题：'
                     f'{esc(view.get("final_problem"))}</div>')
    if view.get("prompt"):
        parts.append('<details><summary>当时 prompt（system + user，逐字）</summary>')
        for m in view["prompt"]:
            parts.append(f'<div class="small"><b>{esc(m.get("role"))}</b>：'
                         f'<pre class="mono">{esc(m.get("content"))}</pre></div>')
        parts.append(f'<div class="small muted">prompt_sha256：{esc(prompt_hash)}'
                     f'</div></details>')
    parts.append("</div>")
    return "".join(parts)


def render_html(model: dict) -> str:
    conditions = model["conditions"]
    case_index = {c["case_id"]: c for c in model["cases"]}
    runs = model["runs"]
    reveal = bool(model.get("reveal_keys"))
    banner = model.get("banner") or {}
    out = ["<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>",
           "<meta name='viewport' content='width=device-width,initial-scale=1'>",
           f"<title>{esc(model.get('title'))}</title>",
           f"<style>{CSS}</style></head><body>"]
    out.append("<header class='top'>")
    out.append(f"<h1>{esc(model.get('title'))}</h1>")
    out.append(f"<div class='muted small'>生成时间 {esc(model.get('generated_at'))}"
               f" · 生成工具 {esc(model.get('generated_by'))}"
               f" · 离线单文件，无 CDN</div>")
    out.append("<div class='legend' style='margin-top:6px'>")
    out.append(f"<span>评分口径：{esc(model.get('score_mode_label'))}</span>")
    out.append(f"<span>左：{esc(conditions[0]['key'])} · "
               f"右：{esc(conditions[1]['key'])}</span>")
    n_runs = len(runs)
    out.append(f"<span>轨迹 {n_runs} 条 · 题目 {len(model['cases'])} 道</span>")
    out.append("</div></header>")
    if banner:
        cls = "banner live" if banner.get("kind") == "live" else "banner"
        out.append(f"<div class='{cls}'><div class='btitle'>"
                   f"{esc(banner.get('title'))}</div><ul>")
        for line in banner.get("lines") or []:
            out.append(f"<li>{esc(line)}</li>")
        out.append("</ul></div>")
    out.append("<main>")
    # 重点轨迹快捷入口
    focus = model.get("focus_links") or []
    if focus:
        out.append("<div class='panel'><b>重点轨迹</b> ")
        for f in focus:
            out.append(f"<a href='#{esc(f.get('anchor'))}'>{esc(f.get('label'))}</a>"
                       " &nbsp;")
        out.append("</div>")
    # 配置面板
    panels = model.get("config_panels") or []
    if panels:
        out.append("<h2>配置与权重摘要</h2><div class='grid2'>")
        for panel in panels:
            out.append("<div class='panel'><h3 style='margin-top:0'>"
                       f"{esc(panel.get('title'))}</h3><table>")
            for row in panel.get("items") or []:
                if isinstance(row, (list, tuple)) and len(row) == 2:
                    out.append(f"<tr><th style='width:34%'>{esc(row[0])}</th>"
                               f"<td class='mono'>{esc(row[1])}</td></tr>")
                else:
                    out.append(f"<tr><td>{esc(row)}</td></tr>")
            out.append("</table></div>")
        out.append("</div>")
    prompt_panels = model.get("prompt_panels") or []
    if prompt_panels:
        out.append("<div class='panel'><h3 style='margin-top:0'>"
                   "当时提示文本（逐字）</h3>")
        for panel in prompt_panels:
            out.append(f"<details><summary>{esc(panel.get('title'))}"
                       f"（sha256 {esc(panel.get('sha256'))}）</summary>"
                       f"<pre class='mono'>{esc(panel.get('text'))}</pre></details>")
        out.append("</div>")
    # 筛选
    out.append("<div class='toolbar'>")
    filters = model.get("filters") or {}
    ds_opts = "".join(f"<option value='{esc(x['key'])}'>{esc(x['label'])}</option>"
                      for x in filters.get("datasets") or [])
    out.append("<label>数据集 <select id='f-dataset'><option value=''>全部"
               f"</option>{ds_opts}</select></label>")
    allowed_modes = model.get("modes") or ["direct", "select"]
    mode_opts = "".join(f"<option value='{esc(m)}'>{esc(m)}</option>"
                        for m in allowed_modes)
    out.append("<label>模式 <select id='f-mode'><option value=''>全部</option>"
               f"{mode_opts}</select></label>")
    grp_opts = "".join(f"<option value='{esc(x['key'])}'>{esc(x['label'])}</option>"
                       for x in filters.get("groups") or [])
    out.append("<label>组 <select id='f-group'><option value=''>全部"
               f"</option>{grp_opts}</select></label>")
    tag_opts = "".join(f"<option value='{esc(x['key'])}'>{esc(x['label'])}</option>"
                       for x in filters.get("tags") or [])
    out.append("<label>错误类型 <select id='f-tag'><option value=''>全部"
               f"</option>{tag_opts}</select></label>")
    out.append("<label>题号/关键词 <input id='f-q' type='text' "
               "placeholder='如 011-a 或 时间窗口' size='18'></label>")
    out.append("<button id='f-reset' type='button'>重置</button>")
    out.append("<span class='small muted'>当前显示 <b id='f-count'>0</b> / "
               f"{len(model['cases'])} 道题</span></div>")
    # 题目双栏
    review_conditions = {c["key"] for c in conditions
                         if (c.get("condition") or {}).get("review")}
    model["condition_review_map"] = {k: True for k in review_conditions}
    for case in model["cases"]:
        modes = [m for m in (case.get("mode_policy") or allowed_modes)
                 if m in allowed_modes]
        for m in allowed_modes:
            if any(run_key(c["key"], case["dataset"], case["case_id"], m)
                   in runs for c in conditions):
                if m not in modes:
                    modes.append(m)
        if not modes:
            modes = list(allowed_modes)
        tags = set()
        for mode in modes:
            for cond in conditions:
                key = run_key(cond["key"], case["dataset"], case["case_id"], mode)
                view = runs.get(key)
                if view:
                    tags.update(error_tags(view, model))
                else:
                    tags.add("missing")
        anchor = f"case-{case['dataset']}-{case['case_id']}"
        out.append(f"<section class='pair' id='{esc(anchor)}' "
                   f"data-dataset='{esc(case['dataset'])}' "
                   f"data-group='{esc(case.get('group_id') or '')}' "
                   f"data-case='{esc(case['case_id'])}' "
                   f"data-modes='{esc(','.join(modes))}' "
                   f"data-tags='{esc(' '.join(sorted(tags)))}' "
                   f"data-search='{esc(case['case_id'] + ' ' + case['question'])}'>")
        out.append("<div class='pair-head'>")
        out.append(f"<div class='cid'>{esc(case['dataset_label'])} / "
                   f"{esc(case['case_id'])}</div>")
        gid = case.get("group_id")
        out.append(f"<div class='small muted'>组 {esc(gid)} · 类别 "
                   f"{esc(case.get('category'))}"
                   + (f" · 来源 {esc((case.get('source') or {}).get('bank') or '')}"
                      if (case.get("source") or {}).get("bank") else "")
                   + "</div>")
        out.append(f"<div class='q'><b>题面：</b>{esc(case['question'])}</div>")
        if case.get("choices"):
            out.append(f"<div class='opts'><b>选项：</b>"
                       f"{esc(' / '.join(case['choices']))}</div>")
        else:
            out.append("<div class='opts'><b>选项：</b>（该归档为预模型停止记录，"
                       "没有进入模型作答）</div>")
        if reveal and case.get("key"):
            key_info = case["key"]
            out.append(f"<div class='small muted'>评分键（历史）：expected="
                       f"<b>{esc(key_info.get('expected'))}</b> · 充分集="
                       f"<code>{esc(json.dumps(key_info.get('sufficient_evidence_sets'), ensure_ascii=False))}</code>"
                       + (f" · {esc(key_info.get('score_note'))}"
                          if key_info.get("score_note") else "")
                       + "</div>")
        out.append("</div>")
        for mode in modes:
            out.append("<div class='modegrid'>")
            for side, cond in (("left", conditions[0]), ("right", conditions[1])):
                key = run_key(cond["key"], case["dataset"], case["case_id"], mode)
                out.append(_side_html(runs.get(key), cond, case, model, side))
            out.append("</div>")
        out.append("</section>")
    # 复算分数表
    tables = model.get("metrics_tables") or []
    if not tables and model.get("score_table"):
        tables = [model["score_table"]]
    if tables:
        out.append("<h2>复算分数表</h2>")
        for table in tables:
            out.append("<div class='panel'>")
            if table.get("title"):
                out.append(f"<h3 style='margin-top:0'>{esc(table['title'])}</h3>")
            if table.get("note"):
                out.append(f"<div class='small muted'>{esc(table['note'])}</div>")
            out.append("<table><tr>")
            for h in table.get("header") or []:
                out.append(f"<th>{esc(h)}</th>")
            out.append("</tr>")
            for row in table.get("rows") or []:
                out.append("<tr>")
                for cell in row:
                    out.append(f"<td>{esc(cell)}</td>")
                out.append("</tr>")
            out.append("</table>")
            if table.get("footnote"):
                out.append(f"<div class='footnote'>{esc(table['footnote'])}"
                           "</div>")
            out.append("</div>")
    # 一致性对照表
    check = model.get("check_table")
    if check:
        out.append("<h2>与第五轮发布结果的一致性对照</h2><div class='panel'>")
        if check.get("all_pass") is not None:
            cls = "ok" if check["all_pass"] else "fail"
            out.append(f"<p>总判定：<span class='{cls}'>"
                       f"{'全部一致' if check['all_pass'] else '存在不一致'}</span>"
                       f"（检查项 {len(check.get('rows') or [])}）</p>")
        out.append("<table><tr>")
        for h in check.get("header") or []:
            out.append(f"<th>{esc(h)}</th>")
        out.append("</tr>")
        for row in check.get("rows") or []:
            cells = []
            for i, cell in enumerate(row):
                if i == 0:
                    cells.append(f"<td>{esc(cell)}</td>")
                else:
                    mark = "ok" if cell in (True, "True", "通过", True) else (
                        "fail" if cell in (False, "False", "不一致", False) else "")
                    cls = f" class='{mark}'" if mark else ""
                    label = ("通过" if cell is True else
                             "不一致" if cell is False else cell)
                    cells.append(f"<td{cls}>{esc(label)}</td>")
            out.append("<tr>" + "".join(cells) + "</tr>")
        out.append("</table>")
        if check.get("mismatches"):
            out.append("<h3>不一致明细</h3><ul>")
            for m in check["mismatches"]:
                out.append(f"<li class='small'><code>{esc(json.dumps(m, ensure_ascii=False))}</code></li>")
            out.append("</ul>")
        out.append("</div>")
    # 附注
    notes = model.get("notes") or []
    if notes:
        out.append("<h2>说明与已知限制</h2><div class='panel'><ul>")
        for n in notes:
            out.append(f"<li>{esc(n)}</li>")
        out.append("</ul></div>")
    out.append("</main>")
    # 证据弹层 + 数据
    out.append("<div class='ev' id='ev-modal'><div class='card'>"
               "<button class='close' id='ev-close' type='button'>关闭</button>"
               "<div id='ev-body'></div></div></div>")
    out.append("<script type='application/json' id='evidence-json'>"
               f"{js_json(model.get('evidence') or {})}</script>")
    out.append(f"<script>{JS}</script>")
    out.append("<noscript><div class='panel'>本页筛选与证据弹层需要 JavaScript；"
               "所有题目与轨迹正文已静态渲染，可直接阅读。</div></noscript>")
    out.append("</body></html>")
    return "\n".join(out)


# ---------------------------------------------------------------- 真实归档双栏
# 左：Qwen 产品路径复核记录（fwmap.special_review.run_review 的导出 JSON）；
# 右：Ouro lab 运行记录（lab.loop_study.run.py 的 runs/*.json）。
# 两份记录来自同一归档时，按题号对齐到同一页；引用弹层回源核对当前归档字段。
ARCHIVE_PAIR_CONDITIONS = [
    {"key": "qwen-product",
     "label": "Qwen 产品路径复核（第五轮适配器，special_review.run_review）",
     "kind": "qwen"},
    {"key": "ouro",
     "label": "Ouro lab 运行（同权重，actual_depth 由 forward hook 实测）",
     "kind": "ouro"},
]


def _archive_key_block(archive_keys: dict, name: str) -> dict | None:
    archives = (archive_keys or {}).get("archives") if archive_keys else None
    if isinstance(archives, dict):
        block = archives.get(name)
        if isinstance(block, dict):
            return block
    if isinstance(archive_keys, dict) and name in archive_keys:
        block = archive_keys[name]
        if isinstance(block, dict):
            return block
    return None


def _normalize_archive_key(block: dict | None) -> dict | None:
    if not block:
        return None
    claims = block.get("acceptable_claims") or []
    sets = block.get("sufficient_evidence_sets") or []
    expected = claims[0] if claims else None
    return {
        "expected": expected,
        "acceptable_claims": list(claims),
        "sufficient_evidence_sets": [list(s) for s in sets],
        "key_facts": list(block.get("expected_reason_points") or []),
        "forbidden_extrapolations": list(
            block.get("forbidden_extrapolations") or []),
        "score_note": "真实归档验收键（lead: work/r6/archives/archive-keys.json）",
        "required_ids": sorted({x for s in sets for x in s}),
        "held_out": False,
    }


def _page_records_from(records: OrderedDict) -> OrderedDict:
    from .cases import record_text, record_type
    out = OrderedDict()
    for rid, rec in records.items():
        out[rid] = {"id": rid, "type": record_type(rec),
                    "text": record_text(rec),
                    "raw_keys": sorted(rec.keys()) if isinstance(rec, dict) else []}
    return out


def _material_list(case: dict, ids) -> list[dict]:
    from .cases import record_text, record_type
    out = []
    for rid in ids:
        rec = case["records"].get(rid)
        if rec is None:
            continue
        out.append({"id": rid, "type": record_type(rec),
                    "text": record_text(rec), "from": "run_record"})
    return out


def _archive_case_from_review(review: dict, archive_keys: dict) -> dict:
    """把一个产品复核记录/归档还原成页面 case（含当前归档证据核对信息）。"""
    name = review.get("archive") or "archive"
    archive_dir = review.get("source_original") or review.get("copy") or ""
    block = _archive_key_block(archive_keys, name)
    key = _normalize_archive_key(block)
    failure = review.get("failure_stage") is not None
    question = review.get("question")
    choices = review.get("choices") or []
    records: OrderedDict = OrderedDict()
    source = {
        "bank": None,
        "archive": archive_dir,
        "archive_copy": review.get("copy"),
        "run_id": review.get("run_id"),
        "review_id": review.get("review_id"),
        "review_status": review.get("status"),
        "failure_stage": review.get("failure_stage"),
        "failure_reason": review.get("failure_reason"),
        "archive_unchanged": review.get("archive_unchanged"),
        "archive_digest_before": review.get("archive_digest_before"),
        "archive_digest_after": review.get("archive_digest_after"),
        "catalog_sha256": review.get("catalog_sha256"),
        "identity_status": (review.get("identity") or {}).get("status"),
        "material_meta": {},
        "locate_status": {},
        "key_catalog_sha256": (block or {}).get("catalog_sha256"),
        "key_archive_digest_sha256": (block or {}).get(
            "archive_digest_sha256"),
    }
    failure_info = None
    if failure:
        failure_info = {
            "title": "缺少观察来源" if "观察" in str(
                review.get("failure_reason")) else "归档不可复核",
            "reason": review.get("failure_reason") or "产品复核在载入模型前失败",
            "rows": [
                ["failure_stage", review.get("failure_stage")],
                ["review_id", review.get("review_id")],
                ["归档", archive_dir],
                ["run_id", review.get("run_id")],
                ["归档摘要（前/后）", json.dumps(
                    [(review.get("archive_digest_before") or {}).get("sha256"),
                     (review.get("archive_digest_after") or {}).get("sha256")],
                    ensure_ascii=False)],
                ["说明", "未加载模型、未生成任何 claim（任务书要求：加载模型前停止，"
                        "写明缺少观察来源）。"],
            ],
        }
        question = question or "（载入模型前停止：缺少观察来源，未进入模型作答）"
    elif question is None:
        question = "（复核记录缺少题面）"
    # 当前归档（只读）重建目录，用于证据弹层与摘要核对
    if archive_dir and Path(archive_dir).is_dir():
        try:
            ensure_repo_on_path()
            from fwmap import special_review as SR
            cat = SR.build_catalog(archive_dir)
            if cat.get("ok"):
                for mat in cat.get("materials") or []:
                    mid = mat["id"]
                    records[mid] = {"type": mat.get("type"),
                                    "text": mat.get("text")}
                    locate = None
                    try:
                        locate = SR.locate_citation(mat, archive_dir)
                    except Exception:                        # noqa: BLE001
                        locate = {"status": "locate_error"}
                    source["material_meta"][mid] = {
                        "type": mat.get("type"), "text": mat.get("text"),
                        "source": mat.get("source"),
                        "evidence_fields": mat.get("evidence_fields"),
                        "locate_status": (locate or {}).get("status"),
                    }
                    source["locate_status"][mid] = (locate or {}).get("status")
                source["catalog_sha256_current"] = cat.get("catalog_sha256")
                source["archive_digest_current"] = cat.get("archive_digest")
                source["identity"] = cat.get("identity")
                if not question:
                    question = cat.get("question")
                if not choices:
                    choices = cat.get("choices") or []
        except Exception as exc:                             # noqa: BLE001
            source["catalog_error"] = f"{type(exc).__name__}: {exc}"
    case = {
        "case_id": "archive-" + str(name),
        "dataset": "archive",
        "dataset_label": f"真实归档 {name}（当前归档只读重建）",
        "group_id": str(review.get("run_id") or name),
        "category": "真实归档回看",
        "question": question,
        "choices": list(choices or []),
        "records": records,
        "record_order": list(records.keys()),
        "mode_policy": ["review"],
        "source": source,
        "key": key,
        "runnable": not failure,
        "failure": failure_info,
        "product_review": review,
    }
    case["page_records"] = _page_records_from(records)
    return case


def _score_archive_side(case: dict, final: dict | None, reads, visible,
                        *, mode: str) -> dict:
    from . import score as S
    if case["source"].get("failure_stage") is not None:
        return {}
    if not final or not case.get("key"):
        return {}
    obs_visible = (set(case["records"]) if mode == "direct"
                   else set(visible or []))
    rec = {"condition": "x", "dataset": "archive",
           "case_id": case["case_id"], "mode": "review",
           "final": final, "reads": list(reads or []),
           "visible": list(obs_visible), "strict_json_ok": True,
           "termination": "submitted", "total_latency_s": 0}
    scored = S.score_run(rec, case, case["key"], reason_score=None,
                         require_strict_json=False)
    scored["read_complete"] = any(
        set(s) <= set(reads or [])
        for s in case["key"]["sufficient_evidence_sets"])
    return scored


def _product_review_view(case: dict) -> dict | None:
    review = case.get("product_review") or {}
    if case["source"].get("failure_stage") is not None:
        return {
            "condition": ARCHIVE_PAIR_CONDITIONS[0]["key"],
            "dataset": "archive", "case_id": case["case_id"],
            "mode": "review",
            "termination": "pre_model_stop_" + str(
                case["source"].get("failure_stage")),
            "steps": None, "reads": [], "read_attempts": 0, "visible": [],
            "events": [], "draft": None, "final": {},
            "total_latency_s": (review.get("timings") or {}).get("total_s"),
            "total_new_tokens": None,
            "model": review.get("model") or {},
            "vram": {"cuda_peak_gb": review.get("cuda_peak_gb")},
            "review": None, "prompt": [], "visible_materials": [],
            "failure": case["failure"],
            "extra_rows": [["产品复核记录", review.get("review_id")],
                           ["status", review.get("status")],
                           ["归档摘要（复核前后一致）",
                            review.get("archive_unchanged")]],
        }
    final = review.get("final") or {}
    reads = list(review.get("read_ids") or [])
    model = review.get("model") or {}
    materials = _material_list(case, reads)
    unread = [rid for rid in case["record_order"] if rid not in set(reads)]
    events = []
    for item in review.get("reads") or []:
        events.append({"step": item.get("attempt"),
                       "phase": "answer",
                       "kind": "read_duplicate" if item.get("duplicate")
                               else "read",
                       "requested": item.get("id")})
    events.append({"step": (review.get("timings") or {}).get("turns"),
                   "phase": "answer", "kind": "submit", "parsed": final,
                   "raw": None})
    scored = _score_archive_side(case, final, reads, reads, mode="review")
    return {
        "condition": ARCHIVE_PAIR_CONDITIONS[0]["key"],
        "dataset": "archive", "case_id": case["case_id"], "mode": "review",
        "termination": review.get("status") or "submitted",
        "steps": (review.get("timings") or {}).get("turns"),
        "reads": reads, "read_attempts": len(review.get("reads") or []),
        "visible": reads,
        "events": events, "draft": None, "final": final,
        "strict_json_ok": None,
        "total_latency_s": (review.get("timings") or {}).get("total_s"),
        "total_new_tokens": None,
        "model": {
            "kind": "qwen", "model": model.get("base"),
            "adapter": model.get("adapter"),
            "adapter_weight_sha256": model.get("loaded_adapter_sha256"),
            "requested_depth": None, "actual_depth": None,
            "precision": model.get("quantization"),
            "load_seconds": model.get("load_seconds"),
        },
        "vram": {"cuda_peak_gb": review.get("cuda_peak_gb")},
        "review": None, "prompt": [],
        "visible_materials": materials,
        "score": scored, "read_complete": scored.get("read_complete"),
        "extra_rows": [
            ["产品复核 review_id", review.get("review_id")],
            ["读取材料", ", ".join(reads) or "（未读）"],
            ["未读材料", ", ".join(unread) or "（无）"],
            ["引用 checks", json.dumps(review.get("checks") or {},
                                       ensure_ascii=False)],
            ["interpretation", review.get("interpretation") or "（无）"],
            ["归档摘要不变", review.get("archive_unchanged")],
            ["模型/量化",
             f"{model.get('base')}；{model.get('quantization')}"],
            ["加载耗时 / 峰值显存",
             f"{model.get('load_seconds')}s / {review.get('cuda_peak_gb')}GB"],
        ],
    }


def _ouro_view(case: dict, rec: dict) -> dict:
    final = rec.get("final") or {}
    reads = list(rec.get("reads") or [])
    mode = rec.get("mode") or "select"
    visible = (list(case["records"]) if mode == "direct"
               else list(rec.get("visible") or []))
    model = rec.get("model") or {}
    scored = _score_archive_side(case, final, reads, visible, mode=mode)
    materials = _material_list(case, visible)
    return {
        "condition": ARCHIVE_PAIR_CONDITIONS[1]["key"],
        "dataset": "archive", "case_id": case["case_id"], "mode": "review",
        "termination": rec.get("termination"),
        "steps": rec.get("steps"),
        "reads": reads, "read_attempts": rec.get("read_attempts"),
        "visible": visible,
        "events": list(rec.get("events") or []),
        "draft": rec.get("draft"), "final": final,
        "strict_json_ok": rec.get("strict_json_ok"),
        "total_latency_s": rec.get("total_latency_s"),
        "total_new_tokens": rec.get("total_new_tokens"),
        "model": model,
        "vram": rec.get("vram") or {},
        "review": rec.get("review"), "prompt": rec.get("prompt") or [],
        "visible_materials": materials,
        "score": scored, "read_complete": scored.get("read_complete"),
        "source_run_file": rec.get("_path"),
        "extra_rows": [
            ["lab run 文件", rec.get("_path")],
            ["case_id", rec.get("case_id")],
            ["mode / 读取次数", f"{mode} / {len(reads)}"],
            ["prompt_tokens_first", rec.get("prompt_tokens_first")],
            ["requested_depth / actual_depth",
             f"{model.get('requested_depth')} / {model.get('actual_depth')}"],
            ["depth hook",
             (model.get("impl_identity") or {}).get("hook_target")
             or model.get("hook_target")],
            ["precision / adapter",
             f"{model.get('precision')} / {model.get('adapter')}"],
            ["峰值显存",
             json.dumps(rec.get("vram") or {}, ensure_ascii=False)[:200]],
        ],
    }


def build_archive_pair_model(product_reviews: list[dict],
                             ouro_runs: list[dict],
                             archive_keys: dict,
                             *, source_paths: dict | None = None) -> dict:
    """构建“同一归档：Qwen 产品复核 vs Ouro lab 运行”的双栏页面模型。"""
    from . import score as S
    from . import safe_id
    source_paths = source_paths or {}
    runs_index: dict = {}

    def _keys_for_run(rec: dict) -> set:
        keys = set()
        src = rec.get("case_source") or {}
        rid = src.get("archive_run_id") or rec.get("archive_run_id") \
            or rec.get("run_id")
        if rid:
            keys.add(str(rid))
            keys.add(safe_id(str(rid), 40))
        for field in ("archive", "archive_name"):
            if rec.get(field):
                keys.add(str(rec[field]))
        cid = str(rec.get("case_id") or "")
        if cid:
            keys.add(cid)
            for token in cid.split("-"):
                pass
        return keys, rid

    for rec in ouro_runs:
        keys, rid = _keys_for_run(rec)
        for k in keys:
            runs_index.setdefault(k, []).append(rec)
    cases, run_views = [], {}
    archived_keys_used = 0
    for review in product_reviews:
        case = _archive_case_from_review(review, archive_keys)
        cases.append(case)
        if case.get("key"):
            archived_keys_used += 1
        rid = str(case["source"].get("run_id") or "")
        matches = []
        for lookup in (rid, safe_id(rid, 40), str(review.get("archive") or "")):
            if lookup and runs_index.get(lookup):
                matches = runs_index[lookup]
                break
        if not matches and rid:
            # 退化匹配：case_id 里包含 run_id 的清洗形式
            token = safe_id(rid, 40)
            matches = [rec for rec in ouro_runs
                       if token and token in str(rec.get("case_id") or "")]
        ouro_rec = None
        if matches:
            # 优先 select（产品回看流程），其次 direct
            matches = sorted(matches, key=lambda r: 0 if r.get("mode") == "select"
                             else 1)
            ouro_rec = matches[0]
        key = run_key(ARCHIVE_PAIR_CONDITIONS[0]["key"], "archive",
                      case["case_id"], "review")
        pview = _product_review_view(case)
        if pview is not None:
            run_views[key] = pview
        okey = run_key(ARCHIVE_PAIR_CONDITIONS[1]["key"], "archive",
                       case["case_id"], "review")
        if ouro_rec is not None:
            run_views[okey] = _ouro_view(case, ouro_rec)
    page_cases = []
    for case in cases:
        page_cases.append({
            "case_id": case["case_id"], "dataset": case["dataset"],
            "dataset_label": case["dataset_label"],
            "group_id": case["group_id"], "category": case["category"],
            "question": case["question"], "choices": case["choices"],
            "records": case["page_records"],
            "record_order": list(case["record_order"]),
            "mode_policy": ["review"],
            "source": case["source"], "key": case.get("key"),
            "runnable": case.get("runnable", True),
        })
    evidence = build_evidence_map(page_cases, reveal_keys=True)
    metrics_tables = _archive_pair_tables(cases, run_views,
                                          ARCHIVE_PAIR_CONDITIONS)
    check_table = _archive_pair_checks(cases, product_reviews, archive_keys)
    conditions = []
    for cond in ARCHIVE_PAIR_CONDITIONS:
        conditions.append({"key": cond["key"], "label": cond["label"],
                           "kind": cond["kind"], "condition": cond,
                           "n_runs": sum(1 for v in run_views.values()
                                         if v["condition"] == cond["key"])})
    model = {
        "title": "真实归档双栏回看 — Qwen 产品路径复核 vs Ouro lab 运行",
        "generated_at": now_iso(),
        "generated_by": "lab.loop_study.compare --product-review/--ouro-run",
        "banner": {
            "kind": "live",
            "title": "真实归档回看（同一归档、两种执行路径）",
            "lines": [
                "左：Qwen 第五轮适配器的产品路径复核记录（fwmap.special_review，"
                "历史运行导出 JSON）；右：Ouro lab 运行记录（本工具 runs/*.json，"
                "actual_depth 由共享块 forward hook 实测）。",
                "本页只做数据适配与离线回看，不重新加载模型、不重新生成答案。",
                "点引用会用 special_review.locate_citation 打开当前归档字段核对；"
                "归档原件变化时显示“摘要不一致”，缺失时显示“字段缺失”。",
                f"归档验收键：{source_paths.get('archive_keys') or '（未提供）'}；"
                f"共 {len(cases)} 份归档、{len(page_cases)} 个题目/回看单元，"
                f"其中 {archived_keys_used} 份有可评分验收键。",
            ]},
        "experiment": source_paths.get("archive_keys") or "",
        "manifest": {"created_at": now_iso()},
        "conditions": conditions,
        "cases": page_cases,
        "runs": run_views,
        "scores": {k: v["score"] for k, v in run_views.items()
                   if v.get("score")},
        "modes": ["review"],
        "reveal_keys": True,
        "scoring_mode": "archive-acceptance",
        "joint_field": "joint_pass_historical",
        "score_mode_label": ("真实归档验收键口径：结构 = claim∈验收键 + citations "
                             "恰好一套充分集且均已读；理由未盲评，不计算联合通过。"),
        "evidence": evidence,
        "filters": {"datasets": [], "groups": [], "tags": []},
        "config_panels": _archive_pair_config(cases, product_reviews, ouro_runs,
                                              archive_keys, source_paths),
        "prompt_panels": [],
        "metrics_tables": metrics_tables,
        "check_table": check_table,
        "notes": _archive_pair_notes(),
        "focus_links": [],
    }
    _fill_filters(model)
    return model


def _archive_pair_tables(cases, run_views, conditions) -> list[dict]:
    rows = []
    for case in cases:
        qk = run_key(conditions[0]["key"], "archive", case["case_id"],
                     "review")
        ok = run_key(conditions[1]["key"], "archive", case["case_id"],
                     "review")
        qv, ov = run_views.get(qk) or {}, run_views.get(ok) or {}

        def claim(v):
            return (v.get("final") or {}).get("claim") or "（未提交）"

        def score_cell(v, field):
            s = v.get("score") or {}
            if not s:
                return "—"
            val = s.get(field)
            return "—" if val is None else ("通过" if val else "未通过")

        def read_cell(v):
            if not v.get("score"):
                return "—"
            return "读齐" if v.get("read_complete") else "读未齐"

        key = case.get("key") or {}
        rows.append([
            case["case_id"], key.get("expected") or "（无键/预模型停止）",
            claim(qv), score_cell(qv, "structure_pass"), read_cell(qv),
            f"{qv.get('total_latency_s')}s" if qv.get("total_latency_s")
            is not None else "—",
            (qv.get("vram") or {}).get("cuda_peak_gb"),
            claim(ov), score_cell(ov, "structure_pass"), read_cell(ov),
            (f"{ov.get('model', {}).get('requested_depth')}/"
             f"{ov.get('model', {}).get('actual_depth')}"),
            f"{ov.get('total_latency_s')}s" if ov.get("total_latency_s")
            is not None else "—",
            (ov.get("vram") or {}).get("torch_max_allocated_gb"),
        ])
    return [{
        "title": "同一归档双栏对照（产品路径 vs lab 运行）",
        "note": "结构通过/读齐按真实归档验收键（lead 提供）判定；理由未盲评，"
                "不计算联合通过；Ouro 深度列 = requested/actual（actual 来自 hook）。",
        "header": ["归档", "验收键结论", "Qwen claim", "Qwen 结构",
                   "Qwen 读齐", "Qwen 耗时", "Qwen 峰值显存", "Ouro claim",
                   "Ouro 结构", "Ouro 读齐", "Ouro 请求/实际深度",
                   "Ouro 耗时", "Ouro 峰值显存"],
        "rows": rows,
        "footnote": "未运行侧显示“—”/未提交；d615-host 为预模型停止记录，不产生 claim。",
    }]


def _archive_pair_checks(cases, product_reviews, archive_keys) -> dict:
    rows, mismatches = [], []
    by_name = {r.get("archive"): r for r in product_reviews}
    for case in cases:
        review = case.get("product_review") or {}
        name = review.get("archive")
        src = case["source"]
        before = (src.get("archive_digest_before") or {}).get("sha256")
        after = (src.get("archive_digest_after") or {}).get("sha256")
        unchanged = src.get("archive_unchanged")
        cur = (src.get("archive_digest_current") or {}).get("sha256")
        rows.append([f"{name}: 复核前后归档摘要一致",
                     before is not None and before == after,
                     f"before={before} after={after}"])
        if cur is not None:
            rows.append([f"{name}: 当前归档摘要 == 复核前摘要",
                         cur == before, f"current={cur} before={before}"])
        block = _archive_key_block(archive_keys, name) or {}
        if block.get("catalog_sha256"):
            rows.append([f"{name}: catalog_sha256 与验收键一致",
                         (src.get("catalog_sha256_current")
                          or src.get("catalog_sha256")) ==
                         block["catalog_sha256"],
                         f"catalog={src.get('catalog_sha256_current')}"])
        if block.get("archive_digest_sha256"):
            rows.append([f"{name}: 归档摘要与验收键一致",
                         cur == block["archive_digest_sha256"]
                         if cur else None,
                         f"current={cur} key={block['archive_digest_sha256']}"])
        if block.get("pre_model_stop"):
            rows.append([f"{name}: 预模型停止（failure_stage=catalog）",
                         review.get("failure_stage") == block.get(
                             "expected_stage"),
                         f"actual={review.get('failure_stage')}"])
    header = ["检查项", "结果", "说明"]
    all_pass = all(r[1] is True for r in rows)
    for row in rows:
        if row[1] is not True:
            mismatches.append({"check": row[0], "detail": row[2]})
    return {"header": header, "rows": rows, "all_pass": all_pass,
            "mismatches": mismatches}


def _archive_pair_config(cases, product_reviews, ouro_runs, archive_keys,
                         source_paths) -> list[dict]:
    product_files = source_paths.get("product_reviews") or []
    ouro_files = source_paths.get("ouro_runs") or []
    panels = [
        {"title": "输入记录（只读；本页不重跑模型）", "items": [
            ["产品复核记录文件", "\n".join(
                f"{p}（sha256={sha256_file(p)}）" for p in product_files)],
            ["Ouro lab 运行文件", "\n".join(
                f"{p}（sha256={sha256_file(p)}）" for p in ouro_files)
             or "（未提供：右栏显示未运行）"],
            ["归档验收键", source_paths.get("archive_keys") or "（未提供）"],
            ["归档副本/原件", "\n".join(
                f"{c['source'].get('archive')}"
                for c in cases)],
        ]},
        {"title": "左侧：Qwen 产品路径复核", "items": [
            ["条件", ARCHIVE_PAIR_CONDITIONS[0]["label"]],
            ["模型/适配器", "\n".join(
                json.dumps((r.get("model") or {}), ensure_ascii=False)[:600]
                for r in product_reviews)],
            ["量化/峰值显存/加载耗时", "\n".join(
                f"{r.get('archive')}: {((r.get('model') or {}).get('quantization'))}"
                f" / {r.get('cuda_peak_gb')}GB / "
                f"{((r.get('model') or {}).get('load_seconds'))}s"
                for r in product_reviews)],
            ["prompt 摘要", json.dumps(
                {r.get("archive"): r.get("prompt") for r in product_reviews},
                ensure_ascii=False)[:900]],
        ]},
        {"title": "右侧：Ouro lab 运行 + 深度", "items": [
            ["条件", ARCHIVE_PAIR_CONDITIONS[1]["label"]],
            ["Ouro 运行数", len(ouro_runs)],
            ["深度配置", "config.total_ut_steps=2/4，early_exit_threshold=1.0；"
                        "actual_depth = 共享块 forward 计数 // total_ut_steps"],
            ["实测深度", json.dumps({
                (rec.get("case_source") or {}).get("archive_run_id")
                or rec.get("case_id"): {
                    "requested": (rec.get("model") or {}).get(
                        "requested_depth"),
                    "actual": (rec.get("model") or {}).get("actual_depth")}
                for rec in ouro_runs}, ensure_ascii=False)[:900]],
            ["后端/模板", json.dumps({
                (rec.get("model") or {}).get("revision"):
                    (rec.get("model") or {}).get("template")
                for rec in ouro_runs}, ensure_ascii=False)[:400]],
        ]},
        {"title": "证据与核对规则", "items": [
            ["证据来源", "左栏/右栏引用的 r1..r10 均为 products/special_review "
                        "build_catalog 登记材料；点击引用回源 locate_citation。"],
            ["摘要核对", "归档 digest 排除 reviews/ 目录；复核前后摘要、当前摘要与"
                        "验收键摘要三处对照，见页底一致性表。"],
            ["预模型停止", "d615-host 产品复核在 catalog 阶段停止，未加载模型；"
                          "本页按任务书显示“载入模型前停止：缺少观察来源”。"],
        ]},
    ]
    return panels


def _archive_pair_notes() -> list[str]:
    return [
        "本页是真实归档回看：左栏来自 Qwen 产品路径复核记录（历史运行），"
        "右栏来自 Ouro lab 运行记录；页面不重新生成答案。",
        "产品复核记录未保存 strict_json 标志；结构判定用发布口径（claim + citations "
        "+ reason 非空），不把 JSON 格式严格性作为通过条件。",
        "理由未盲评：本页只展示原文并给“理由未评”，不计算联合通过。",
        "真实归档没有模型可对照的“正确答案”；Qwen/Ouro 的 claim 按 lead 提供的"
        " archive-keys.json 验收键判定，键不进入模型上下文。",
        "点引用只打开登记材料并回源核对当前归档字段；原件变化 → 摘要不一致，"
        "文件缺失 → 字段缺失，归档不可读 → 归档不可读。",
        "Ouro 右栏在 lab run 记录到位前显示“无运行记录”；深度以 actual_depth 为准，"
        "请求深度 2/4 与实际不同即深度未生效。",
        "页面离线单文件，无 CDN/外网依赖。",
    ]


# ---------------------------------------------------------------- 入口
def write_compare_page(exp_dir, *, out=None, left=None, right=None,
                       title=None) -> dict:
    model = collect_experiment_model(exp_dir, left=left, right=right,
                                     title=title, reveal_keys=False)
    html_text = render_html(model)
    target = Path(out) if out else Path(exp_dir) / "compare.html"
    write_text_atomic(target, html_text)
    return {"compare_html": str(target.resolve()),
            "bytes": len(html_text.encode("utf-8")),
            "sha256": sha256_file(target),
            "n_runs": len(model["runs"]), "conditions": [c["key"] for c in
                                                         model["conditions"]]}


def write_archive_pair_page(*, product_reviews=None, ouro_runs=None,
                            archive_keys=None, out=None,
                            archive_keys_path=None) -> dict:
    """真实归档双栏页（Qwen 产品复核 vs Ouro lab 运行），离线单文件。"""
    product_paths = [Path(p) for p in (product_reviews or [])]
    ouro_paths = [Path(p) for p in (ouro_runs or [])]
    if not product_paths:
        raise LoopStudyError("--archive-pair 需要至少一个 --product-review 文件",
                             stage="compare")
    loaded = [load_json(p) for p in product_paths]
    skipped = []
    reviews = []
    for p, raw in zip(product_paths, loaded):
        if isinstance(raw, dict) and (raw.get("archive")
                                      or raw.get("review_id")):
            reviews.append(raw)
        else:
            # 允许传入 product-review-summary.json 之类的汇总文件：不作为回看记录
            skipped.append({"path": str(p.resolve()),
                            "reason": "不是单归档产品复核记录（缺 archive/"
                                      "review_id），已跳过"})
    if not reviews:
        raise LoopStudyError(
            "--product-review 里没有可识别的单归档复核记录（需要含 archive/"
            "review_id 字段的导出 JSON）", stage="compare",
            paths=[str(p) for p in product_paths])
    ouro_recs = []
    for p in ouro_paths:
        raw = load_json(p)
        if isinstance(raw, dict) and "runs" in raw and isinstance(
                raw["runs"], list):
            ouro_recs.extend(raw["runs"])
        elif isinstance(raw, list):
            ouro_recs.extend(raw)
        else:
            ouro_recs.append(raw)
    keys_path = Path(archive_keys_path) if archive_keys_path else None
    keys = load_json(keys_path) if (keys_path and keys_path.is_file()) else (
        archive_keys or {})
    model = build_archive_pair_model(
        reviews, ouro_recs, keys,
        source_paths={"product_reviews": [str(p.resolve()) for p in
                                          product_paths],
                      "ouro_runs": [str(p.resolve()) for p in ouro_paths],
                      "archive_keys": (str(keys_path.resolve())
                                       if keys_path else None)})
    html_text = render_html(model)
    target = Path(out) if out else (Path(__file__).resolve().parent.parent
                                    .parent / "out" / "loop-study" /
                                    "archive-pair" / "compare.html")
    write_text_atomic(target, html_text)
    return {"mode": "archive-pair",
            "compare_html": str(target.resolve()),
            "bytes": len(html_text.encode("utf-8")),
            "sha256": sha256_file(target),
            "n_archives": len(model["cases"]),
            "n_runs": len(model["runs"]),
            "skipped_inputs": skipped,
            "checks_all_pass": (model.get("check_table") or {}).get("all_pass")}


def main(argv=None) -> int:
    configure_stdio()
    ap = argparse.ArgumentParser(
        description="lab.loop_study.compare —— 生成离线双栏对照页（无 CDN）")
    ap.add_argument("--experiment",
                    help="实验目录（manifest.json / runs/ / metrics.json）；"
                         "archive-pair 模式下可省略")
    ap.add_argument("--left", help="左侧条件（默认 manifest 第一个）")
    ap.add_argument("--right", help="右侧条件（默认 manifest 第二个）")
    ap.add_argument("--out", help="输出 HTML（实验模式默认 <experiment>/compare.html）")
    ap.add_argument("--title", help="页面标题")
    ap.add_argument("--archive-pair", action="store_true",
                    help="真实归档双栏模式（与 --product-review/--ouro-run 等价触发；"
                         "这两个参数均可重复）")
    ap.add_argument("--product-review", action="append", default=None,
                    help="真实归档模式：Qwen 产品路径复核导出 JSON（可重复）")
    ap.add_argument("--ouro-run", action="append", default=None,
                    help="真实归档模式：Ouro lab 运行记录 runs/*.json（可重复）")
    ap.add_argument("--archive-keys",
                    default=str(Path(r"C:\deepseek\work\r6\archives"
                                     r"\archive-keys.json")),
                    help="真实归档模式：lead 提供的验收键 JSON")
    args = ap.parse_args(argv)
    try:
        if args.product_review or args.archive_pair:
            if not args.product_review:
                raise LoopStudyError(
                    "--archive-pair 需要 --product-review（可重复）",
                    stage="compare")
            info = write_archive_pair_page(
                product_reviews=args.product_review,
                ouro_runs=args.ouro_run,
                archive_keys_path=args.archive_keys, out=args.out)
        else:
            if not args.experiment:
                raise LoopStudyError(
                    "需要 --experiment（lab 双栏对照）或 --product-review "
                    "（真实归档双栏）", stage="compare")
            info = write_compare_page(args.experiment, out=args.out,
                                      left=args.left, right=args.right,
                                      title=args.title)
    except LoopStudyError as exc:
        print(json.dumps({"ok": False, **exc.as_dict()}, ensure_ascii=False,
                         indent=1), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, **info}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
