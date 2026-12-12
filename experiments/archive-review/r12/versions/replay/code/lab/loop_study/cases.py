# -*- coding: utf-8 -*-
"""统一用例层：离线题库 / 真实归档 / 新24 / 固定证据。

四类来源（任务书第 4 页）：
(a) R5 离线题库：`blind-v5`、`old16`、`train`、`val`（只读 R5/R3 文件，冻结路径与 sha256）；
(b) 真实归档：调用 ``fwmap.special_review.build_catalog``，冻结有序目录/ID/正文/摘要，
    身份冲突保留 not-verified 状态（不把 unverified 当成 match，也不伪造答案键）；
(c) 新24：``C:\\deepseek\\work\\r6\\accept\\new24-cases.jsonl``（尚未生成时抛
    CasesNotReady，接口先留好）；
(d) 固定证据：``C:\\deepseek\\work\\r6\\accept\\fixed-evidence-cases.json``（按 R5 已读
    集合重建，禁止新增读取）。

统一 case 结构（runner 只读这些字段，答案键另存）::

    {"case_id","dataset","dataset_label","group_id","category","template",
     "question","choices","records"（有序 dict：ID -> {type,text,...}）,
     "record_order"（有序 ID 列表）,"mode_policy":["direct","select"],
     "fixed_read_ids": None|[...],"runnable": bool,"blocked_reason": str,
     "source": {...}}

答案键结构（评分端独立读取，不进推理输入）::

    {"expected","acceptable_claims","sufficient_evidence_sets","key_facts",
     "required_ids","held_out","changed_record","score_note"}

真实归档没有标准答案键：``has_keys=False``，评分端标 unscored_no_key。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import OrderedDict
from pathlib import Path

from . import (FIXED_DEFAULT, FIXED_KEYS_DEFAULT, LoopStudyError,
               NEW24_DEFAULT, NEW24_KEYS_DEFAULT, OUT_REPLAY_DEFAULT,
               R3_DEFAULT, R5_DEFAULT, configure_stdio, dump_json_atomic,
               file_meta, load_json, load_jsonl, safe_id, sha256_file,
               sha256_json, sha256_text, short_path)

DATASET_LABELS = {
    "blind": "blind-v5（训练前冻结保留集）",
    "old16": "旧16（回归集 old16-v3）",
    "dev": "开发集 val-v2（16 题）",
    "train": "训练集 train-v2（84 题）",
    "archive": "真实归档（产品 build_catalog 冻结）",
    "new24": "新24（独立验收）",
    "fixed": "固定证据（R5 已读集合重建）",
}

KIND_TO_DATASET = {
    "blind-v5": "blind",
    "blind": "blind",
    "old16": "old16",
    "val": "dev",
    "dev": "dev",
    "train": "train",
}


class CasesNotReady(LoopStudyError):
    """用例文件尚未生成（或路径错误）；消息里写明缺什么、谁生成。"""

    def __init__(self, kind: str, message: str, paths=None, hint: str = ""):
        self.kind = kind
        self.hint = hint
        text = f"[{kind}] {message}"
        if hint:
            text += f"（{hint}）"
        super().__init__(text, stage="cases-not-ready", paths=paths)


# ---------------------------------------------------------------- 记录规范化
def normalize_records(records, *, where: str = "") -> tuple[OrderedDict, list[str]]:
    """把 records 统一成有序 dict：ID -> dict；兼容 dict 与 [[id, rec], ...]。"""
    warnings: list[str] = []
    out: OrderedDict = OrderedDict()
    if isinstance(records, dict):
        pairs = list(records.items())
    elif isinstance(records, (list, tuple)):
        pairs = []
        for row in records:
            if isinstance(row, (list, tuple)) and len(row) == 2:
                pairs.append((row[0], row[1]))
            elif isinstance(row, dict) and ("id" in row or "record_id" in row):
                rid = row.get("id") or row.get("record_id")
                pairs.append((rid, {k: v for k, v in row.items()
                                    if k not in ("id", "record_id")}))
            else:
                raise LoopStudyError(
                    f"records 结构无法识别（{where}）：应为 dict 或 [[id, 记录], ...]，"
                    f"实际元素类型 {type(row).__name__}", stage="cases")
    else:
        raise LoopStudyError(
            f"records 类型无法识别（{where}）：{type(records).__name__}",
            stage="cases")
    for rid, rec in pairs:
        if not isinstance(rid, str) or not rid:
            raise LoopStudyError(f"记录 ID 非法（{where}）：{rid!r}", stage="cases")
        if rid in out:
            raise LoopStudyError(f"记录 ID 重复（{where}）：{rid}", stage="cases")
        if not isinstance(rec, dict):
            warnings.append(f"记录 {rid} 的值为非 dict（{type(rec).__name__}），按正文处理")
            rec = {"type": "text", "text": str(rec)}
        out[rid] = rec
    if not out:
        raise LoopStudyError(f"records 为空（{where}）", stage="cases")
    return out, warnings


def record_text(rec) -> str:
    """材料正文：优先 text；没有就按登记字段 JSON 化（old16 的部分记录没有 text）。"""
    if not isinstance(rec, dict):
        return str(rec)
    for key in ("text", "message", "value", "summary"):
        val = rec.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return json.dumps(rec, ensure_ascii=False)


def record_type(rec) -> str:
    if isinstance(rec, dict):
        for key in ("type", "kind", "category"):
            if isinstance(rec.get(key), str) and rec[key]:
                return rec[key]
    return "未登记类型"


def records_view(records) -> OrderedDict:
    """与 fwmap.special_review.records_view 一致：{id: {type, text}}。"""
    return OrderedDict((rid, {"type": record_type(rec), "text": record_text(rec)})
                       for rid, rec in records.items())


# ---------------------------------------------------------------- 键规范化
def normalize_key(raw: dict | None) -> dict:
    raw = raw or {}
    expected = raw.get("expected") or raw.get("answer") or raw.get("claim")
    claims = raw.get("acceptable_claims") or raw.get("acceptable_claim")
    if not claims and expected is not None:
        claims = [expected]
    if isinstance(claims, str):
        claims = [claims]
    sets = (raw.get("sufficient_evidence_sets")
            or raw.get("sufficient_evidence_set")
            or raw.get("sufficient")
            or raw.get("acceptable_evidence_sets"))
    if sets is None and raw.get("required_ids"):
        sets = [raw["required_ids"]]
    norm_sets = []
    for s in sets or []:
        if isinstance(s, str):
            s = [s]
        norm_sets.append([str(x) for x in s])
    required = raw.get("required_ids")
    if required is None and norm_sets:
        required = list(norm_sets[0])
    return {
        "expected": expected,
        "acceptable_claims": list(claims or []),
        "sufficient_evidence_sets": norm_sets,
        "key_facts": list(raw.get("key_facts") or []),
        "required_ids": list(required or []),
        "held_out": bool(raw.get("held_out", False)),
        "changed_record": raw.get("changed_record"),
        "change_kind": raw.get("change_kind") or raw.get("expected_relation"),
        "score_note": raw.get("score_note") or raw.get("note"),
        "rationale": raw.get("rationale") or raw.get("reason"),
        "forbidden_extrapolations": list(
            raw.get("forbidden_extrapolations") or []),
        "changed_fact": raw.get("changed_fact"),
        "source": raw.get("source"),
    }


# ---------------------------------------------------------------- CaseSet
def empty_caseset(kind="", *, dataset=None) -> dict:
    return {
        "schema": 1,
        "ok": False,
        "status": "unavailable",       # ready / not_ready / unavailable
        "kind": kind,
        "dataset": dataset or KIND_TO_DATASET.get(kind),
        "dataset_label": DATASET_LABELS.get(dataset or KIND_TO_DATASET.get(kind),
                                            dataset or kind),
        "cases": [],
        "keys": {},
        "has_keys": False,
        "inputs": [],
        "meta": {"note": "", "created_at": None},
        "errors": [],
        "warnings": [],
    }


def _finalize(caseset: dict) -> dict:
    ids = [c["case_id"] for c in caseset["cases"]]
    dupes = sorted({x for x in ids if ids.count(x) > 1})
    if dupes:
        caseset["errors"].append(f"case_id 重复：{dupes}")
    key_ids = set(caseset["keys"])
    case_ids = set(ids)
    if caseset["has_keys"]:
        missing = sorted(case_ids - key_ids)
        if missing:
            caseset["errors"].append(f"缺少答案键：{missing}")
        extra = sorted(key_ids - case_ids)
        if extra:
            caseset["warnings"].append(f"多余答案键（无对应题）：{extra}")
    caseset["ok"] = not caseset["errors"]
    if caseset["status"] == "ready" and not caseset["ok"]:
        caseset["status"] = "unavailable"
    caseset["meta"]["n_cases"] = len(caseset["cases"])
    caseset["meta"]["case_ids"] = ids
    caseset["meta"]["n_keys"] = len(caseset["keys"])
    # 冻结指纹 schema=2：额外覆盖 mode_policy / record_order / fixed_read_ids
    # 以及 dataset/group（审计 P2-d）。schema=1 为旧实验兼容用的旧公式。
    caseset["meta"]["freeze_schema"] = CASES_FREEZE_SCHEMA
    caseset["meta"]["frozen_sha256"] = frozen_hash(caseset,
                                                    CASES_FREEZE_SCHEMA)
    return caseset


CASES_FREEZE_SCHEMA = 2


def frozen_hash(caseset: dict, schema: int | None = None) -> str:
    """用例冻结哈希；schema=1 复现旧实验冻结值（兼容早期 manifest），
    schema=2 覆盖 mode_policy/record_order/fixed_read_ids（审计 P2-d）。"""
    schema = int(schema or caseset.get("meta", {}).get("freeze_schema") or 1)
    cases = caseset["cases"]
    ids = [c["case_id"] for c in cases]
    payload = {
        "kind": caseset["kind"],
        "case_ids": ids,
        "question_sha": [sha256_text(c["question"]) for c in cases],
        "choices": [list(c["choices"]) for c in cases],
        "records_sha": [sha256_json({k: c["records"][k] for k in c["record_order"]})
                        if isinstance(c["records"], dict) else c["records"]
                        for c in cases],
        "keys": caseset["keys"],
    }
    if schema >= 2:
        payload["freeze_schema"] = 2
        payload["cases_meta"] = [{
            "case_id": c["case_id"],
            "dataset": c["dataset"],
            "group_id": c.get("group_id"),
            "mode_policy": list(c.get("mode_policy") or []),
            "record_order": list(c.get("record_order") or []),
            "fixed_read_ids": list(c.get("fixed_read_ids") or []),
        } for c in cases]
    return sha256_json(payload)


def freeze_spec(caseset: dict) -> dict:
    """manifest 里冻结的 cases 描述（只含指纹/路径，不含答案键）。"""
    return {
        "kind": caseset["kind"],
        "dataset": caseset["dataset"],
        "dataset_label": caseset["dataset_label"],
        "status": caseset["status"],
        "ok": caseset["ok"],
        "has_keys": caseset["has_keys"],
        "n_cases": len(caseset["cases"]),
        "case_ids": [c["case_id"] for c in caseset["cases"]],
        "inputs": caseset["inputs"],
        "frozen_sha256": caseset["meta"]["frozen_sha256"],
        "freeze_schema": caseset["meta"].get("freeze_schema", 1),
        "errors": caseset["errors"],
        "warnings": caseset["warnings"],
        "meta_note": caseset["meta"].get("note"),
    }


# ---------------------------------------------------------------- (a) 离线题库
def _make_case(*, case_id, dataset, group_id, category, template, question,
               choices, records, source_id=None, variant=None, source=None,
               mode_policy=("direct", "select"), fixed_read_ids=None,
               runnable=True, blocked_reason="") -> dict:
    recs, warnings = normalize_records(records, where=f"{dataset}/{case_id}")
    order = list(recs.keys())
    case = {
        "case_id": str(case_id),
        "dataset": dataset,
        "dataset_label": DATASET_LABELS.get(dataset, dataset),
        "group_id": str(group_id) if group_id is not None else None,
        "category": category or "未分类",
        "template": template,
        "question": str(question),
        "choices": [str(x) for x in choices],
        "records": recs,
        "record_order": order,
        "mode_policy": list(mode_policy),
        "fixed_read_ids": list(fixed_read_ids) if fixed_read_ids else None,
        "runnable": bool(runnable),
        "blocked_reason": blocked_reason,
        "source_id": source_id,
        "variant": variant,
        "source": source or {},
        "record_warnings": warnings,
    }
    return case


def load_offline(kind: str, *, r5_dir=None, r3_dir=None, old16_path=None) -> dict:
    root = Path(r5_dir) if r5_dir else R5_DEFAULT
    r3 = Path(r3_dir) if r3_dir else R3_DEFAULT
    cs = empty_caseset(kind)
    cs["status"] = "ready"
    warnings = cs["warnings"]

    if kind in ("blind-v5", "blind"):
        items_path = root / "blind-v5" / "items" / "blind-v5.jsonl"
        keys_path = root / "blind-v5" / "keys" / "blind-key.json"
        items = load_jsonl(items_path)
        keys_raw = load_json(keys_path)
        cs["inputs"] = [file_meta(items_path), file_meta(keys_path)]
        for item in items:
            iid = item.get("item_id")
            if not iid:
                raise LoopStudyError(f"blind item 缺少 item_id：{items_path}",
                                     stage="cases", paths=[items_path])
            if iid not in keys_raw:
                warnings.append(f"blind 题 {iid} 没有评分键")
                continue
            cs["cases"].append(_make_case(
                case_id=iid, dataset="blind", group_id=item.get("group_id"),
                category=item.get("category"), template=item.get("template"),
                question=item["question"], choices=item["choices"],
                records=item["records"],
                source_id=item.get("source_id"), variant=item.get("variant"),
                source={"bank": "blind-v5", "path": str(items_path),
                        "provenance": item.get("provenance"),
                        "held_out": bool(item.get("held_out", False)),
                        "changed_record": item.get("changed_record")}))
            cs["keys"][iid] = normalize_key(keys_raw[iid])
        cs["has_keys"] = True
        cs["meta"]["note"] = (
            "R5 训练前冻结的保留集（12 组×2 变体，10 主组+2 迁移组）。"
            "离线题库，无归档原件；每套充分证据见历史评分键。")
        return _finalize(cs)

    if kind == "old16":
        path = Path(old16_path) if old16_path else (r3 / "data-fix" / "old16-v3.json")
        items = load_json(path)
        cs["inputs"] = [file_meta(path)]
        if not isinstance(items, list):
            raise LoopStudyError(f"old16 文件应为 JSON 数组：{path}",
                                 stage="cases", paths=[path])
        for item in items:
            iid = item.get("item_id")
            cs["cases"].append(_make_case(
                case_id=iid, dataset="old16", group_id=item.get("group_id"),
                category=item.get("category") or item.get("template") or "旧16",
                template=item.get("template"),
                question=item["question"], choices=item["choices"],
                records=item["records"], source_id=item.get("source_case"),
                source={"bank": "old16-v3", "path": str(path),
                        "source_case": item.get("source_case"),
                        "source_suite": item.get("source_suite")}))
            cs["keys"][iid] = normalize_key({
                "expected": item.get("expected"),
                "required_ids": item.get("required_ids"),
                "sufficient_evidence_sets": item.get("acceptable_evidence_sets"),
                "held_out": False,
                "note": "old16-v3 回归键（required_ids / acceptable_evidence_sets）"})
        cs["has_keys"] = True
        cs["meta"]["note"] = "旧16 回归题（R3 old16-v3），离线题库，无归档原件。"
        return _finalize(cs)

    if kind in ("val", "dev", "train"):
        split = "val" if kind in ("val", "dev") else "train"
        path = root / "data" / f"{split}.jsonl"
        items = load_jsonl(path)
        cs["inputs"] = [file_meta(path)]
        dataset = "dev" if split == "val" else "train"
        for item in items:
            iid = item.get("item_id")
            cs["cases"].append(_make_case(
                case_id=iid, dataset=dataset, group_id=item.get("group_id"),
                category=item.get("category"), template=item.get("template"),
                question=item["question"], choices=item["choices"],
                records=item["records"], variant=item.get("variant"),
                source={"bank": f"{split}-v2", "path": str(path),
                        "split": item.get("split"),
                        "select_reads": item.get("select_reads"),
                        "distractors": item.get("distractors")}))
            cs["keys"][iid] = normalize_key({
                "expected": item.get("expected"),
                "sufficient_evidence_sets": item.get("sufficient"),
                "key_facts": item.get("key_facts"),
                "reference_reason": item.get("reason"),
                "note": f"{split} 题库自带键；推理输入已剔除 expected/sufficient/key_facts"})
        cs["has_keys"] = True
        cs["meta"]["note"] = (
            f"R5 {split} 题库（{len(cs['cases'])} 题），离线题库，无归档原件。"
            "训练数据自带键，run.py 只把题面/选项/记录送入模型。")
        return _finalize(cs)

    raise LoopStudyError(f"未知离线题库类型：{kind}", stage="cases")


# ---------------------------------------------------------------- (b) 真实归档
def _import_special_review():
    from . import ensure_repo_on_path
    ensure_repo_on_path()
    try:
        from fwmap import special_review as SR
    except Exception as exc:                                 # noqa: BLE001
        raise LoopStudyError(
            f"无法导入 fwmap.special_review（{type(exc).__name__}: {exc}）",
            stage="archive-import", paths=[r"C:\deepseek\fwmap-tool"]) from exc
    return SR


def load_archive(archive_dir, *, check_evidence: bool = True) -> dict:
    """真实归档：build_catalog + locate_citation，冻结目录/正文/摘要/身份状态。"""
    SR = _import_special_review()
    archive = Path(archive_dir)
    cs = empty_caseset("archive", dataset="archive")
    cs["status"] = "ready"
    cs["inputs"] = [{"path": str(archive.resolve()) if archive.exists()
                     else str(archive), "kind": "archive_dir",
                     "exists": archive.is_dir()}]
    try:
        catalog = SR.build_catalog(str(archive))
    except Exception as exc:                                 # noqa: BLE001
        cs["status"] = "unavailable"
        cs["errors"].append(
            f"build_catalog 抛异常（{type(exc).__name__}: {exc}）")
        return _finalize(cs)
    if not catalog.get("ok"):
        cs["status"] = "unavailable"
        cs["errors"].append(
            f"build_catalog 不可用：{catalog.get('reason')}（阶段 {catalog.get('stage')}）")
        cs["meta"]["catalog_failure"] = catalog
        return _finalize(cs)

    materials = catalog.get("materials") or []
    evidence = {}
    locate_status = {}
    if check_evidence:
        for mat in materials:
            try:
                located = SR.locate_citation(mat, str(archive))
                locate_status[mat["id"]] = located.get("status")
                evidence[mat["id"]] = {
                    "status": located.get("status"),
                    "reason": located.get("reason"),
                    "source_digest": located.get("source_digest"),
                    "fields": located.get("fields"),
                    "rebuilt_from_saved_material":
                        located.get("rebuilt_from_saved_material"),
                }
            except Exception as exc:                         # noqa: BLE001
                locate_status[mat["id"]] = "locate_error"
                evidence[mat["id"]] = {
                    "status": "locate_error",
                    "reason": f"{type(exc).__name__}: {exc}"}
    identity = dict(catalog.get("identity") or {})
    identity_status = identity.get("status")
    # 任务书：身份校验不通过时载入模型前停止；保留 not-verified 状态。
    runnable = identity_status == "match"
    blocked_reason = "" if runnable else (
        f"归档身份核对未通过（status={identity_status}），按任务书在载入模型前停止；"
        "保留原核对状态，不伪造答案键。")
    records = OrderedDict()
    material_meta = OrderedDict()
    for mat in materials:
        mid = mat["id"]
        records[mid] = {"type": mat.get("type") or "未登记类型",
                        "text": mat.get("text") or ""}
        material_meta[mid] = {
            "type": mat.get("type"),
            "text": mat.get("text"),
            "source": mat.get("source"),
            "evidence_fields": [{"file": f.get("file"),
                                 "json_path": f.get("json_path"),
                                 "line": f.get("line"),
                                 "sha256": f.get("sha256")}
                                for f in (mat.get("evidence_fields") or [])],
            "locate_status": locate_status.get(mid),
        }
    run_id = catalog.get("run_id")
    case_id = "archive-" + safe_id(str(run_id), 40) + "-" + \
        (catalog.get("catalog_sha256") or "")[:8]
    cs["cases"].append(_make_case(
        case_id=case_id, dataset="archive",
        group_id=catalog.get("run_id") or archive.name,
        category="archive_review", template="special_review_catalog",
        question=catalog["question"], choices=catalog["choices"],
        records=records, runnable=runnable, blocked_reason=blocked_reason,
        source={
            "archive": str(archive.resolve()),
            "archive_sha256": catalog.get("archive_digest", {}).get("sha256"),
            "archive_digest": catalog.get("archive_digest"),
            "catalog_sha256": catalog.get("catalog_sha256"),
            "run_id": run_id, "run_id_source": catalog.get("run_id_source"),
            "status": catalog.get("baseline", {}).get("status"),
            "started_at": catalog.get("baseline", {}).get("started_at"),
            "identity": identity,
            "identity_status": identity_status,
            "missing_materials": catalog.get("missing_materials"),
            "observation": catalog.get("observation"),
            "baseline": catalog.get("baseline"),
            "material_meta": material_meta,
            "locate_status": locate_status,
            "note": ("真实归档冻结：有序目录/ID/正文/摘要来自 build_catalog；"
                     "无标准答案键，评分端按 unscored_no_key 处理；"
                     "证据位置可回到归档复核。"),
        }))
    cs["meta"]["note"] = (
        f"真实归档 {archive}，run_id={run_id}，身份={identity_status}，"
        f"材料 {len(materials)} 条，缺项 {catalog.get('missing_materials')}。"
        "归档原件只读；冻结副本用于对照页证据核对。")
    cs["meta"]["catalog"] = {
        "run_id": run_id, "run_id_source": catalog.get("run_id_source"),
        "identity": identity, "catalog_sha256": catalog.get("catalog_sha256"),
        "archive_digest": catalog.get("archive_digest"),
        "missing_materials": catalog.get("missing_materials"),
        "baseline": catalog.get("baseline"),
        "n_materials": len(materials),
    }
    cs["meta"]["runnable"] = runnable
    return _finalize(cs)


# ---------------------------------------------------------------- (c) 新24
def load_new24(path=None, keys_path=None, *, modes=None) -> dict:
    p = Path(path) if path else NEW24_DEFAULT
    kp = Path(keys_path) if keys_path else NEW24_KEYS_DEFAULT
    if not p.is_file():
        raise CasesNotReady(
            "new24",
            f"新 24 题文件尚未生成：{p}",
            paths=[p],
            hint="accept-author 按 PLAN 3.3 产出 new24-cases.jsonl 与其 keys 后即可加载；"
                 "接口已就绪（JSONL: question/choices/records/group/category/source）。")
    rows = load_jsonl(p)
    cs = empty_caseset("new24", dataset="new24")
    cs["status"] = "ready"
    cs["inputs"] = [file_meta(p), file_meta(kp)]
    keys_map: dict = {}
    key_source = {"path": str(kp), "sha256": sha256_file(kp)}
    if kp.is_file():
        raw = load_json(kp)
        if isinstance(raw, dict):
            for holder in ("items", "keys", "data"):
                if isinstance(raw.get(holder), dict):
                    keys_map = raw[holder]
                    break
            else:
                keys_map = raw
            key_source.update({k: raw.get(k) for k in
                               ("generated_by", "generated_at", "kind",
                                "content_sha256", "warning")})
        elif isinstance(raw, list):
            for entry in raw:
                if isinstance(entry, dict):
                    cid = entry.get("case_id") or entry.get("item_id") or entry.get("id")
                    if cid:
                        keys_map[cid] = entry
        else:
            raise CasesNotReady(
                "new24", f"评分键结构无法识别：{kp}", paths=[kp],
                hint="期望 {items: {case_id: {...}}} 或 {case_id: {...}} 或键数组")
    else:
        cs["warnings"].append(
            f"评分键文件不存在：{kp}；可先只登记用例，评分端按 unscored_no_key 处理")
    embedded_keys = 0
    for n, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise LoopStudyError(f"new24 第 {n} 行不是 JSON 对象：{p}",
                                 stage="cases", paths=[p])
        cid = (row.get("case_id") or row.get("item_id") or row.get("id"))
        if not cid:
            raise LoopStudyError(f"new24 第 {n} 行缺少 case_id/item_id：{p}",
                                 stage="cases", paths=[p])
        group = (row.get("group_id") or row.get("group") or f"new24-g{n:03d}")
        question = row.get("question") or row.get("题面")
        choices = row.get("choices") or row.get("options")
        records = row.get("records") or row.get("materials")
        if not question or not choices or records is None:
            raise LoopStudyError(
                f"new24 题 {cid} 缺少 question/choices/records：{p}",
                stage="cases", paths=[p])
        mode_policy = (modes or row.get("mode_policy") or row.get("modes")
                       or ["direct", "select"])
        fixed_ids = (row.get("fixed_read_ids") or row.get("read_ids")
                     or row.get("material_ids"))
        cs["cases"].append(_make_case(
            case_id=str(cid), dataset="new24", group_id=group,
            category=row.get("category") or row.get("category_name"),
            template=row.get("template"),
            question=question, choices=choices, records=records,
            variant=row.get("variant"),
            mode_policy=mode_policy, fixed_read_ids=fixed_ids,
            source={"bank": "new24", "path": str(p),
                    "split": row.get("split"),
                    "category_cn": row.get("category_cn"),
                    "source_family": row.get("source_family")
                                   or row.get("source"),
                    "build_kind": row.get("construction")
                                  or row.get("build_kind"),
                    "provenance": row.get("provenance"),
                    "notes": row.get("notes"),
                    "changed_record": row.get("changed_record"),
                    "held_out": row.get("held_out"),
                    "keys_file": key_source.get("path"),
                    "keys_sha256": key_source.get("sha256")}))
        key_raw = keys_map.get(str(cid))
        if key_raw is None and any(k in row for k in (
                "expected", "sufficient", "sufficient_evidence_sets",
                "acceptable_claims", "required_ids")):
            key_raw = {k: row.get(k) for k in row}
            embedded_keys += 1
        if key_raw is not None:
            cs["keys"][str(cid)] = normalize_key(key_raw)
    cs["has_keys"] = bool(cs["keys"])
    if not cs["has_keys"]:
        cs["warnings"].append(
            "没有任何评分键（新24 的键应独立保存，不得进入推理视图）")
    cs["meta"]["keys_source"] = key_source
    cs["meta"]["note"] = (
        f"新24 独立验收集（{len(cs['cases'])} 题，来源 {p}）；"
        f"独立键 {len(cs['keys'])} 题（{kp}，sha256={key_source.get('sha256')}），"
        f"内嵌键 {embedded_keys} 题。键独立保存，不进入推理输入。")
    return _finalize(cs)


# ---------------------------------------------------------------- (d) 固定证据
def load_fixed_evidence(path=None, keys_path=None, *, modes=None) -> dict:
    p = Path(path) if path else FIXED_DEFAULT
    kp = Path(keys_path) if keys_path else FIXED_KEYS_DEFAULT
    if not p.is_file():
        raise CasesNotReady(
            "fixed",
            f"固定证据用例尚未生成：{p}",
            paths=[p],
            hint="accept-author 按任务书第 5 页/PLAN 3.3 用 R5 candidate 每题已读集合重建 24 题"
                 "（只给已读材料、移除先前答案、禁止新增读取）后即可加载。")
    raw = load_json(p)
    if isinstance(raw, dict):
        rows = raw.get("cases") or raw.get("items") or raw.get("data")
    elif isinstance(raw, list):
        rows = raw
    else:
        raise LoopStudyError(f"固定证据文件结构无法识别：{p}",
                             stage="cases", paths=[p])
    if not isinstance(rows, list) or not rows:
        raise LoopStudyError(f"固定证据文件里没有用例列表：{p}",
                             stage="cases", paths=[p])
    cs = empty_caseset("fixed", dataset="fixed")
    cs["status"] = "ready"
    cs["inputs"] = [file_meta(p), file_meta(kp)]
    keys_map: dict = {}
    if kp.is_file():
        kraw = load_json(kp)
        if isinstance(kraw, dict):
            for holder in ("items", "keys", "data"):
                if isinstance(kraw.get(holder), dict):
                    keys_map = kraw[holder]
                    break
            else:
                keys_map = kraw
        elif isinstance(kraw, list):
            for entry in kraw:
                if isinstance(entry, dict):
                    cid = entry.get("case_id") or entry.get("item_id") or entry.get("id")
                    if cid:
                        keys_map[cid] = entry
    top = raw if isinstance(raw, dict) else {}
    policy = top.get("policy") or {}
    fixed_source = top.get("source") or None
    key_ref_cache: dict = {}
    for n, row in enumerate(rows, 1):
        cid = row.get("case_id") or row.get("item_id") or row.get("id")
        if not cid:
            raise LoopStudyError(f"固定证据第 {n} 题缺少 case_id/item_id：{p}",
                                 stage="cases", paths=[p])
        question = row.get("question")
        choices = row.get("choices") or row.get("options")
        records = (row.get("records") or row.get("materials")
                   or row.get("read_materials") or row.get("evidence"))
        if not question or not choices or records is None:
            raise LoopStudyError(
                f"固定证据题 {cid} 缺少 question/choices/records：{p}",
                stage="cases", paths=[p])
        fixed_ids = (row.get("fixed_read_ids") or row.get("read_ids")
                     or row.get("visible_ids") or row.get("material_ids")
                     or (list(records.keys()) if isinstance(records, dict) else None))
        if not fixed_ids:
            raise LoopStudyError(
                f"固定证据题 {cid} 缺少允许的已读 ID 列表：{p}",
                stage="cases", paths=[p])
        if row.get("allow_new_reads") not in (None, False):
            cs["warnings"].append(
                f"固定证据题 {cid} 标记 allow_new_reads=true，与“禁止新增读取”不符")
        if row.get("read_budget") not in (None, 0):
            cs["warnings"].append(
                f"固定证据题 {cid} read_budget={row.get('read_budget')}（期望 0）")
        cs["cases"].append(_make_case(
            case_id=str(cid), dataset="fixed",
            group_id=row.get("group_id") or row.get("group") or str(cid),
            category=row.get("category"), template=row.get("template"),
            question=question, choices=choices, records=records,
            variant=row.get("variant"),
            mode_policy=modes or ["direct"],
            fixed_read_ids=[str(x) for x in fixed_ids],
            source={"bank": "fixed-evidence", "path": str(p),
                    "source": fixed_source,
                    "item_id": row.get("item_id"),
                    "mode": row.get("mode"),
                    "source_run": row.get("source_run"),
                    "policy": policy,
                    "read_budget": row.get("read_budget"),
                    "allow_new_reads": row.get("allow_new_reads"),
                    "read_complete": row.get("read_complete"),
                    "own_select_reads": row.get("own_select_reads"),
                    "materials_only_from_own_reads":
                        row.get("materials_only_from_own_reads"),
                    "key_ref": row.get("key_ref"),
                    "notes": row.get("notes"),
                    "r5_candidate_run": row.get("r5_candidate_run")
                                   or row.get("run_id"),
                    "note": "按 R5 candidate 已读集合重建；禁止新增读取。"}))
        key_raw = keys_map.get(str(cid)) or row.get("key")
        key_ref = row.get("key_ref") or {}
        if key_raw is None and key_ref.get("keys_file"):
            kf = Path(key_ref["keys_file"])
            cache_key = str(kf)
            if cache_key not in key_ref_cache:
                key_ref_cache[cache_key] = load_json(kf) if kf.is_file() else None
            kd = key_ref_cache.get(cache_key)
            kid = key_ref.get("key_id") or row.get("item_id") or str(cid)
            if isinstance(kd, dict):
                key_raw = kd.get(kid)
            reg_sha = key_ref.get("keys_sha256")
            cur_sha = sha256_file(kf)
            if kd is None:
                cs["warnings"].append(
                    f"固定证据题 {cid} 的 key_ref 指向的键文件不可读：{kf}")
            elif reg_sha and cur_sha and reg_sha != cur_sha:
                cs["warnings"].append(
                    f"固定证据题 {cid} 的 key_ref 键文件摘要已变："
                    f"登记 {reg_sha} 当前 {cur_sha}")
        if key_raw:
            cs["keys"][str(cid)] = normalize_key(key_raw)
    cs["has_keys"] = bool(cs["keys"])
    if not cs["has_keys"]:
        cs["warnings"].append(
            "固定证据缺少评分键（评分端按 unscored_no_key；结构/引用仍可复核）")
    cs["meta"]["note"] = (
        f"固定证据条件（{len(cs['cases'])} 题）：只给 R5 candidate 当时已读材料，"
        "禁止新增读取；按任务书要求移除先前答案。"
        f"policy={json.dumps(policy, ensure_ascii=False)[:300]}；"
        f"stats={json.dumps(top.get('stats') or {}, ensure_ascii=False)[:300]}")
    cs["meta"]["policy"] = policy
    cs["meta"]["stats"] = top.get("stats")
    cs["meta"]["purpose"] = top.get("purpose")
    return _finalize(cs)


# ---------------------------------------------------------------- 统一入口
def load_spec(spec: dict) -> dict:
    """manifest 里的一个 cases 描述 -> CaseSet。"""
    if not isinstance(spec, dict):
        raise LoopStudyError(f"cases 描述必须是对象：{spec!r}", stage="cases")
    kind = (spec.get("kind") or "").strip()
    if kind in KIND_TO_DATASET:
        return load_offline(kind, r5_dir=spec.get("r5_dir"),
                            r3_dir=spec.get("r3_dir"),
                            old16_path=spec.get("path") or spec.get("old16_path"))
    if kind == "archive":
        return load_archive(spec.get("archive_dir") or spec.get("path"))
    if kind == "new24":
        return load_new24(spec.get("path"), spec.get("keys"),
                          modes=spec.get("modes"))
    if kind == "fixed":
        return load_fixed_evidence(spec.get("path"), spec.get("keys"),
                                   modes=spec.get("modes"))
    raise LoopStudyError(f"未知 cases kind：{kind!r}", stage="cases",
                         paths=[spec.get("path")] if spec.get("path") else None)


def load_specs(specs: list[dict]) -> list[dict]:
    out = []
    for spec in specs:
        out.append(load_spec(spec))
    return out


def merge_cases(sets: list[dict]) -> tuple[list[dict], dict, list[dict]]:
    """合并多个 CaseSet：返回 (cases, keys, set_summaries)。case_id 冲突时报错。"""
    cases, keys, summaries, seen = [], {}, [], {}
    for cs in sets:
        summaries.append(freeze_spec(cs))
        for case in cs["cases"]:
            cid = case["case_id"]
            if cid in seen:
                raise LoopStudyError(
                    f"合并用例时 case_id 冲突：{cid}（{seen[cid]} 与 {cs['kind']}）",
                    stage="cases")
            seen[cid] = cs["kind"]
            cases.append(case)
        keys.update(cs["keys"])
    return cases, keys, summaries


def case_by_id(cases: list[dict]) -> dict:
    return {c["case_id"]: c for c in cases}


def modes_for_case(case: dict, allowed=None) -> list[str]:
    policy = list(case.get("mode_policy") or ["direct", "select"])
    if allowed:
        policy = [m for m in policy if m in set(allowed)]
    return policy


def key_for(caseset_keys: dict, case: dict) -> dict | None:
    return caseset_keys.get(case["case_id"])


# ---------------------------------------------------------------- CLI
def _summary(cs: dict) -> dict:
    out = {
        "ok": cs["ok"], "status": cs["status"], "kind": cs["kind"],
        "dataset": cs["dataset"], "dataset_label": cs["dataset_label"],
        "n_cases": len(cs["cases"]), "has_keys": cs["has_keys"],
        "n_keys": len(cs["keys"]),
        "inputs": cs["inputs"], "meta": cs["meta"], "errors": cs["errors"],
        "warnings": cs["warnings"],
        "frozen_sha256": cs["meta"].get("frozen_sha256"),
    }
    if cs["kind"] == "archive" and cs["cases"]:
        out["archive"] = {
            "case_id": cs["cases"][0]["case_id"],
            "identity_status": cs["cases"][0]["source"].get("identity_status"),
            "runnable": cs["cases"][0]["runnable"],
            "missing_materials": cs["cases"][0]["source"].get("missing_materials"),
            "records": [{"id": rid, "type": record_type(cs["cases"][0]["records"][rid]),
                         "text": record_text(cs["cases"][0]["records"][rid]),
                         "locate_status": cs["cases"][0]["source"]["material_meta"]
                         .get(rid, {}).get("locate_status")}
                        for rid in cs["cases"][0]["record_order"]],
        }
    else:
        out["cases"] = [{"case_id": c["case_id"], "group_id": c["group_id"],
                         "category": c["category"],
                         "n_records": len(c["records"]),
                         "mode_policy": c["mode_policy"],
                         "fixed_read_ids": c["fixed_read_ids"],
                         "runnable": c["runnable"]}
                        for c in cs["cases"]]
        out["keys"] = cs["keys"]
    return out


def main(argv=None) -> int:
    configure_stdio()
    ap = argparse.ArgumentParser(
        description="lab.loop_study.cases —— 用例摘要/冻结检查（只读）")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--kind", choices=["blind-v5", "blind", "old16", "val",
                                      "dev", "train"],
                   help="离线题库类型")
    g.add_argument("--archive", help="真实归档目录（走 build_catalog）")
    g.add_argument("--new24", nargs="?", const=str(NEW24_DEFAULT),
                   help="新24 JSONL（默认 R6 accept 路径）")
    g.add_argument("--fixed", nargs="?", const=str(FIXED_DEFAULT),
                   help="固定证据 JSON（默认 R6 accept 路径）")
    ap.add_argument("--keys", help="new24/fixed 的独立评分键路径")
    ap.add_argument("--r5-dir", default=None)
    ap.add_argument("--r3-dir", default=None)
    ap.add_argument("--out", help="把摘要写入该 JSON 文件")
    args = ap.parse_args(argv)
    try:
        if args.kind:
            cs = load_offline(args.kind, r5_dir=args.r5_dir, r3_dir=args.r3_dir)
        elif args.archive:
            cs = load_archive(args.archive)
        elif args.new24 is not None:
            cs = load_new24(args.new24, args.keys)
        else:
            cs = load_fixed_evidence(args.fixed, args.keys)
    except LoopStudyError as exc:
        print(json.dumps({"ok": False, **exc.as_dict()}, ensure_ascii=False,
                         indent=1))
        return 2
    summary = _summary(cs)
    if args.out:
        dump_json_atomic(args.out, summary)
        print(f"已写入 {args.out}")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0 if cs["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
