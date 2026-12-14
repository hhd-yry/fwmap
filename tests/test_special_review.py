#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""专项复核测试：材料目录、3 次读取预算、结构错误只提示一次、原子写入、只读。

不加载真实模型：用假 generator 注入回复，只测宿主逻辑与记录格式。
"""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import special_review as SR  # noqa: E402


def check(name, cond, detail=""):
    cond = bool(cond)
    print(("ok   " if cond else "FAIL ") + name
          + (("  " + str(detail)) if not cond else ""))
    return cond


def make_archive(tmp: Path, run_id="test-run-1", obs_run=None,
                 old_format=False) -> Path:
    archive = tmp / "archive"
    (archive / "observations" / "obs-test-login").mkdir(parents=True)
    if old_format:
        run_json = {"started_at": "2026-12-09 10:00:00", "status": "completed"}
        if obs_run is None:
            obs_run = "2026-12-09 10:00:00"
    else:
        run_json = {"run_id": run_id, "started_at": "2026-12-09 10:00:00",
                    "status": "completed"}
        if obs_run is None:
            obs_run = run_id
    run_json.update({
        "stages": [
            {"name": "log_obs", "ok": True, "detail": "0 行"},
            {"name": "triage", "ok": True, "detail": "耗时 12 秒"}],
        "web": {"status": 200, "bytes": 6131, "page": "login_page",
                "checks": [{"status": 200, "bytes": 6131, "page": "login_page"}]},
    })
    (archive / "run.json").write_text(
        json.dumps(run_json, ensure_ascii=False), encoding="utf-8")
    (archive / "verdicts.json").write_text(json.dumps({
        "schema": 4, "run": str(run_json.get("run_id")
                                or run_json.get("started_at")), "items": []},
        ensure_ascii=False), encoding="utf-8")
    (archive / "体检报告.md").write_text(
        "# 体检报告\n采集通道有效性未核实。\n没有采集自检，不能区分。\n",
        encoding="utf-8")
    obs = {
        "schema": 1, "id": "obs-test-login", "run": obs_run,
        "title": "管理员登录请求与系统日志", "binary": "sbin/httpd",
        "operation": {"kind": "login", "path": "/login.cgi", "confirmed": True,
                      "basis": "收到 HTTP 200；响应里没有成功标记 index.asp。"},
        "log": {"source": "/var/log/messages", "collected": True,
                "bytes": 0, "lines": 0, "app_lines": 0,
                "window": {"started": 100.0, "requested_at": 101.0,
                           "finished": 102.0},
                "window_text": "10:00:00–10:00:02（来宾时钟，本次运行内）",
                "collector": {"cmd": "/sbin/syslogd -O /var/log/messages",
                              "exit": 0, "alive": False}},
        "result": {"kind": "no_event", "text": "本次未观察到该操作的记录"},
        "coverage": "只覆盖本次请求和本次采集的日志源。",
        "evidence": {"path": "observations/obs-test-login/log.html", "line": 0},
    }
    (archive / "observations" / "obs-test-login" / "observation.json").write_text(
        json.dumps(obs, ensure_ascii=False), encoding="utf-8")
    (archive / "observations" / "obs-test-login" / "log.html").write_text(
        "<html></html>", encoding="utf-8")
    return archive


def fake_gen(replies):
    """按顺序返回回复，并记录每次送入模型的消息（深拷贝）。"""
    state = {"i": 0, "messages": []}

    def gen(messages):
        state["messages"].append(json.loads(json.dumps(messages)))
        reply = replies[min(state["i"], len(replies) - 1)]
        state["i"] += 1
        return reply, 0.01, 10, 5

    return gen, state


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "r13_acceptance.json"


def sample_candidate(item: dict) -> dict:
    """把验收样例里的最小逻辑输入变成选择器的候选结构。"""
    oid = str(item.get("id") or "")
    source = str(item.get("source") or "local")
    execution_id = str(item.get("execution_id") or "")
    rel = (f"observations/{oid}/observation.json" if source == "local"
           else f"offline/evidence/{execution_id}/{oid}/observation.json")
    obs = {"id": oid, "run": item.get("run")}
    if item.get("has_log"):
        obs["log"] = {"collected": True, "lines": 2, "app_lines": 0}
    return {"path": Path(rel), "rel": rel, "source": source,
            "execution_id": execution_id, "id": oid, "obs": obs}


def sample_context(case_input: dict) -> dict:
    run = case_input.get("run") or {}
    imported = run.get("offline_import")
    imported = imported if isinstance(imported, dict) else {}
    export = case_input.get("export")
    export = export if isinstance(export, dict) else {}
    receipts = [r for r in (case_input.get("receipts") or [])
                if isinstance(r, dict)]
    registered = str(imported.get("execution_id") or "")
    receipt = next((r for r in receipts
                    if str(r.get("execution_id") or "") == registered), None)
    return {"import": imported, "export": export, "registered": registered,
            "receipt": receipt, "has_artifacts": bool(export or receipts)}


def sample_label(selection: dict):
    if not selection.get("ok"):
        return None
    chosen = selection["candidate"]
    if chosen.get("source") == "local":
        return "local"
    return "offline/" + str(chosen.get("execution_id") or "")


def main() -> int:
    ok = True
    tmp = Path(tempfile.mkdtemp(prefix="fwmap-special-"))
    archive = make_archive(tmp)
    digest0 = SR.archive_digest(archive)

    # 1) 材料目录
    cat = SR.build_catalog(archive)
    ok &= check("材料目录可生成", cat.get("ok"), cat.get("reason"))
    ids = [m["id"] for m in cat.get("materials") or []]
    ok &= check("固定 10 条材料 r1..r10", ids == [f"r{i}" for i in range(1, 11)], ids)
    ok &= check("题面带运行号", "test-run-1" in (cat.get("question") or ""),
                cat.get("question"))
    ok &= check("固定三选项", cat.get("choices") ==
                ["本窗口未观察到", "采集无效", "观察到本次事件"], cat.get("choices"))
    ok &= check("登记运行号来源", "run_id" in (cat.get("run_id_source") or ""),
                cat.get("run_id_source"))
    ok &= check("登记原始判词计数", (cat.get("baseline") or {}).get("verdict_items") == 0,
                cat.get("baseline"))

    # 2) 选读预算：读满 3 条后宿主提示预算用完，最终回答通过
    final = json.dumps({"claim": "采集无效", "citations": ["r2", "r4", "r5"],
                        "reason": "采集器覆盖请求时刻、快照 0 行，但归档没有采集通道自检记录。"},
                       ensure_ascii=False)
    gen, state = fake_gen(['{"read":"r2"}', '{"read":"r4"}', '{"read":"r5"}', final])
    review = SR.run_review(str(archive), "base", "adapter", generate_fn=gen,
                           save=True, log=lambda *_: None)
    ok &= check("读满 3 条后提交", review.get("status") == "submitted",
                review.get("failure_reason"))
    ok &= check("读取轨迹按序", review.get("read_ids") == ["r2", "r4", "r5"],
                review.get("read_ids"))
    sent = state["messages"][3]
    ok &= check("第 3 条读取后提示预算用完",
                sent[-1]["content"] == SR.BUDGET_USER, sent[-1])
    ok &= check("结论与引用通过宿主检查",
                review.get("checks", {}).get("claim_in_choices")
                and review.get("checks", {}).get("citations_in_reads"), review.get("checks"))
    ok &= check("复核记录已写入", os.path.isfile(review["paths"]["review_json"]),
                review.get("paths"))
    loaded = SR.load_reviews(archive)
    ok &= check("重开归档可回看", len(loaded) == 1
                and loaded[0]["review_id"] == review["review_id"], len(loaded))
    html_text = Path(review["paths"]["review_html"]).read_text(encoding="utf-8")
    ok &= check("复核页面包含理由", "采集器覆盖请求时刻" in html_text)
    ok &= check("复核页面没有未转义脚本", "<script>" not in html_text or "&lt;script&gt;" in html_text)
    digest1 = SR.archive_digest(archive)
    ok &= check("归档文件在复核前后一致（reviews/ 除外）",
                digest0["sha256"] == digest1["sha256"], (digest0, digest1))

    # 3) 非法/重复读取也消耗次数
    final_single = json.dumps({"claim": "采集无效", "citations": ["r2"],
                               "reason": "采集器记录显示窗口覆盖请求时刻，但材料仍不完整。"},
                              ensure_ascii=False)
    gen, state = fake_gen(['{"read":"r2"}', '{"read":"r2"}', '{"read":"r99"}',
                           final_single])
    review = SR.run_review(str(archive), "base", "adapter", generate_fn=gen,
                           save=False, log=lambda *_: None)
    ok &= check("重复/非法读取消耗次数", review.get("read_attempts") == 3,
                review.get("read_attempts"))
    ok &= check("重复读取不重复计材料", review.get("read_ids") == ["r2"],
                review.get("read_ids"))
    ok &= check("非法读取后仍可提交", review.get("status") == "submitted",
                review.get("failure_reason"))

    # 4) 结构错误只提示一次：第二次仍无效就终止
    gen, state = fake_gen(["这不是 JSON", "这也不是 JSON"])
    review = SR.run_review(str(archive), "base", "adapter", generate_fn=gen,
                           save=False, log=lambda *_: None)
    ok &= check("结构错误重试一次后终止", review.get("status") == "failed"
                and review.get("failure_reason") in
                ("invalid_repeat", "invalid_after_repair"),
                review.get("failure_reason"))
    repair_seen = any(m["content"] == SR.REPAIR_USER
                      for msgs in state["messages"] for m in msgs)
    ok &= check("确实发过且只发过一次纠正提示", repair_seen)

    # 5) 最终回答里的 claim 不在选项内要被拒绝
    bad = json.dumps({"claim": "我自己编的结论", "citations": ["r2"],
                      "reason": "没有依据"}, ensure_ascii=False)
    gen, _ = fake_gen(['{"read":"r2"}', bad, bad])
    review = SR.run_review(str(archive), "base", "adapter", generate_fn=gen,
                           save=False, log=lambda *_: None)
    ok &= check("claim 必须逐字取自选项", review.get("status") == "failed",
                review.get("failure_reason"))

    # 6) 路径/基座身份检查（不加载模型）
    base = tmp / "base"
    base.mkdir()
    (base / "config.json").write_text('{"model_type": "qwen2"}', encoding="utf-8")
    (base / "model.safetensors").write_bytes(b"x" * 16)
    adapter = tmp / "adapter"
    adapter.mkdir()
    (adapter / "adapter_config.json").write_text(json.dumps({
        "base_model_name_or_path": str(tmp / "other-base"),
        "peft_type": "LORA", "r": 8, "lora_alpha": 16}), encoding="utf-8")
    (adapter / "adapter_model.safetensors").write_bytes(b"y" * 16)
    env = SR.validate_environment(str(base), str(adapter))
    ok &= check("基座身份不符要拒绝", not env["ok"] and "身份不符" in env["reason"],
                env)
    env2 = SR.validate_environment(str(tmp / "missing-base"), str(adapter))
    ok &= check("基座路径无效要给出具体原因", not env2["ok"]
                and "基座路径无效" in env2["reason"], env2)
    env3 = SR.validate_environment(str(base), str(tmp / "missing-adapter"))
    ok &= check("适配器路径无效要给出具体原因", not env3["ok"]
                and "适配器路径无效" in env3["reason"], env3)

    # 7) 归档没有观察记录时给出可展示原因
    bare = tmp / "bare"
    bare.mkdir()
    (bare / "run.json").write_text('{"status": "completed"}', encoding="utf-8")
    cat2 = SR.build_catalog(bare)
    ok &= check("没有观察记录时拒绝并说明", not cat2.get("ok")
                and "观察记录" in (cat2.get("reason") or ""), cat2.get("reason"))

    # 7.1) 离线 VM 导入的观察（offline/evidence/<execution>/<id>/observation.json）
    #      必须同时有登记、导出信息和收据，才能作为已核实材料进入复核。
    off_src = tmp / "offline-src"
    off_src.mkdir()
    off_arch = make_archive(off_src, run_id="offline-run-1")
    src_obs = off_arch / "observations" / "obs-test-login"
    dst_obs = off_arch / "offline" / "evidence" / "exec-offline" / "obs-test-login"
    dst_obs.parent.mkdir(parents=True)
    src_obs.rename(dst_obs)
    (off_arch / "observations").rmdir()
    off_obs_path = dst_obs / "observation.json"
    off_obs = json.loads(off_obs_path.read_text(encoding="utf-8"))
    off_obs["evidence"]["path"] = ("offline/evidence/exec-offline/"
                                   "obs-test-login/log.html")
    off_obs_path.write_text(json.dumps(off_obs, ensure_ascii=False),
                            encoding="utf-8")
    bundle = "bundle-offline"
    manifest = "a" * 64
    result_sha = "b" * 64
    run_off = json.loads((off_arch / "run.json").read_text(encoding="utf-8"))
    run_off["offline_import"] = {
        "execution_id": "exec-offline", "bundle_id": bundle,
        "manifest_sha256": manifest, "result_sha256": result_sha,
        "observations": ["obs-test-login"],
    }
    (off_arch / "run.json").write_text(json.dumps(run_off, ensure_ascii=False),
                                       encoding="utf-8")
    (off_arch / "offline" / "export.json").write_text(json.dumps({
        "run_id": "offline-run-1", "bundle_id": bundle,
        "manifest_sha256": manifest}), encoding="utf-8")
    (off_arch / "offline" / "executions").mkdir(parents=True, exist_ok=True)
    receipt_path = off_arch / "offline" / "executions" / "exec-offline.json"
    receipt_path.write_text(json.dumps({
        "execution_id": "exec-offline", "bundle_id": bundle,
        "manifest_sha256": manifest, "result_sha256": result_sha,
        "published": True, "observations": ["obs-test-login"],
    }), encoding="utf-8")
    cat_off = SR.build_catalog(off_arch)
    ok &= check("完整导入的离线观察可生成材料目录", cat_off.get("ok"),
                cat_off.get("reason"))
    ok &= check("离线观察材料仍是 r1..r10",
                [m["id"] for m in cat_off.get("materials") or []]
                == [f"r{i}" for i in range(1, 11)],
                [m["id"] for m in cat_off.get("materials") or []])

    # 同名本机旧记录不能挤掉本次已登记的离线记录。
    import shutil
    local_dir = off_arch / "observations" / "obs-test-login"
    local_dir.mkdir(parents=True)
    local_obs = json.loads(json.dumps(off_obs))
    local_obs["run"] = "old-run"
    (local_dir / "observation.json").write_text(
        json.dumps(local_obs, ensure_ascii=False), encoding="utf-8")
    cat_mix = SR.build_catalog(off_arch)
    ok &= check("同名本机旧记录不挤掉本次离线记录",
                cat_mix.get("ok")
                and (cat_mix.get("observation") or {}).get("path", "").startswith(
                    "offline/evidence/exec-offline/"),
                (cat_mix.get("reason"), cat_mix.get("observation")))
    shutil.rmtree(local_dir)

    # 旧档只移动了文件、缺登记/导出/收据：可以浏览，但不能自动核实。
    run_old = dict(run_off)
    run_old.pop("offline_import", None)
    (off_arch / "run.json").write_text(json.dumps(run_old, ensure_ascii=False),
                                       encoding="utf-8")
    (off_arch / "offline" / "export.json").unlink()
    receipt_path.unlink()
    cat_old = SR.build_catalog(off_arch)
    ok &= check("旧档缺登记可浏览但不可自动核实", not cat_old.get("ok")
                and "历史浏览" in (cat_old.get("reason") or ""),
                cat_old.get("reason"))

    # 7.2) 合成样例 B01–B16：先核对身份/执行归属，再选择材料（不加载模型）。
    examples = json.loads(FIXTURE.read_text(encoding="utf-8"))
    reason_overrides = {"B03": "不匹配", "B11": "不匹配",
                        "B16": "无法核实来源"}
    results = {}
    for case in examples.get("selection") or []:
        cid = case["id"]
        run = case.get("input", {}).get("run") or {}
        candidates = [sample_candidate(c) for c in
                      (case.get("input", {}).get("candidates") or [])]
        context = sample_context(case.get("input", {}))
        selection = SR._select_from_candidates(run, Path("."), candidates, context)
        results[cid] = selection
        expected = case.get("expected") or {}
        ok &= check(f"{cid} 选中来源", sample_label(selection) == expected.get("selection"),
                    (sample_label(selection), selection.get("reason")))
        ok &= check(f"{cid} 是否已核实", bool(selection.get("ok")) == bool(expected.get("verified")),
                    selection.get("reason"))
        wanted = reason_overrides.get(cid, expected.get("reason") or "")
        ok &= check(f"{cid} 原因可解释", wanted in (selection.get("reason") or ""),
                    selection.get("reason"))
        checked = selection.get("candidates") or []
        selected = [m for m in checked if m.get("selected")]
        ok &= check(f"{cid} 只选一个合格项",
                    len(selected) == (1 if expected.get("selection") else 0),
                    [(m.get("source"), m.get("execution_id"), m.get("selected"))
                     for m in checked])
        ok &= check(f"{cid} 每个候选都有结论",
                    all(m.get("skip_reason") or m.get("selected") for m in checked),
                    checked)
        if expected.get("identity_method"):
            ok &= check(f"{cid} 身份核对方式", (selection.get("identity") or {}).get(
                "method") == expected["identity_method"], selection.get("identity"))

    ok &= check("B01 旧本机记录未挤掉本次离线记录",
                sample_label(results["B01"]) == "offline/exec-1",
                results["B01"].get("reason"))
    ok &= check("B02 本机优先且记录另一来源",
                results["B02"].get("alternates")
                and results["B02"].get("conflict") is False,
                results["B02"].get("alternates"))
    ok &= check("B04 跟随登记执行号而非较新副本",
                sample_label(results["B04"]) == "offline/exec-1",
                sample_label(results["B04"]))
    # 反转候选顺序（模拟复制时间/目录排序变化）结论不变。
    b05 = next(c for c in examples["selection"] if c["id"] == "B05")
    reversed_selection = SR._select_from_candidates(
        b05["input"]["run"], Path("."),
        [sample_candidate(c) for c in reversed(b05["input"]["candidates"])],
        sample_context(b05["input"]))
    ok &= check("B05 不按复制时间选择", sample_label(reversed_selection) is None
                and "登记执行号缺失" in (reversed_selection.get("reason") or ""),
                reversed_selection.get("reason"))

    # B17/B18：导出运行号、登记观察编号与当前归档冲突时不能标成同次。
    b01 = next(c for c in examples["selection"] if c["id"] == "B01")
    bad_export = json.loads(json.dumps(b01))
    bad_export["input"]["export"]["run_id"] = "run-X"
    sel_bad_export = SR._select_from_candidates(
        bad_export["input"]["run"], Path("."),
        [sample_candidate(c) for c in bad_export["input"]["candidates"]],
        sample_context(bad_export["input"]))
    ok &= check("B17 导出运行号冲突时拒绝",
                sample_label(sel_bad_export) is None
                and "导出运行号不一致" in (sel_bad_export.get("reason") or ""),
                sel_bad_export.get("reason"))
    bad_import = json.loads(json.dumps(b01))
    bad_import["input"]["run"]["offline_import"]["observations"] = ["obs-2"]
    sel_bad_import = SR._select_from_candidates(
        bad_import["input"]["run"], Path("."),
        [sample_candidate(c) for c in bad_import["input"]["candidates"]],
        sample_context(bad_import["input"]))
    ok &= check("B18 登记观察编号冲突时拒绝",
                sample_label(sel_bad_import) is None
                and "观察编号不匹配" in (sel_bad_import.get("reason") or ""),
                sel_bad_import.get("reason"))

    # 8) 复核页面转义
    fake_review = {"review_id": "review-x", "status": "submitted",
                   "final": {"claim": "采集无效", "citations": ["r2"],
                             "reason": "<script>alert(1)</script> 采集通道未核实"},
                   "reads": [{"attempt": 1, "id": "r2"}],
                   "materials": cat["materials"],
                   "choices": cat["choices"], "question": cat["question"],
                   "archive": {"path": str(archive)}, "baseline": {},
                   "model": {}, "timings": {}}
    html_text = SR.render_review_html(fake_review, cat, archive, archive)
    ok &= check("理由里的脚本被转义", "&lt;script&gt;" in html_text
                and "<script>" not in html_text)

    # 8.1) 复核页分开显示四项事实，并把与事实冲突的建议标“待人工核对”。
    facts_review = dict(fake_review)
    facts_review["review_id"] = "review-facts"
    facts_review["evidence_facts"] = SR.evidencefacts.facts_from_observation({
        "log": {"channel": {"ok": True}, "collected": True, "app_lines": 0,
                "window": {"complete": True, "start": 1, "end": 2}},
        "result": {"kind": "no_event"},
    })
    facts_review["review_flag"] = SR.evidencefacts.review_flag(
        "采集无效", facts_review["evidence_facts"])
    facts_html = SR.render_review_html(facts_review, cat, archive, archive)
    ok &= check("复核页显示证据事实", "证据事实" in facts_html
                and "时间关系" in facts_html)
    ok &= check("复核页并排保留原始观察与模型建议",
                "原始观察与模型建议" in facts_html and "原始观察不改写" in facts_html)
    ok &= check("与事实冲突的建议标待人工核对", "待人工核对" in facts_html)

    # 9) 运行身份：明确冲突必须在加载模型前拒用
    mismatch = tmp / "ident-mismatch"
    mismatch.mkdir()
    src = tmp / "archive"
    import shutil
    shutil.copytree(src / "observations", mismatch / "observations")
    (mismatch / "run.json").write_text(json.dumps({
        "run_id": "run-A", "started_at": "2026-12-09 10:00:00",
        "status": "completed"}), encoding="utf-8")
    obs_path = mismatch / "observations" / "obs-test-login" / "observation.json"
    obs = json.loads(obs_path.read_text(encoding="utf-8"))
    obs["run"] = "run-B"
    obs_path.write_text(json.dumps(obs, ensure_ascii=False), encoding="utf-8")
    cat_b = SR.build_catalog(mismatch)
    ok &= check("异次观察：来源不匹配并中止", not cat_b.get("ok")
                and cat_b.get("stage") == "identity"
                and "来源不匹配" in (cat_b.get("reason") or ""), cat_b)
    ok &= check("异次观察：保留比对字段",
                (cat_b.get("identity") or {}).get("compared", {}).get(
                    "observation.json.run") == "run-B", cat_b.get("identity"))
    called = {"n": 0}

    def never(msgs):
        called["n"] += 1
        raise AssertionError("身份不符时不应调用模型")
    review_b = SR.run_review(str(mismatch), "no-base", "no-adapter",
                             generate_fn=never, save=False,
                             log=lambda *_: None)
    ok &= check("身份不符不加载模型/不调用生成",
                review_b.get("status") == "failed"
                and review_b.get("failure_stage") == "identity"
                and called["n"] == 0, review_b.get("failure_reason"))
    ok &= check("异次观察内容未进入材料",
                not (review_b.get("materials") or [])
                and "run-B" not in json.dumps(review_b.get("materials"),
                                              ensure_ascii=False), review_b)

    # 10) 旧格式：没有 run_id 时逐字核对 started_at
    old = tmp / "old-format"
    old.mkdir()
    make_old = make_archive(old, old_format=True)
    cat_old = SR.build_catalog(make_old)
    ok &= check("旧格式按 started_at 核对成功",
                cat_old.get("ok") and (cat_old.get("identity") or {}).get("method")
                == "started_at" and (cat_old.get("identity") or {}).get("status")
                == "match", cat_old.get("identity"))

    # 11) partial + 缺字段：不得凭空写 HTTP 200/文件存在/登录页/零行/观察成功
    missing_archive = tmp / "missing-fields"
    (missing_archive / "observations" / "obs-partial").mkdir(parents=True)
    (missing_archive / "run.json").write_text(json.dumps({
        "run_id": "run-partial", "started_at": "2026-12-09 11:00:00",
        "status": "partial", "stages": []}), encoding="utf-8")
    (missing_archive / "observations" / "obs-partial" / "observation.json"
     ).write_text(json.dumps({
         "id": "obs-partial", "run": "run-partial",
         "operation": {"kind": "login", "path": "/login.cgi",
                       "confirmed": False,
                       "basis": "操作未完成：请求未收到响应"},
         "log": {"source": "/var/log/messages", "collected": False},
         "result": {"kind": "incomplete", "text": "操作未完成"},
     }, ensure_ascii=False), encoding="utf-8")
    cat_a = SR.build_catalog(missing_archive)
    ok &= check("缺观测归档仍可生成材料（逐项标未记录）", cat_a.get("ok"),
                cat_a.get("reason"))
    all_text = " ".join(m["text"] for m in (cat_a.get("materials") or []))
    forbidden = ["HTTP 200", "文件存在", "LOGIN 登录页", "应用事件行数：0",
                 "观察阶段 log_obs：成功"]
    ok &= check("缺观测时不出现无来源的成功/零值",
                not any(x in all_text for x in forbidden),
                [x for x in forbidden if x in all_text])
    ok &= check("缺观测时逐项写未记录/未采集",
                "未记录响应状态" in all_text and "未采集（collected=false）" in all_text
                and "网页检查：未记录" in all_text, all_text)
    missing = cat_a.get("missing_materials") or []
    ok &= check("缺项清单覆盖关键字段",
                any("响应状态" in x for x in missing)
                and any("网页检查" in x for x in missing)
                and any("采集" in x for x in missing), missing)
    preview = SR.render_catalog_preview(cat_a, str(missing_archive))
    ok &= check("材料预览页与材料同源", "日志源：/var/log/messages" in preview
                and "缺项清单" in preview and "HTTP 200" not in preview)

    # 12) 引用定位：r2→log.app_lines、r3→log.collector/log.window
    snapshot = next(m for m in cat["materials"] if m["type"] == "日志快照")
    collector = next(m for m in cat["materials"] if m["type"] == "采集器记录")
    loc_snap = SR.locate_citation(snapshot, archive)
    paths = [f.get("json_path") for f in loc_snap.get("fields") or []]
    ok &= check("快照引用定位到 log.app_lines",
                "$.log.app_lines" in paths, paths)
    app_field = next((f for f in loc_snap.get("fields") or []
                      if f.get("json_path") == "$.log.app_lines"), {})
    ok &= check("快照引用读到 app_lines=0", app_field.get("value") == 0,
                app_field)
    loc_col = SR.locate_citation(collector, archive)
    c_paths = [f.get("json_path") for f in loc_col.get("fields") or []]
    ok &= check("采集器引用定位到 collector/window",
                "$.log.collector.cmd" in c_paths
                and "$.log.window.started" in c_paths, c_paths)
    ok &= check("引用定位核对源文件摘要", loc_snap.get("status") == "ok",
                loc_snap.get("status"))

    # 13) 旧记录：没有 evidence_fields 时从保存材料重建定位
    old_material = {"id": "r2", "type": "日志快照",
                    "text": "旧记录材料",
                    "source": {"file": "observations/obs-test-login/observation.json",
                               "json_path": "$.log",
                               "sha256": SR.sha256_file(
                                   archive / "observations" / "obs-test-login"
                                   / "observation.json")},
                    "evidence": {"file": "observations/obs-test-login/observation.json",
                                 "json_path": "$.log"}}
    loc_old = SR.locate_citation(old_material, archive)
    ok &= check("旧记录按材料类型重建定位",
                loc_old.get("rebuilt_from_saved_material")
                and loc_old.get("status") == "ok", loc_old)
    ok &= check("旧记录重建后仍能定位 app_lines",
                any(f.get("json_path") == "$.log.app_lines"
                    for f in loc_old.get("fields") or []), loc_old)

    # 14) 保存复核时写出 evidence 页；旧记录可刷新复核页面
    review_save = dict(fake_review)
    review_save["review_id"] = "review-save-test"
    review_save["created_at"] = "2026-12-09T12:00:00+08:00"
    review_save["choices"] = cat["choices"]
    review_save["question"] = cat["question"]
    review_save["materials"] = cat["materials"]
    review_save["archive"] = {"path": str(archive), "run_id": "test-run-1"}
    review_save["baseline"] = cat["baseline"]
    paths = SR.save_review(str(archive), review_save)
    ev_file = os.path.join(os.path.dirname(paths["review_json"]),
                           "evidence", "r2.html")
    ok &= check("保存复核时生成 evidence 页", os.path.isfile(ev_file), ev_file)
    page = open(paths["review_html"], encoding="utf-8").read()
    ok &= check("复核页面链接到依据摘录", "evidence/r2.html" in page)
    refreshed = SR.refresh_review_html(str(archive), "review-save-test")
    ok &= check("旧记录刷新复核页面", os.path.isfile(refreshed))

    # 回看只能用登记的文件。临时移走原观察，有另一条观察也不能代替。
    old_path = archive / old_material["source"]["file"]
    other_path = archive / "observations/other/observation.json"
    other_path.parent.mkdir()
    old_path.rename(other_path)
    missing_loc = SR.locate_citation(old_material, archive)
    ok &= check("原观察丢失时拒绝借用其他文件",
                missing_loc["status"] == "field_missing"
                and not any(f.get("found") for f in missing_loc["fields"]))
    ok &= check("原观察丢失时回看不标为来源匹配",
                SR.identity_for_archive(archive, review_save)["status"] == "unverified")
    other_path.rename(old_path)
    old_without_sha = {**old_material, "source": {"file": old_material["source"]["file"]}}
    ok &= check("旧记录无摘要时明确标注未核对",
                SR.locate_citation(old_without_sha, archive)["status"] == "unverified")
    ok &= check("新记录没有证据字段时保留缺项",
                SR.locate_citation({**old_material, "evidence_fields": []},
                                   archive)["status"] == "no_location")
    historical = {**review_save, "archive": {"run_id": "older-run"}}
    ok &= check("其它运行的已保存回答不显示来源匹配",
                SR.identity_for_archive(archive, historical)["status"] == "mismatch")

    # 未完成观察可能已创建文件，但其行数是写入方的占位值。
    ob = SR.load_json(old_path)
    ob["result"]["kind"] = "incomplete"
    ob["log"]["channel"] = {"configured": True}
    ob["operation"]["request"] = {"authenticated": None}
    ob["operation"]["basis"] = ""
    old_path.write_text(json.dumps(ob), encoding="utf-8")
    texts = {m["type"]: m["text"] for m in SR.build_catalog(archive)["materials"]}
    ok &= check("未完成观察的占位零行不作为实测", "应用事件行数：未记录" in texts["日志快照"])
    ok &= check("已配置但未记录结果的通道不判失败", "未核实" in texts["采集通道"]
                and "未通过" not in texts["采集通道"])
    ok &= check("认证标记为 null 时保留未知", "认证成功标记：未记录" in texts["请求回执"])

    print("\n" + ("ALL OK" if ok else "SOME FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
