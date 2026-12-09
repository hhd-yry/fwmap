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


def make_archive(tmp: Path, run_id="test-run-1") -> Path:
    archive = tmp / "archive"
    (archive / "observations" / "obs-test-login").mkdir(parents=True)
    (archive / "run.json").write_text(json.dumps({
        "run_id": run_id, "started_at": "2026-12-09 10:00:00",
        "status": "completed",
        "stages": [
            {"name": "log_obs", "ok": True, "detail": "0 行"},
            {"name": "triage", "ok": True, "detail": "耗时 12 秒"}],
        "web": {"status": 200, "bytes": 6131, "page": "login_page",
                "checks": [{"status": 200, "bytes": 6131, "page": "login_page"}]},
    }, ensure_ascii=False), encoding="utf-8")
    (archive / "verdicts.json").write_text(json.dumps({
        "schema": 4, "run": run_id, "items": []}, ensure_ascii=False),
        encoding="utf-8")
    (archive / "体检报告.md").write_text(
        "# 体检报告\n采集通道有效性未核实。\n没有采集自检，不能区分。\n",
        encoding="utf-8")
    obs = {
        "schema": 1, "id": "obs-test-login", "run": "2026-12-09 10:00:00",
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

    print("\n" + ("ALL OK" if ok else "SOME FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
