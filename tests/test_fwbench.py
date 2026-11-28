"""fwbench 自身的测试：验证评测器，不是验证 fwmap。

对应实施计划第 7 节的验收点：
  · 用例校验能挡住"答案写进 id"
  · 回放后端按请求取材料，未知 id 报错
  · 答对但引错记录判失败
  · 引用本轮没读过 → citation_not_read
  · 预算用尽后不能再读
  · 重新评分不需要重跑工具（甚至不需要夹具）
  · 金标替换成相反答案后，旧的运行记录会被重判
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwbench import cases as C          # noqa: E402
from fwbench import runner as R         # noqa: E402
from fwbench import scoring as S        # noqa: E402
from fwbench import report as RP        # noqa: E402
from fwbench.adapters import ScriptedPolicy, backend_for  # noqa: E402

BENCH = os.path.join(ROOT, "bench")
SUITE = os.path.join(BENCH, "suites", "smoke.json")
FIX = os.path.join(BENCH, "fixtures")
ORACLE = os.path.join(BENCH, "oracle", "smoke.json")
PROF_RULE = os.path.join(BENCH, "profiles", "rule.json")
PROF_SCRIPT = os.path.join(BENCH, "profiles", "scripted.json")


def check(name, cond, detail=""):
    cond = bool(cond)
    print(("ok   " if cond else "FAIL ") + name
          + (("  " + str(detail)) if not cond else ""))
    return cond


def _copy_suite(tmp, mutate) -> str:
    with open(SUITE, encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    mutate(doc)
    path = os.path.join(tmp, "suite.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False)
    return path


def main() -> int:
    ok = True
    tmp = tempfile.mkdtemp(prefix="fwbench-test-")

    # 1) 正常套件能过校验
    ok &= check("smoke 套件校验通过", C.validate_suite(SUITE) == [],
                C.validate_suite(SUITE))

    # 2) 答案写进 case_id → 必须被拒
    bad = _copy_suite(tmp, lambda d: d["cases"][0].__setitem__("case_id", "c-exited"))
    probs = C.validate_suite(bad)
    ok &= check("case_id 含答案暗示被拒", any("答案暗示" in p for p in probs), probs)

    # 3) 回放后端：按 id 取，未知 id 报错
    records = C.load_fixture(FIX, "f017")
    be = backend_for(records)
    r1 = be.dispatch({"tool": "read_record", "id": "e2"})
    r2 = be.dispatch({"tool": "read_record", "id": "nope"})
    ok &= check("按请求返回记录", r1["ok"] and r1["evidence_ids"] == ["e2"])
    ok &= check("未知记录被拒", r2["ok"] is False and "没有这条记录" in r2["error"])
    ok &= check("初始视图不含内容", "state" not in json.dumps(
        [c for c in C.load_suite(SUITE)[0].public()["catalog"]]))

    # 4) 跑一份规则版，四例指标正常
    run_dir = os.path.join(tmp, "rule")
    R.run_suite(SUITE, FIX, PROF_RULE, run_dir)
    oracle = C.load_oracle(ORACLE)
    summary = S.score_run(run_dir, oracle)
    ok &= check("规则版双例全过", summary["metrics"]["passed"] == 2,
                summary["metrics"])
    ok &= check("双例通过率 1/1", summary["metrics"]["pair_rate"] == 1.0)

    # 5) 答对但引错记录 → citation_unsupported（e3 是另一台机器）
    def _mk(path, reads, cite, claim="exited", subject="svc-17"):
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, "events.jsonl"), "w", encoding="utf-8") as fh:
            for rid, content in reads:
                fh.write(json.dumps({"type": "tool_result", "ok": True,
                                     "evidence_ids": [rid], "content": content},
                                    ensure_ascii=False) + "\n")
            fh.write(json.dumps({"type": "submission"}, ensure_ascii=False) + "\n")
        json.dump({"outcome": "answered", "claim": claim, "subject": subject,
                   "sample_time": "10:00:10", "citations": cite},
                  open(os.path.join(path, "submission.json"), "w",
                       encoding="utf-8"))

    e2_rec = {"type": "process_sample", "subject": "svc-17",
              "sample_time": "10:00:10", "state": "exited"}
    e3_rec = {"type": "process_sample", "subject": "svc-71",
              "sample_time": "10:00:10", "state": "exited"}
    e1_rec = {"type": "service_log", "subject": "svc-17",
              "sample_time": "10:00:09"}

    # 5) 单例不得计入双例分母（c081 所在的 p36 只有一例）
    #    反例：三个用例全答对，其中 pA 是真正的一对、pB 只有一例。
    #    错误实现会把单例也算进分母 → pair_rate 变成 0.5。
    pair_dir = os.path.join(tmp, "pairs")
    pair_oracle = {}
    for cid, pid in (("u1", "pA"), ("u2", "pA"), ("s1", "pB")):
        _mk(os.path.join(pair_dir, "cases", cid), [("e2", e2_rec)], ["e2"])
        pair_oracle[cid] = {"case_id": cid, "pair_id": pid, "expected": "exited",
                            "acceptable_evidence_sets": [["e2"]],
                            "allow_abstain": False}
    pm = S.score_run(pair_dir, pair_oracle)["metrics"]
    ok &= check("单例不计入双例分母",
                pm["pairs"] == 1 and pm["pair_rate"] == 1.0
                and pm["unpaired_cases"] == ["s1"], pm)

    bad3 = os.path.join(tmp, "bad3")
    _mk(bad3, [("e2", e2_rec), ("e3", e3_rec)], ["e3"])
    row = S.score_case(bad3, oracle["c017"])
    ok &= check("引用不支持的记录被判失败",
                row["failure"] == "citation_unsupported", row)

    # 6) 引用本轮从没读过的记录 → citation_not_read
    bad4 = os.path.join(tmp, "bad4")
    _mk(bad4, [("e2", e2_rec)], ["e1"])
    row2 = S.score_case(bad4, oracle["c017"])
    ok &= check("引用未读记录被判失败",
                row2["failure"] == "citation_not_read", row2)
    # 7) 重新评分不需要工具、不需要夹具
    moved = os.path.join(tmp, "fixtures-gone")
    shutil.copytree(FIX, moved)
    shutil.rmtree(moved)
    re = S.score_run(run_dir, oracle)
    ok &= check("无夹具也能重算", re["metrics"]["cases"] == 2, re["metrics"])
    md = RP.render_markdown(re)
    ok &= check("报告与汇总同源",
                f"通过：{re['metrics']['passed']}" in md and f"用例数：{re['metrics']['cases']}" in md)

    # 8) 金标换成相反答案 → 旧的运行记录被重判
    flipped = dict(oracle["c017"])
    flipped["expected"] = "running"
    row3 = S.score_case(bad4, flipped)
    ok &= check("换金标后旧记录被重判",
                row3["passed"] is False, row3["failure"])

    # 9) 预算：用例级 tool_calls=1 时，脚本策略读不到关键记录
    tight_suite = _copy_suite(tmp, lambda d: [c.__setitem__(
        "limits", {"decisions": 6, "tool_calls": 1}) for c in d["cases"]])
    tight_run = os.path.join(tmp, "tight-run")
    R.run_suite(tight_suite, FIX, PROF_SCRIPT, tight_run)
    ts = S.score_run(tight_run, oracle)
    ok &= check("用例预算收紧后通过率下降",
                ts["metrics"]["passed"] < 2, ts["metrics"])
    # 10) 运行目录里没有金标文件
    leaked = [f for _, _, fs in os.walk(run_dir) for f in fs if "oracle" in f]
    ok &= check("运行目录不含金标", not leaked, leaked)

    # 11) A 层：两份 ELF 夹具 + 截断，三个被测工具用同一份金标
    ELF_SUITE = os.path.join(BENCH, "suites", "elfmeta.json")
    ELF_ORACLE = os.path.join(BENCH, "oracle", "elfmeta.json")
    ok &= check("elfmeta 套件校验通过", C.validate_suite(ELF_SUITE) == [],
                C.validate_suite(ELF_SUITE))
    elf_oracle = C.load_oracle(ELF_ORACLE)

    for subject in ("fwmap", "stdlib"):
        d = os.path.join(tmp, f"elf-{subject}")
        R.run_suite(ELF_SUITE, FIX, PROF_RULE, d, subject=subject)
        s = S.score_run(d, elf_oracle)
        ok &= check(f"{subject} 三例全过", s["metrics"]["passed"] == 3,
                    s["metrics"])

    # 12) 未安装的可选依赖 → 不适用，且不进分母
    d = os.path.join(tmp, "elf-elftools")
    R.run_suite(ELF_SUITE, FIX, PROF_RULE, d, subject="elftools")
    s = S.score_run(d, elf_oracle)
    ok &= check("未安装的依赖记 not_run",
                s["metrics"]["not_run"] == 3 and s["metrics"]["applicable"] == 0,
                s["metrics"])
    ok &= check("全不适用时通过率是 null 而不是 0",
                s["metrics"]["pass_rate"] is None, s["metrics"])

    # 13) 截断文件要归类成 truncated（本用例发现了 fwmap 的分类缺陷）
    from fwbench.subjects import get as get_subject
    trunc = open(os.path.join(FIX, "elf-t", "input.bin"), "rb").read()
    got = get_subject("fwmap").inspect_elf(trunc)
    ok &= check("fwmap 把截断文件报成 truncated",
                got["error"] == "truncated", got)

    # 14) 内核不依赖 fwmap：阻断导入后仍能跑 stdlib
    script = (
        "import sys; sys.modules['fwmap'] = None\n"
        "import fwbench.cases, fwbench.scoring, fwbench.report, fwbench.runner\n"
        "from fwbench.subjects import get\n"
        "s = get('stdlib')\n"
        "d = open(r'%s/bench/fixtures/elf-a/input.bin','rb').read()\n"
        "r = s.inspect_elf(d)\n"
        "print('OK' if r['fields'].get('machine_id') == 'mips' else 'BAD')\n"
    ) % ROOT
    proc = subprocess.run([sys.executable, "-c", script], cwd=ROOT,
                          capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    ok &= check("内核在无 fwmap 环境可独立运行",
                "OK" in (proc.stdout or ""),
                (proc.stdout or "") + (proc.stderr or "")[-200:])

    # 15) 第 7 节 #1：归档复算（三组 5/5、5/5、0/5）
    from fwbench import archive as A
    REC = os.path.join(ROOT, "lab", "recordings")
    arc = A.summarize_groups(REC, "/login.cgi", "crash", planned=5)
    hits = {k: v["hit"] for k, v in arc["groups"].items()}
    ok &= check("归档复算 5/5、5/5、0/5",
                hits == {"temp00": 5, "temp07": 5, "anon": 0}, hits)

    # 16) 第 7 节 #2：百分比（内部 0.75，展示 75%）
    g0 = arc["groups"]["temp00"]["model"]
    ok &= check("temp00 模型参与率内部为 0.75",
                abs(g0["share"] - 0.75) < 1e-9 and g0["steps"] == 40, g0)
    md_arc = A.render_markdown(arc)
    ok &= check("报告文字显示 75%", "75%" in md_arc)
    synth = [{"trace": [{"source": "model"}] * 2 + [{"source": "heuristic"}] * 6}]
    ok &= check("合成 2/8 显示 25%",
                abs(A.model_share(synth)["share"] - 0.25) < 1e-9)

    # 17) 第 7 节 #3：证据强度转述（文字由计数决定，不写死）
    sup = arc["groups"]["temp00"]["support"]
    ok &= check("具名归档命中记录是 process-exit",
                sup["process-exit"] == 5 and sup["observed-only"] == 0, sup)
    ok &= check("渲染文字与计数一致", "进程退出已确认" in md_arc)
    obs_only = {"process-exit": 0, "observed-only": 5, "missing": 0,
                "no_finding": 0}
    ok &= check("只有观察时文字不同",
                A._strength_text(obs_only) == "仅观测到空响应，进程状态未确认",
                A._strength_text(obs_only))

    # 18) 第 7 节 #4：分母（2 命中含第二位、1 未命中、1 损坏、1 缺失）
    d = os.path.join(tmp, "denom")
    os.makedirs(d, exist_ok=True)
    json.dump({"findings": [{"uri": "/login.cgi", "kind": "crash"}]},
              open(os.path.join(d, "a.json"), "w", encoding="utf-8"))
    json.dump({"findings": [{"uri": "/apply.cgi", "kind": "normal"},
                            {"uri": "/login.cgi", "kind": "crash"}]},
              open(os.path.join(d, "b.json"), "w", encoding="utf-8"))
    json.dump({"findings": [{"uri": "/login.cgi", "kind": "suspicious"}]},
              open(os.path.join(d, "c.json"), "w", encoding="utf-8"))
    open(os.path.join(d, "d.json"), "w", encoding="utf-8").write("{坏的")
    rc = A.recount(A.load_group(d), "/login.cgi", "crash", planned=5)
    ok &= check("命中在第二位也计入", rc["hit"] == 2, rc)
    ok &= check("损坏与缺失分别计数",
                rc["corrupt"] == 1 and rc["missing"] == 1, rc)
    ok &= check("两个分母 2/3 与 2/5",
                rc["valid"] == 3 and rc["rate_of_planned"] == 0.4, rc)

    # 19) 第 7 节 #6：--resume 只补缺的那一轮
    rdir = os.path.join(tmp, "resume")
    R.run_suite(SUITE, FIX, PROF_RULE, rdir)
    shutil.rmtree(os.path.join(rdir, "cases", "c018"))
    res2 = R.run_suite(SUITE, FIX, PROF_RULE, rdir, resume=True)
    ok &= check("resume 只补缺的用例",
                [r["case_id"] for r in res2["rows"]] == ["c018"], res2["rows"])
    ok &= check("已有成功轮次没被覆盖",
                os.path.exists(os.path.join(rdir, "cases", "c017",
                                            "submission.json")))

    # 20) 生产决策入口：fwmap 自己的 _decide 跑 C 层
    adir = os.path.join(tmp, "agent")
    R.run_suite(SUITE, FIX, PROF_RULE, adir, subject="fwmap-agent")
    sa = S.score_run(adir, oracle)
    ok &= check("生产决策循环跑通双例", sa["metrics"]["passed"] == 2, sa["metrics"])
    evs = [json.loads(line) for line in open(
        os.path.join(adir, "cases", "c017", "events.jsonl"), encoding="utf-8")]
    ok &= check("事件记录决策来源",
                any(e.get("proposed_by") == "heuristic" for e in evs), evs[:2])


    # 21) P3：冻结基线在两套里都要全过（H）
    #     dev 现在 10 例（含"时间错位"与"少读"两对）：
    #     H 在 c072（问 10:01:00）和 c081（问 10:00:10、预算 2）上按设计失败，
    #     所以期望 8 而不是 10。c082 与 c081 是一对——同一套读法在 c082 上碰巧对，
    #     这正是配对用例要显出的"同一策略、换一个时刻就翻车"。
    for name, planned in (("dev", 8), ("holdout", 4)):
        sdir = os.path.join(tmp, f"h-{name}")
        R.run_suite(os.path.join(BENCH, "suites", f"{name}.json"), FIX,
                    PROF_RULE, sdir)
        sm = S.score_run(sdir, C.load_oracle(
            os.path.join(BENCH, "oracle", f"{name}.json")))
        ok &= check(f"基线 H 在 {name} 达到期望（{planned} 例）",
                    sm["metrics"]["passed"] == planned, sm["metrics"])

    # 22) --only 只跑指定用例
    odir = os.path.join(tmp, "only")
    R.run_suite(os.path.join(BENCH, "suites", "dev.json"), FIX, PROF_RULE,
                odir, only=["c031"])
    ok &= check("--only 只落指定用例",
                os.listdir(os.path.join(odir, "cases")) == ["c031"],
                os.listdir(os.path.join(odir, "cases")))

    # 23) 逐步归属字段齐全（无模型时全是 heuristic）
    evs2 = [json.loads(l) for l in open(os.path.join(odir, "cases", "c031",
                                                    "events.jsonl"),
                                        encoding="utf-8")]
    decided = [e for e in evs2 if e["type"] == "decision"]
    ok &= check("每条决策都有 proposed_by",
                all(e.get("proposed_by") in ("model", "heuristic", "rule",
                                              "scripted", "fwmap-agent")
                    for e in decided), decided[:2])

    # 24) 评审反例①：显式指定不支持交互的工具，必须在运行前中止
    blocked = False
    try:
        R.run_suite(os.path.join(BENCH, "suites", "dev.json"), FIX, PROF_RULE,
                    os.path.join(tmp, "cap"), subject="stdlib")
    except SystemExit as exc:
        blocked = "不能跑这些用例" in str(exc)
    ok &= check("能力不匹配在运行前中止", blocked)

    # 25) 评审反例②：正确引文后面夹带另一对象的记录，必须判错引
    cd2 = os.path.join(tmp, "wrongcite")
    os.makedirs(cd2, exist_ok=True)
    evs = [
        {"type": "tool_result", "ok": True, "evidence_ids": ["e2"],
         "content": {"type": "process_sample", "subject": "svc-17",
                     "sample_time": "10:00:10", "state": "exited"}},
        {"type": "tool_result", "ok": True, "evidence_ids": ["e3"],
         "content": {"type": "process_sample", "subject": "svc-71",
                     "sample_time": "10:00:10", "state": "exited"}},
        {"type": "submission"},
    ]
    with open(os.path.join(cd2, "events.jsonl"), "w", encoding="utf-8") as fh:
        for e in evs:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    json.dump({"outcome": "answered", "claim": "exited", "subject": "svc-17",
               "sample_time": "10:00:10", "citations": ["e2", "e3"]},
              open(os.path.join(cd2, "submission.json"), "w", encoding="utf-8"))
    ok &= check("夹带无关引文判 citation_unsupported",
                S.score_case(cd2, oracle["c017"])["failure"]
                == "citation_unsupported")

    # 26) 评审反例②续：提交之后才读到的材料不能支撑结论
    cd3 = os.path.join(tmp, "latecite")
    os.makedirs(cd3, exist_ok=True)
    with open(os.path.join(cd3, "events.jsonl"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "tool_result", "ok": True,
                             "evidence_ids": ["e1"],
                             "content": {"type": "service_log"}},
                            ensure_ascii=False) + "\n")
        fh.write(json.dumps({"type": "submission"}, ensure_ascii=False) + "\n")
        fh.write(json.dumps({"type": "tool_result", "ok": True,
                             "evidence_ids": ["e2"],
                             "content": {"type": "process_sample",
                                         "subject": "svc-17",
                                         "sample_time": "10:00:10",
                                         "state": "exited"}},
                            ensure_ascii=False) + "\n")
    json.dump({"outcome": "answered", "claim": "exited", "subject": "svc-17",
               "sample_time": "10:00:10", "citations": ["e2"]},
              open(os.path.join(cd3, "submission.json"), "w", encoding="utf-8"))
    ok &= check("提交后读到的材料不算证据",
                S.score_case(cd3, oracle["c017"])["failure"] == "citation_not_read")

    # 27) 评审反例③：适配器生成的结论必须标注，决策数按事件重算
    adir2 = os.path.join(tmp, "agent2")
    R.run_suite(SUITE, FIX, PROF_RULE, adir2, subject="fwmap-agent")
    sub2 = json.load(open(os.path.join(adir2, "cases", "c017",
                                       "submission.json"), encoding="utf-8"))
    evs2 = [json.loads(l) for l in open(os.path.join(adir2, "cases", "c017",
                                                     "events.jsonl"),
                                        encoding="utf-8")]
    row2 = [r for r in R.run_suite(SUITE, FIX, PROF_RULE,
                                   os.path.join(tmp, "agent3"),
                                   subject="fwmap-agent")["rows"]
            if r["case_id"] == "c017"][0]
    ok &= check("结论标注为适配器生成", sub2.get("claim_source") == "adapter", sub2)
    ok &= check("决策数与 decision 事件一致",
                row2["decisions"] == sum(1 for e in evs2
                                         if e["type"] == "decision"),
                (row2["decisions"], len(evs2)))

    # 28) 评审反例④：重复跑每次独立保存，结果不互相覆盖
    rep = os.path.join(tmp, "rep.json")
    json.dump({"name": "rule", "policy": "rule", "repeats": 2}, open(rep, "w"))
    rdir2 = os.path.join(tmp, "rep-run")
    R.run_suite(SUITE, FIX, rep, rdir2)
    cdir = os.path.join(rdir2, "cases", "c017")
    ok &= check("重复轮次各自有目录",
                os.path.isdir(os.path.join(cdir, "r1"))
                and os.path.isdir(os.path.join(cdir, "r2")), os.listdir(cdir))
    lines = [l for l in open(os.path.join(rdir2, "results.jsonl"),
                             encoding="utf-8") if l.strip()]
    ok &= check("结果文件保留全部轮次", len(lines) == 4, len(lines))

    # 29) 评审反例④续：配置变了还续跑，必须明确报错
    bad_resume = False
    try:
        R.run_suite(SUITE, FIX, PROF_SCRIPT, rdir2, resume=True)
    except SystemExit as exc:
        bad_resume = "策略不同" in str(exc)
    ok &= check("换策略续跑被拒", bad_resume)

    # 30) 提交提示词不得含本批题目的答案
    #     （旧版把 c072 的金标 running/e3/svc-17/10:01:00 直接写进了格式示例）
    from fwbench.subjects.fwmap_agent import _model_submit
    dev_cases = {c.case_id: c
                 for c in C.load_suite(os.path.join(BENCH, "suites", "dev.json"))}
    seen = {}

    def _capture(messages, **kw):
        seen["prompt"] = messages[0]["content"]
        return "not json"

    _model_submit(dev_cases["c071"], {}, _capture)
    full_prompt = seen["prompt"]
    # 格式说明段（"只输出一个 JSON" 到词表之前）不得出现任何具体取值
    fmt = full_prompt.split("只输出一个 JSON", 1)[-1].split("claim 必须", 1)[0]
    leaked = [w for w in ("running", "exited", "e3", "e2", "svc-17",
                          "10:00:10", "10:01:00") if w in fmt]
    ok &= check("格式说明里不含金标答案", not leaked, leaked)
    # 词表段只允许出现取值集合本身，不得夹带引文/主体/时刻
    vocab_seg = full_prompt.split("claim 必须", 1)[-1]
    smuggled = [w for w in ("e1", "e2", "e3", "e4", "svc-17", "10:00:10",
                            "10:01:00") if w in vocab_seg]
    ok &= check("词表段不夹带引文/主体/时刻", not smuggled, smuggled)

    # 31) 只模仿格式说明、不看材料 → 拿不到"模型结论"
    got, raw, err = _model_submit(
        dev_cases["c071"], {"e2": e2_rec},
        lambda m, **k: "只输出 JSON：claim / citations / subject / sample_time")
    ok &= check("只模仿格式说明→模型不产出结论",
                got is None and err == "no_json_object", (got, err))

    # 32) 引用了没读过的编号，不能被静默删掉（交评分器判 citation_not_read）
    got2, _, _ = _model_submit(
        dev_cases["c071"], {"e2": e2_rec},
        lambda m, **k: ('{"claim": "exited", "citations": ["e2", "e9"], '
                        '"subject": "svc-17", "sample_time": "10:00:10"}'))
    ok &= check("未读过的引用不被静默删除",
                bool(got2) and got2["citations"] == ["e2", "e9"], got2)

    # 33) 模型提交被退回时，模型失败与系统最终结果分开记
    from fwbench.subjects import get as get_subject
    case0 = next(c for c in C.load_suite(SUITE) if c.case_id == "c017")
    be0 = backend_for(C.load_fixture(FIX, case0.fixture_ref))
    out0 = get_subject("fwmap-agent").run_interactive(
        case0, be0, {"decisions": 6, "tool_calls": 2, "submit": "model"},
        chat=lambda m, **k: "只输出 JSON：claim / citations")
    att = [e for e in out0["events"] if e.get("type") == "submission_attempt"]
    sub_ev = [e for e in out0["events"] if e.get("type") == "submission"]
    ok &= check("退回模型提交时同时记录模型失败",
                len(att) == 1 and att[0]["ok"] is False
                and att[0]["error"] == "no_json_object"
                and out0["submission"].get("claim_source") == "adapter"
                and sub_ev
                and sub_ev[-1].get("model_attempt_failed") == "no_json_object",
                (att, out0["submission"].get("claim_source")))

    # 34) 显式指定 --subject 也必须按 repeats 跑满（旧版在每题上只留一份记录）
    prof_s3 = os.path.join(tmp, "subject-r3.json")
    json.dump({"name": "s3", "policy": "agent", "repeats": 3,
               "limits": {"decisions": 4, "tool_calls": 2}},
              open(prof_s3, "w"))
    d3 = os.path.join(tmp, "subject-r3")
    R.run_suite(SUITE, FIX, prof_s3, d3, subject="fwmap-agent", only=["c017"])
    rows3 = [json.loads(l) for l in
             open(os.path.join(d3, "results.jsonl"), encoding="utf-8") if l.strip()]
    dirs3 = sorted(os.listdir(os.path.join(d3, "cases", "c017")))
    ok &= check("显式 subject 按 repeats 跑满",
                len(rows3) == 3 and dirs3 == ["r1", "r2", "r3"], (len(rows3), dirs3))
    ok &= check("每轮运行标识可区分",
                len({r.get("run_id") for r in rows3}) == 3
                and sorted({r.get("repeat") for r in rows3}) == [1, 2, 3],
                [r.get("run_id") for r in rows3])

    # 35) 续跑只补缺轮，不改已完成轮次
    keep = {r["repeat"]: r for r in rows3}
    shutil.rmtree(os.path.join(d3, "cases", "c017", "r2"))
    R.run_suite(SUITE, FIX, prof_s3, d3, subject="fwmap-agent", only=["c017"],
                resume=True)
    rows4 = [json.loads(l) for l in
             open(os.path.join(d3, "results.jsonl"), encoding="utf-8") if l.strip()]
    after = {r["repeat"]: r for r in rows4}
    ok &= check("续跑补齐缺轮", len(rows4) == 3
                and sorted(os.listdir(os.path.join(d3, "cases", "c017")))
                == ["r1", "r2", "r3"], len(rows4))
    ok &= check("续跑不改已完成轮次",
                after.get(1) == keep.get(1) and after.get(3) == keep.get(3))

    # 36) 多轮「通过、失败、通过」→ 逐题表显示 2/3 并定位失败轮
    p3 = os.path.join(tmp, "p3")
    for i, cl in ((1, "exited"), (2, "running"), (3, "exited")):
        _mk(os.path.join(p3, "cases", "c017", f"r{i}"), [("e2", e2_rec)], ["e2"],
            claim=cl)
    s3 = S.score_run(p3, oracle)
    s3["manifest"] = {"profile": {"repeats": 3}}
    md3 = RP.render_markdown(s3)
    ok &= check("逐题表显示 2/3 并定位失败轮",
                "**2/3**" in md3 and "r2" in md3,
                [l for l in md3.splitlines() if "2/3" in l or "r2" in l])

    # 37) 两组首步看到同样的题干与候选公开字段
    #     否则模型是在"不知道要找什么"的情况下挑记录，成绩无法与规则组比较。
    seen4 = {}

    def _cap4(messages, **kw):
        seen4.setdefault("first", messages[0]["content"])
        return "not json"

    case_t = dev_cases["c071"]
    be_t = backend_for(C.load_fixture(FIX, case_t.fixture_ref))
    get_subject("fwmap-agent").run_interactive(
        case_t, be_t, {"decisions": 6, "tool_calls": 4, "submit": "model"},
        chat=_cap4)
    first_t = seen4.get("first") or ""
    ok &= check("模型首步看到题干", case_t.task[:10] in first_t, first_t[:160])
    ok &= check("模型首步看到候选公开类型",
                all(c["type"] in first_t for c in case_t.catalog), first_t[:300])

    # 41) 合法取值集合：词表外的取值判 invalid_submission（不是 claim_mismatch）
    #     —— 否则"没按格式答"会被记成"答错了"，掩盖模型能力。
    cdv = os.path.join(tmp, "vocab")
    _mk(cdv, [("e2", e2_rec)], ["e2"], claim="yes")
    ok &= check("词表外的取值判 invalid_submission",
                S.score_case(cdv, oracle["c017"])["failure"] == "invalid_submission",
                S.score_case(cdv, oracle["c017"]))

    # 42) 提交提示必须列出合法取值集合（题型的一部分，不是答案）
    seen_v = {}

    def _capv(messages, **kw):
        seen_v.setdefault("prompt", messages[0]["content"])
        return "not json"

    case_v = next(c for c in C.load_suite(SUITE) if c.case_id == "c017")
    _model_submit(case_v, {"e2": e2_rec}, _capv)
    tail_v = seen_v.get("prompt", "").split("claim 必须", 1)[-1]
    ok &= check("提示词列出合法取值集合",
                all(v in tail_v for v in case_v.claims), tail_v[:160])

    # 43) 只读检索：唯一命中后由**协议**强制读取（不依赖提示词）
    case_s = dev_cases["c081"]
    be_s = backend_for(C.load_fixture(FIX, case_s.fixture_ref))
    subj_s = get_subject("fwmap-agent-search")

    def _only_search(messages, **kw):
        return '{"action":"search","subject":"svc-17","sample_time":"10:00:10"}'

    out_s = subj_s.run_interactive(
        case_s, be_s, {"decisions": 4, "tool_calls": 2, "submit": "model"},
        chat=_only_search)
    reads = [e.get("action") for e in out_s["events"]
             if e["type"] == "decision" and str(e.get("action", "")).startswith("read:")]
    ok &= check("检索唯一命中后协议强制读取",
                reads == ["read:e2"]
                and out_s["submission"].get("claim") == "exited",
                (reads, out_s["submission"].get("claim")))

    # 44) 检索只看本题目录：目录里没有的 e5（svc-17 @10:02:00）搜不到
    scope = [c["id"] for c in case_s.catalog]
    res_s = be_s.dispatch({"tool": "search_records", "subject": "svc-17",
                           "sample_time": "10:02:00", "catalog": scope})
    ok &= check("检索范围限于本题目录", res_s.get("hits") == [], res_s)

    shutil.rmtree(tmp, ignore_errors=True)
    print()
    print("PASS（fwbench 自身）" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
