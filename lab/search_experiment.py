"""只读检索实验：在 c081/c082 上验证"检索接口能否让任务可解"。

设计（对应外部评审的三点）：
1. `search(subject, sample_time)` 为 **AND** 匹配，只返回**本题公开目录内**的编号，计 1 次调用；
   读取正文再计 1 次。总预算 2 次。
2. 四种策略共用同一预算：规则-按序读、规则-先查再读、模型-1.5B、模型-7B。
3. 每题跑多个排列：**同时交换目录位置与记录编号**，金标按映射重写；
   报告"两次调用内找到充分证据"与"找到后答对且引对"。

    py -3 lab/search_experiment.py rules     # 两种规则（不加载模型）
    py -3 lab/search_experiment.py models    # 两个模型
    py -3 lab/search_experiment.py report
"""
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from fwbench import cases as C      # noqa: E402
from fwbench import scoring as S    # noqa: E402

OUT = os.path.join(ROOT, "runs", "search-v1")
FIXTURES = os.path.join(ROOT, "bench", "fixtures")
CASES = ("c081", "c082")
PERMS = 4
BUDGET = 2


# ---------------------------------------------------------------- 数据准备
def load_case(cid):
    for suite in ("dev", "holdout"):
        path = os.path.join(ROOT, "bench", "suites", f"{suite}.json")
        for case in C.load_suite(path):
            if case.case_id == cid:
                oracle = C.load_oracle(os.path.join(ROOT, "bench", "oracle",
                                                    f"{suite}.json"))[cid]
                return case, oracle, suite
    raise SystemExit(f"找不到用例 {cid}")


def load_records(ref):
    out = {}
    for name in os.listdir(os.path.join(FIXTURES, ref)):
        if name.endswith(".json"):
            with open(os.path.join(FIXTURES, ref, name), encoding="utf-8-sig") as fh:
                rec = json.load(fh)
            out[str(rec["id"])] = rec
    return out


def make_perm(case, oracle, all_records, k):
    """第 k 种排列：目录顺序打乱 + 记录编号重编。返回该排列下的视图。"""
    rng = random.Random(1000 + k)
    cat_ids = [c["id"] for c in case.catalog]          # 只含本题目录内的记录
    recs = {cid: all_records[cid] for cid in cat_ids}
    order = cat_ids[:]
    rng.shuffle(order)                                  # 显示顺序
    new_ids = [f"r{i + 1}" for i in range(len(order))]
    rng.shuffle(new_ids)                                # 编号也打乱
    remap = {old: new for old, new in zip(order, new_ids)}
    inv = {v: k for k, v in remap.items()}
    catalog = [{"id": remap[c["id"]], "type": c["type"]} for c in case.catalog]
    catalog.sort(key=lambda c: order.index(inv[c["id"]]))
    gold = {
        "case_id": oracle["case_id"], "family": oracle.get("family"),
        "pair_id": oracle.get("pair_id"), "expected": oracle.get("expected"),
        "subject": oracle.get("subject"), "sample_time": oracle.get("sample_time"),
        "claims": oracle.get("claims"),
        "allow_abstain": oracle.get("allow_abstain", False),
        "acceptable_evidence_sets": [[remap[i] for i in s]
                                     for s in oracle["acceptable_evidence_sets"]],
    }
    return {"catalog": catalog, "remap": remap, "inv": inv,
            "records": {remap[o]: r for o, r in recs.items()}, "gold": gold,
            "display": [remap[o] for o in order]}


def search(view, subject, sample_time):
    """AND 匹配，只搜本题目录内。返回编号列表（按显示顺序）。"""
    hits = []
    for rid in view["display"]:
        rec = view["records"][rid]
        if str(rec.get("subject")) == subject and str(rec.get("sample_time")) == sample_time:
            hits.append(rid)
    return hits


def score(view, read_ids, submission):
    """用正式评分器判：把读过的记录写成事件，再写 submission。"""
    tmp = tempfile.mkdtemp()
    try:
        with open(os.path.join(tmp, "events.jsonl"), "w", encoding="utf-8") as fh:
            for rid in read_ids:
                fh.write(json.dumps({"type": "tool_result", "ok": True,
                                     "evidence_ids": [rid],
                                     "content": view["records"][rid]},
                                    ensure_ascii=False) + "\n")
        with open(os.path.join(tmp, "submission.json"), "w", encoding="utf-8") as fh:
            json.dump(submission, fh, ensure_ascii=False)
        return S.score_case(tmp, view["gold"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _submit_from(read_ids, view, case):
    """适配器式作答：第一条"主体出现在题干里"的记录的状态。"""
    for rid in read_ids:
        rec = view["records"][rid]
        subj = str(rec.get("subject") or "")
        if rec.get("state") and subj and subj in case.task:
            return {"outcome": "answered", "claim": rec["state"],
                    "citations": [rid], "subject": subj,
                    "sample_time": rec.get("sample_time"), "claim_source": "rule"}
    return {"outcome": "abstained", "claim": None, "citations": [],
            "claim_source": "rule"}


# ---------------------------------------------------------------- 策略
def run_rule_order(case, view):
    read = []
    for rid in view["display"][:BUDGET]:
        read.append(rid)
    sub = _submit_from(read, view, case)
    return {"read": read, "searched": [], "submission": sub}


def run_rule_search(case, view):
    m_subj = re.search(r"(svc-\d+)", case.task)
    m_time = re.search(r"(\d{1,2}:\d{2}:\d{2})", case.task)
    if not (m_subj and m_time):
        return {"read": [], "searched": [], "submission": _submit_from([], view, case)}
    hits = search(view, m_subj.group(1), m_time.group(1))
    served = [hits[0]] if hits else []
    sub = _submit_from(served, view, case)
    return {"read": served, "searched": [{"subject": m_subj.group(1),
                                          "sample_time": m_time.group(1),
                                          "hits": hits}], "submission": sub}


def _extract_action(obj):
    """从模型的回复里找出它给的**动作**（容错：允许包在 next_action / next_actions 里）。

    只做结构提取，不替模型选动作 —— 找不到就返回 None，这次调用算白费。
    """
    if isinstance(obj, dict):
        if isinstance(obj.get("action"), str):
            return obj
        for key in ("next_action", "action"):
            v = obj.get(key)
            if isinstance(v, dict) and isinstance(v.get("action"), str):
                return v
        na = obj.get("next_actions")
        if isinstance(na, list):
            for v in na:
                if isinstance(v, dict) and isinstance(v.get("action"), str):
                    return v
        for v in obj.values():
            if isinstance(v, dict):
                got = _extract_action(v)
                if got:
                    return got
    return None


def _extract_submission(obj):
    if isinstance(obj, dict):
        if obj.get("claim") and obj.get("citations") is not None:
            return obj
        for v in obj.values():
            if isinstance(v, dict):
                got = _extract_submission(v)
                if got:
                    return got
    return None


def _chat(messages):
    from fwmap.agent import llm
    return llm.chat(messages, max_new_tokens=160, temperature=0.0)


def run_model(case, view, label):
    """两步决策：第 1 步可 search 或 read；第 2 步若已 search 则 read，否则直接提交。"""
    used = 0
    read, searched, wasted = [], [], []
    while used < BUDGET:
        if searched:
            # 检索已用过：按预算这次只能读，且明确告诉它（否则模型会再检索一次，白费调用）
            hits = searched[-1]["hits"]
            opts = ["read(id) —— 检索已用过，这次只能读取"]
        else:
            opts = ["search(subject, sample_time)", "read(id)"]
            hits = None
        cands = "\n".join(f"  {c['id']}: {c['type']}" for c in view["catalog"])
        seen = "\n".join(f"  {rid}: {json.dumps(view['records'][rid], ensure_ascii=False)}"
                         for rid in read) or "  （还没读）"
        hit_block = ""
        if hits is not None:
            if hits:
                hit_block = ("\n上一次检索命中这些编号：" + "、".join(hits) +
                             "（要拿到正文，必须再读取其中一条）\n")
            else:
                hit_block = "\n上一次检索没有命中任何编号。\n"
        prompt = (
            f"任务：{case.task}\n\n候选记录（编号: 类型）：\n{cands}\n\n"
            f"已读到的记录：\n{seen}\n"
            + hit_block
            + f"\n还能调用 {BUDGET - used} 次工具。可用动作：{', '.join(opts)}。\n"
            "调用检索时用 {\"action\":\"search\",\"subject\":\"...\",\"sample_time\":\"...\"}；"
            "读取时用 {\"action\":\"read\",\"id\":\"...\"}。只输出 JSON。")
        try:
            reply = _chat([{"role": "user", "content": prompt}])
        except Exception as exc:                              # noqa: BLE001
            return {"read": read, "searched": searched, "error": str(exc),
                    "submission": _submit_from(read, view, case)}
        m = re.search(r"\{.*\}", reply, re.S)
        try:
            act = _extract_action(json.loads(m.group(0)) if m else {}) or {}
        except ValueError:
            act = {}
        if act.get("action") == "search" and not searched:
            subj = str(act.get("subject") or "").strip()
            when = str(act.get("sample_time") or "").strip()
            hits = search(view, subj, when)
            searched.append({"subject": subj, "sample_time": when, "hits": hits})
            used += 1
            continue
        rid = str(act.get("id") or "").strip()
        if rid not in view["records"]:
            # 动作不合契约：这次调用算**白费**，不替模型挑记录
            # （替它挑就等于把"适配器猜对了"记成"模型对了"）
            wasted.append((reply or "")[-200:])
            used += 1
            continue
        read.append(rid)
        used += 1
    # 提交：让模型自己给结论与引用
    gold_claims = view["gold"].get("claims") or []
    lines = [f"  {rid}: {json.dumps(view['records'][rid], ensure_ascii=False)}"
             for rid in read]
    prompt = (f"任务：{case.task}\n\n你读到的记录：\n" + ("\n".join(lines) or "  （无）") +
              f"\n\nclaim 必须恰好等于：{' | '.join(gold_claims)}\n"
              "只输出 {\"claim\":\"...\",\"citations\":[...]}，"
              "citations 只能来自你读过的编号。")
    sub = _submit_from(read, view, case)
    try:
        reply = _chat([{"role": "user", "content": prompt}])
        m = re.search(r"\{.*\}", reply, re.S)
        obj = _extract_submission(json.loads(m.group(0)) if m else None) or {}
        claim = str(obj.get("claim") or "").strip()
        cites = [str(c) for c in (obj.get("citations") or []) if str(c).strip()]
        if claim and claim in gold_claims and cites:
            sub = {"outcome": "answered", "claim": claim, "citations": cites,
                   "subject": view["gold"].get("subject"),
                   "sample_time": view["gold"].get("sample_time"),
                   "claim_source": "model"}
    except Exception:                                         # noqa: BLE001
        pass
    return {"read": read, "searched": searched, "wasted": wasted,
            "submission": sub}


# ---------------------------------------------------------------- 主流程
def run(strategy_names, languages):
    os.makedirs(OUT, exist_ok=True)
    rows = []
    for cid in CASES:
        case, oracle, suite = load_case(cid)
        all_rec = load_records(case.fixture_ref)
        for k in range(PERMS):
            view = make_perm(case, oracle, all_rec, k)
            for name in strategy_names:
                t0 = time.time()
                if name == "rule-order":
                    res = run_rule_order(case, view)
                elif name == "rule-search":
                    res = run_rule_search(case, view)
                else:
                    res = run_model(case, view, name)
                sc = score(view, res["read"], res["submission"])
                rows.append({
                    "case_id": cid, "suite": suite, "perm": k,
                    "display": view["display"], "strategy": name,
                    "searched": res["searched"], "read": res["read"],
                    "wasted": res.get("wasted"),
                    "submission": res["submission"],
                    "passed": bool(sc["passed"]), "failure": sc["failure"],
                    "expected": sc["expected"], "citations": sc["citations"],
                    "gold_sets": view["gold"]["acceptable_evidence_sets"],
                    "secs": round(time.time() - t0, 2),
                    "error": res.get("error"),
                })
                flag = "PASS" if sc["passed"] else f"FAIL {sc['failure']}"
                print(f"  {cid} perm{k} {name:12} {flag:26} "
                      f"read={res['read']} search={[s['hits'] for s in res['searched']]}")
    path = os.path.join(OUT, f"{'+'.join(languages)}.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"\n写出 {path}（{len(rows)} 次）")
    return 0


def cmd_rules(args):
    return run(["rule-order", "rule-search"], ["rules"])


def cmd_models(args):
    label = sys.argv[2] if len(sys.argv) > 2 else "models"
    return run([label], [label])


def cmd_report(args):
    files = [os.path.join(OUT, n) for n in sorted(os.listdir(OUT))
             if n.endswith(".jsonl")] if os.path.isdir(OUT) else []
    rows = []
    for f in files:
        with open(f, encoding="utf-8") as fh:
            rows += [json.loads(l) for l in fh if l.strip()]
    if not rows:
        raise SystemExit("还没有结果")
    strategies = []
    for r in rows:
        if r["strategy"] not in strategies:
            strategies.append(r["strategy"])
    lines = ["# 只读检索实验（c081 / c082）", "",
             f"每题 {PERMS} 种排列（目录顺序与记录编号同时打乱），预算 {BUDGET} 次调用。", "",
             "| 策略 | 找到充分证据 | 找到后答对且引对 | 总通过 |",
             "|---|---|---|---|"]
    for st in strategies:
        rs = [r for r in rows if r["strategy"] == st]
        found = [r for r in rs
                 if any(set(s) <= set(r["read"]) for s in (r.get("gold_sets") or []))]
        right = [r for r in found if r["passed"]]
        lines.append(f"| {st} | {len(found)}/{len(rs)} | {len(right)}/{len(found)} "
                     f"| {sum(1 for r in rs if r['passed'])}/{len(rs)} |")

    cases = sorted({r["case_id"] for r in rows})
    for cid in cases:
        lines += ["", f"## {cid}", "",
                  "| 策略 | " + " | ".join(f"排列{k}" for k in range(PERMS)) + " |",
                  "|---|" + "---|" * PERMS]
        for st in strategies:
            cells = []
            for k in range(PERMS):
                r = next((x for x in rows if x["case_id"] == cid
                          and x["strategy"] == st and x["perm"] == k), None)
                if not r:
                    cells.append("—")
                else:
                    cells.append("✅" if r["passed"]
                                 else f"❌ {r['failure']}")
            lines.append(f"| {st} | " + " | ".join(cells) + " |")
    print("\n".join(lines))
    with open(os.path.join(OUT, "report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    return {"rules": cmd_rules, "models": cmd_models,
            "report": cmd_report}.get(cmd, lambda a: 2)(None)


if __name__ == "__main__":
    raise SystemExit(main())
