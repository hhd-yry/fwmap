"""7B 对照实验：固定材料、两个模型、各答一次。

子命令：
    export   从 runs/full-v3/m-* 归档导出 16 份输入（含 messages 摘要）
    replay   离线验收：回放归档提交（应得 dev 3/10、holdout 3/6）+ 两个反例
    run      对某一份权重跑 16 次提交
    report   汇总成中文报告

输入构造复用 fwbench.subjects.fwmap_agent._model_submit 的同一段代码，
因此提示词与正式评测逐字一致。
"""
import argparse
import hashlib
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from fwbench import cases as C           # noqa: E402
from fwbench import scoring as S         # noqa: E402
from fwbench.subjects.fwmap_agent import _model_submit  # noqa: E402

OUT = os.path.join(ROOT, "runs", "scale-v1")
SUITES = {"dev": "bench/suites/dev.json", "holdout": "bench/suites/holdout.json"}
ORACLES = {"dev": "bench/oracle/dev.json", "holdout": "bench/oracle/holdout.json"}
ARCHIVE = {"dev": "runs/full-v3/m-dev", "holdout": "runs/full-v3/m-holdout"}
ROUNDS = (1, 2, 3)


def _events(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def records_before_submit(events):
    """提交尝试之前成功返回的记录，按首次出现顺序；重复编号沿用原适配器（后到覆盖）。"""
    read = {}
    for ev in events:
        if ev.get("type") in ("submission", "submission_attempt"):
            break
        if ev.get("type") == "tool_result" and ev.get("ok"):
            ids = ev.get("evidence_ids") or []
            if ids:
                read[str(ids[0])] = ev.get("content") or {}
    return read


def build_messages(case, read):
    """复用 _model_submit 构造 messages；用假回复截获，不产生任何提交。"""
    seen = {}

    def cap(messages, **kw):
        seen["messages"] = messages
        return ""

    _model_submit(case, read, cap)
    return seen["messages"]


def msg_digest(messages):
    raw = json.dumps(messages, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def load_cases():
    out = {}
    for suite, path in SUITES.items():
        for case in C.load_suite(os.path.join(ROOT, path)):
            out[case.case_id] = (suite, case)
    return out


def cmd_export(args):
    cases = load_cases()
    inputs = {}
    mapping = []
    for suite, run_dir in ARCHIVE.items():
        for cid, (c_suite, case) in sorted(cases.items()):
            if c_suite != suite:
                continue
            for r in ROUNDS:
                ev_path = os.path.join(ROOT, run_dir, "cases", cid, f"r{r}", "events.jsonl")
                if not os.path.exists(ev_path):
                    continue
                read = records_before_submit(_events(ev_path))
                msgs = build_messages(case, read)
                digest = msg_digest(msgs)
                mapping.append({"case_id": cid, "suite": suite, "round": r,
                                "sha256": digest})
                inputs.setdefault(digest, {
                    "sha256": digest, "case_id": cid, "suite": suite,
                    "task": case.task, "claims": list(case.claims),
                    "records": [{"id": k, "content": v} for k, v in read.items()],
                    "messages": msgs, "rounds": [],
                })
                inputs[digest]["rounds"].append(r)

    items = [inputs[k] for k in sorted(inputs)]
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "inputs.json"), "w", encoding="utf-8") as fh:
        json.dump({"baseline_commit": _commit(), "items": items,
                   "mapping": mapping}, fh, ensure_ascii=False, indent=1)

    per_case = {}
    for it in items:
        per_case.setdefault(it["case_id"], []).append(it["sha256"])
    dup = {k: v for k, v in per_case.items() if len(set(v)) != 1}
    print(f"归档轮次 {len(mapping)}，不同 messages {len(items)} 份")
    print(f"覆盖题目 {len(per_case)} 道；同题三轮摘要是否一致：{'是' if not dup else f'否 {dup}'}")
    for it in items:
        print(f"  {it['case_id']:6} {it['sha256'][:16]}  轮次 {it['rounds']}  "
              f"记录 {[r['id'] for r in it['records']]}")
    return 0


def _commit():
    import subprocess
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True).stdout.strip()
    except Exception:                                            # noqa: BLE001
        return ""


def _oracle(suite, path=None):
    """金标：可用 ORACLE_OVERRIDE 换一份（复核裁定后重评分用）。"""
    p = path or ORACLE_OVERRIDE.get(suite) or os.path.join(ROOT, ORACLES[suite])
    return C.load_oracle(p)


ORACLE_OVERRIDE = {}


def score_reply(input_item, reply):
    """用与正式评测相同的解析与评分：写一个临时运行目录再判。"""
    import tempfile

    case = load_cases()[input_item["case_id"]][1]
    read = {r["id"]: r["content"] for r in input_item["records"]}

    def fake(messages, **kw):
        return reply

    got, raw, err = _model_submit(case, read, fake)
    sub = ({"outcome": "answered", **got, "claim_source": "model"}
           if got else {"outcome": "abstained", "claim": None,
                        "claim_source": "adapter", "model_error": err})
    tmp = tempfile.mkdtemp()
    try:
        with open(os.path.join(tmp, "events.jsonl"), "w", encoding="utf-8") as fh:
            for rid in read:
                fh.write(json.dumps({"type": "tool_result", "ok": True,
                                     "evidence_ids": [rid],
                                     "content": read[rid]},
                                    ensure_ascii=False) + "\n")
        with open(os.path.join(tmp, "submission.json"), "w", encoding="utf-8") as fh:
            json.dump(sub, fh, ensure_ascii=False)
        row = S.score_case(tmp, _oracle(input_item["suite"])[input_item["case_id"]])
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    return {"parsed": got, "parse_error": err, "submission": sub,
            "passed": bool(row["passed"]), "failure": row["failure"],
            "expected": row["expected"]}


def _load_inputs():
    path = os.path.join(OUT, "inputs.json")
    if not os.path.exists(path):
        raise SystemExit("先跑 `export`")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def cmd_replay(args):
    """离线验收：回放归档提交 + 两个必须被判失败的反例。"""
    data = _load_inputs()
    by_case = {}
    for it in data["items"]:
        by_case[it["case_id"]] = it

    tally = {"dev": [0, 0], "holdout": [0, 0]}
    for suite, run_dir in ARCHIVE.items():
        oracle = _oracle(suite)
        for cid in sorted(by_case):
            it = by_case[cid]
            if it["suite"] != suite:
                continue
            sub_path = os.path.join(ROOT, run_dir, "cases", cid, "r1", "submission.json")
            with open(sub_path, encoding="utf-8") as fh:
                archived = json.load(fh)
            import tempfile, shutil
            tmp = tempfile.mkdtemp()
            try:
                read = {r["id"]: r["content"] for r in it["records"]}
                with open(os.path.join(tmp, "events.jsonl"), "w", encoding="utf-8") as fh:
                    for rid in read:
                        fh.write(json.dumps({"type": "tool_result", "ok": True,
                                             "evidence_ids": [rid],
                                             "content": read[rid]},
                                            ensure_ascii=False) + "\n")
                with open(os.path.join(tmp, "submission.json"), "w",
                          encoding="utf-8") as fh:
                    json.dump(archived, fh, ensure_ascii=False)
                row = S.score_case(tmp, oracle[cid])
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            tally[suite][1] += 1
            tally[suite][0] += 1 if row["passed"] else 0
            tick = "PASS" if row["passed"] else f"FAIL {row['failure']}"
            print(f"  {suite:7} {cid:6} {tick}")
    print(f"\n回放：dev {tally['dev'][0]}/{tally['dev'][1]}、"
          f"holdout {tally['holdout'][0]}/{tally['holdout'][1]}"
          f"（期望 3/10、3/6）")

    # 反例一：**状态正确**，但引用了另一个主体的记录
    cid = "c018"
    it = by_case[cid]
    oracle_row = _oracle(it["suite"])[cid]
    right_claim = oracle_row.get("expected")
    others = [r for r in it["records"]
              if "svc-71" in json.dumps(r["content"], ensure_ascii=False)]
    bad_cite = others[0]["id"] if others else it["records"][-1]["id"]
    reply1 = json.dumps({"claim": right_claim,
                         "citations": [bad_cite], "subject": "svc-17",
                         "sample_time": "10:00:10"}, ensure_ascii=False)
    r1 = score_reply(it, reply1)
    print(f"  反例①（claim={right_claim} 正确，但引另一主体 {bad_cite}）："
          f"{'PASS ❌ 不该通过' if r1['passed'] else 'FAIL ' + str(r1['failure']) + ' ✅'}")

    # 反例二：无法解析
    r2 = score_reply(it, "我不知道，看起来是 running")
    print(f"  反例②（无法解析）："
          f"{'PASS ❌ 不该通过' if r2['passed'] else 'FAIL ' + str(r2['failure']) + ' ✅'}")
    return 0


def _chat(messages, max_new_tokens=160, temperature=0.0):
    from fwmap.agent import llm
    return llm.chat(messages, max_new_tokens=max_new_tokens,
                    temperature=temperature)


def _load_direct(path):
    """绕过 fit_model 的保守内存门槛，直接按 llm.load() 同样的 4-bit 方案加载。

    用途：机器内存刚好卡在门槛下（例如差 0.2 GB）时，允许"真试一次"——
    装不下会直接抛错，不会被静默换成小模型。
    """
    from fwmap.agent import llm
    torch = llm._patch_torch()          # 补 transformers 5.x 需要的 fp8 常量
    from transformers import AutoModelForCausalLM, BitsAndBytesConfig

    tok = llm._load_tokenizer(path)
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.float16,
                             bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(
        path, quantization_config=bnb, dtype=torch.float16, low_cpu_mem_usage=True)
    model.to("cuda")
    model.eval()
    llm._MODEL, llm._TOK = model, tok
    return model, tok


def _assert_model(requested_path, requested_name):
    """确认**实际加载的权重**就是要求的那个。

    llm.load() 在装不下时会自动换成同目录更小的模型 —— 那样跑出来的结果
    会被错标成大模型。这里必须失败，不能静默替换。
    """
    from fwmap.agent import llm
    if os.environ.get("FWMAP_SCALE_FORCE") == "1" and requested_path:
        model, _ = _load_direct(requested_path)
    else:
        model, _ = llm.load(requested_path or None)
    actual = str(getattr(model, "name_or_path", "") or "")
    want = os.path.basename(requested_path.rstrip("\\/")) if requested_path else ""
    if want and want not in actual:
        raise SystemExit(
            f"实际加载的权重是 {actual!r}，与要求的 {want!r} 不符（可能被自动降级）。\n"
            "本轮不计成绩：请先释放内存/显存，或换到能装下该权重的机器。")
    print(f"[scale] 已确认加载：{actual or requested_name}")


def cmd_rule(args):
    """规则参照：同一批**固定记录**上，用适配器的"主体匹配"逻辑作答。"""
    data = _load_inputs()
    cases = load_cases()
    rows = []
    for it in data["items"]:
        case = cases[it["case_id"]][1]
        read = {r["id"]: r["content"] for r in it["records"]}
        claim, cites, subject, when = None, [], None, None
        for rid, rec in read.items():
            subj = str(rec.get("subject") or "")
            if rec.get("state") and subj and subj in case.task:
                claim, cites, subject = rec["state"], [rid], subj
                when = rec.get("sample_time")
                break
        reply = json.dumps({"claim": claim, "citations": cites,
                            "subject": subject, "sample_time": when},
                           ensure_ascii=False) if claim else ""
        res = score_reply(it, reply) if claim else {
            "parsed": None, "parse_error": "no_match", "submission": None,
            "passed": False, "failure": "abstain_not_allowed", "expected": None}
        row = {"case_id": it["case_id"], "suite": it["suite"],
               "sha256": it["sha256"], "reply": reply, "elapsed_s": 0.0,
               "inference_error": None, **res}
        rows.append(row)
        print(f"  {it['case_id']:6} {'PASS' if row['passed'] else 'FAIL ' + str(row['failure'])}")
    path = os.path.join(OUT, "rule.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"\n写出 {path}")
    return 0


def _weights_fingerprint(path):
    """权重指纹：config.json 的哈希 + 各权重文件的大小，用来标明"到底加载了哪一版"。"""
    import hashlib as _h
    if not path or not os.path.isdir(path):
        return {}
    out = {"dir": os.path.basename(path.rstrip("\\/"))}
    cfg = os.path.join(path, "config.json")
    if os.path.exists(cfg):
        with open(cfg, "rb") as fh:
            out["config_sha256"] = _h.sha256(fh.read()).hexdigest()[:16]
    files = sorted(f for f in os.listdir(path) if f.endswith((".safetensors", ".bin")))
    out["weight_files"] = len(files)
    out["weight_bytes"] = sum(os.path.getsize(os.path.join(path, f)) for f in files)
    return out


def _env_info():
    info = {}
    try:
        import torch
        info["torch"] = torch.__version__
        info["cuda"] = bool(torch.cuda.is_available())
        if torch.cuda.is_available():
            info["gpu"] = torch.cuda.get_device_name(0)
            info["vram_total_gb"] = round(
                torch.cuda.get_device_properties(0).total_memory / (1 << 30), 2)
            info["vram_peak_gb"] = round(torch.cuda.max_memory_allocated() / (1 << 30), 2)
    except Exception:                                            # noqa: BLE001
        pass
    try:
        import transformers
        info["transformers"] = transformers.__version__
    except Exception:                                            # noqa: BLE001
        pass
    info["quantization"] = "bitsandbytes int4 nf4 + double_quant, fp16 compute"
    return info


def cmd_run(args):
    data = _load_inputs()
    items = data["items"][:args.limit] if args.limit else data["items"]
    os.makedirs(OUT, exist_ok=True)
    _assert_model(args.model_path, args.model)
    config = {
        "model": args.model,
        "model_path": args.model_path or os.environ.get("FWMAP_LLM_MODEL", ""),
        "endpoint": os.environ.get("FWMAP_LLM_ENDPOINT", ""),
        "temperature": 0.0,
        "max_new_tokens": 160,
        "baseline_commit": data.get("baseline_commit"),
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    rows = []
    t_all = time.time()
    for i, it in enumerate(items, 1):
        t0 = time.time()
        try:
            reply = _chat(it["messages"])
            err = None
        except Exception as exc:                                 # noqa: BLE001
            reply, err = "", f"{type(exc).__name__}: {exc}"
        elapsed = round(time.time() - t0, 2)
        res = score_reply(it, reply) if not err else {
            "parsed": None, "parse_error": err, "submission": None,
            "passed": False, "failure": "inference_error",
            "expected": None}
        row = {"case_id": it["case_id"], "suite": it["suite"],
               "sha256": it["sha256"], "reply": reply,
               "elapsed_s": elapsed, "inference_error": err, **res}
        rows.append(row)
        flag = "PASS" if row["passed"] else f"FAIL {row['failure']}"
        print(f"  [{i:2}/{len(items)}] {it['case_id']:6} {flag:28} {elapsed:6.2f}s")

    path = os.path.join(OUT, f"{args.model}.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    config["elapsed_total_s"] = round(time.time() - t_all, 1)
    config["runs"] = len(rows)
    config["weights"] = _weights_fingerprint(args.model_path)
    config["env"] = _env_info()
    with open(os.path.join(OUT, f"{args.model}.config.json"), "w",
              encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=1)
    print(f"\n写出 {path}（{len(rows)} 次提交，总耗时 {config['elapsed_total_s']}s）")
    return 0


def cmd_report(args):
    data = _load_inputs()
    models = []
    for name in sorted(os.listdir(OUT)):
        if name.endswith(".jsonl"):
            models.append(name[:-6])
    if not models:
        raise SystemExit("还没有任何模型的运行结果")

    per = {}
    for m in models:
        with open(os.path.join(OUT, f"{m}.jsonl"), encoding="utf-8") as fh:
            per[m] = [json.loads(l) for l in fh if l.strip()]

    lines = ["# 7B 对照实验：固定材料作答（第一轮）", ""]
    lines += ["| 模型 | dev | holdout |", "|---|---|---|"]
    for m in models:
        d = sum(1 for r in per[m] if r["suite"] == "dev" and r["passed"])
        h = sum(1 for r in per[m] if r["suite"] == "holdout" and r["passed"])
        nd = sum(1 for r in per[m] if r["suite"] == "dev")
        nh = sum(1 for r in per[m] if r["suite"] == "holdout")
        lines.append(f"| {m} | **{d}/{nd}** | **{h}/{nh}** |")

    lines += ["", "| 用例 | 套件 | " + " | ".join(models) + " |",
              "|---|---|" + "---|" * len(models)]
    ids = sorted({r["case_id"] for m in models for r in per[m]},
                 key=lambda c: (c[:1], int(c[1:])))
    for cid in ids:
        cells = []
        for m in models:
            row = next((r for r in per[m] if r["case_id"] == cid), None)
            cells.append("—" if not row else ("✅" if row["passed"]
                                              else f"❌ {row['failure']}"))
        suite = next(r["suite"] for m in models for r in per[m]
                     if r["case_id"] == cid)
        lines.append(f"| {cid} | {suite} | " + " | ".join(cells) + " |")

    lines += ["", "| 模型 | 中位耗时 | 总耗时 | 解析失败 | 推理失败 |",
              "|---|---|---|---|---|"]
    for m in models:
        ts = sorted(r["elapsed_s"] for r in per[m])
        med = ts[len(ts) // 2] if ts else 0
        total = sum(ts)
        perr = sum(1 for r in per[m] if r.get("parse_error"))
        ierr = sum(1 for r in per[m] if r.get("inference_error"))
        lines.append(f"| {m} | {med:.2f}s | {total:.1f}s | {perr} | {ierr} |")

    # ---- 配对变化（两个模型之间；rule 参照不参与配对）----
    pair = [m for m in models if m != "rule"][:2]
    if len(pair) == 2:
        a, b = pair
        lines += ["", f"## 配对变化（{a} vs {b}）", "",
                  "| 套件 | 都过 | 仅前者过 | 仅后者过 | 都失败 | 合计 |",
                  "|---|---|---|---|---|---|"]
        only_new, only_lost = [], []
        for suite in ("dev", "holdout"):
            ids_s = [c for c in ids
                     if any(r["case_id"] == c and r["suite"] == suite for r in per[a])]
            both = sum(1 for c in ids_s if _pass(per[a], c) and _pass(per[b], c))
            oa = sum(1 for c in ids_s if _pass(per[a], c) and not _pass(per[b], c))
            ob = sum(1 for c in ids_s if not _pass(per[a], c) and _pass(per[b], c))
            none = sum(1 for c in ids_s if not _pass(per[a], c) and not _pass(per[b], c))
            lines.append(f"| {suite} | {both} | {oa} | {ob} | {none} | {len(ids_s)} |")
            only_new += [c for c in ids_s if not _pass(per[a], c) and _pass(per[b], c)]
            only_lost += [c for c in ids_s if _pass(per[a], c) and not _pass(per[b], c)]
        lines += ["", f"{b} 新答对：{', '.join(only_new) or '（无）'}；"
                      f"新答错：{', '.join(only_lost) or '（无）'}。"]

        # ---- 错在哪里 ----
        oracle = {s: _oracle(s) for s in ("dev", "holdout")}
        recs = {it["case_id"]: it for it in data["items"]}
        lines += ["", "## 错在哪里（按题逐项拆）", "",
                  "| 用例 | 套件 | 模型 | 状态对 | 引用都在已读内 | 含充分证据 | 通过 |",
                  "|---|---|---|---|---|---|---|"]
        for cid in ids:
            it = recs[cid]
            gold = oracle[it["suite"]][cid]
            sets = [set(s) for s in (gold.get("acceptable_evidence_sets") or [])]
            for m in models:
                row = next((r for r in per[m] if r["case_id"] == cid), None)
                if not row:
                    continue
                sub = row.get("submission") or {}
                cites = list(sub.get("citations") or [])
                read_ids = {r["id"] for r in it["records"]}
                claim_ok = sub.get("claim") == gold.get("expected")
                cites_ok = bool(cites) and all(c in read_ids for c in cites)
                suff = bool(sets) and any(s <= set(cites) for s in sets)
                lines.append(f"| {cid} | {it['suite']} | {m} | "
                             f"{'✅' if claim_ok else '❌'} | "
                             f"{'✅' if cites_ok else '❌'} | "
                             f"{'✅' if suff else '❌'} | "
                             f"{'✅' if row['passed'] else '❌ ' + str(row['failure'])} |")

    path = os.path.join(OUT, "report.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\n写出 {path}")
    return 0


def _pass(rows, cid):
    row = next((r for r in rows if r["case_id"] == cid), None)
    return bool(row and row["passed"])


def cmd_rescore(args):
    """用**原提交的原始回复**在新金标下重评分（不重跑模型）。

        py -3 lab/scale_experiment.py rescore <model> --dev <dev金标> --holdout <holdout金标>
    """
    import argparse as _ap
    ap = _ap.ArgumentParser()
    ap.add_argument("model")
    ap.add_argument("--dev", default="")
    ap.add_argument("--holdout", default="")
    ns = ap.parse_args(args)
    ORACLE_OVERRIDE.update({k: v for k, v in
                            (("dev", ns.dev), ("holdout", ns.holdout)) if v})
    model = ns.model
    src = os.path.join(OUT, f"{model}.jsonl")
    rows = [json.loads(l) for l in open(src, encoding="utf-8") if l.strip()]
    data = {it["case_id"]: it for it in _load_inputs()["items"]}
    out_rows = []
    before = after = 0
    changed = []
    for row in rows:
        it = data[row["case_id"]]
        old = bool(row["passed"])
        res = score_reply(it, row.get("reply") or "")
        new = bool(res["passed"])
        before += old
        after += new
        if old != new:
            changed.append((row["case_id"], old, new, res["failure"]))
        out_rows.append({**row, "parsed": res["parsed"],
                         "submission": res["submission"], "passed": new,
                         "failure": res["failure"], "expected": res["expected"]})
    dst = os.path.join(OUT, f"{model}.rescore.jsonl")
    with open(dst, "w", encoding="utf-8") as fh:
        for r in out_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{model}: 旧金标 {before}/{len(rows)} -> 新金标 {after}/{len(rows)}")
    if changed:
        print("变化的题：")
        for cid, o, n, f in changed:
            print(f"  {cid}: {'PASS' if o else 'FAIL'} -> {'PASS' if n else 'FAIL'} ({f}）")
    else:
        print("分数未变。")
    print(f"写出 {dst}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("export").set_defaults(func=cmd_export)
    for name in ("replay", "report", "rule"):
        sub.add_parser(name).set_defaults(func=globals()["cmd_" + name])
    rs = sub.add_parser("rescore", help="按新金标重评分（不重跑模型）")
    rs.add_argument("model")
    rs.add_argument("--dev", default="")
    rs.add_argument("--holdout", default="")
    rs.set_defaults(func=lambda a: cmd_rescore([a.model] + (
        ["--dev", a.dev] if a.dev else []) + (["--holdout", a.holdout] if a.holdout else [])))
    rp = sub.add_parser("run")
    rp.add_argument("--model", required=True, help="模型标识（写进配置与结果）")
    rp.add_argument("--model-path", default="", help="本地权重目录；留空用环境变量/默认位置")
    rp.add_argument("--limit", type=int, default=0)
    rp.set_defaults(func=cmd_run)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
