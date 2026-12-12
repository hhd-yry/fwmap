"""R12 运行器：A 普通选读、B 清单辅助、C 复用 B 并至多修订一次。

固定 R9 权重；不训练、不改产品默认。模型只在缺少批次时加载；STOP 在批次
边界暂停；已完成批次不得覆盖。C 不产生新的首答，读取覆盖必须与 B 完全一致。
"""
from pathlib import Path
import argparse
import hashlib
import json
import time
from collections import Counter

from . import r12_data as data
from . import r12_reader as reader
from . import r12_review as review
from .r7_data import BASE, digest, load, prompts, save

ROOT = data.ROOT
WIDTH = 4


def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True)
                          .encode("utf8")).hexdigest()


def _scripts():
    names = ["r12_data.py", "r12_reader.py", "r12_review.py", "r12.py",
             "r12_score.py", "r12_report.py", "r12_template.html", "r12.ps1",
             "r7_eval.py", "run.py", "cases.py", "prompts.py", "score.py",
             "backends/qwen.py"]
    here = Path(__file__).parent
    scripts = {name: digest(here / name) for name in names}
    verify_path = here.parents[1] / "experiments/archive-review/r12/verify.py"
    scripts["experiments/archive-review/r12/verify.py"] = digest(verify_path)
    return scripts


def _git_state():
    import subprocess
    repo = Path(__file__).resolve().parents[2]
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True,
                          text=True, check=False).stdout.strip()
    status = subprocess.run(["git", "status", "--porcelain"], cwd=repo,
                            capture_output=True, text=True, check=False).stdout
    return dict(head=head, dirty_sha256=hashlib.sha256(status.encode()).hexdigest(),
                dirty_lines=len([x for x in status.splitlines() if x.strip()]))


def _prompt_hashes(protocol):
    demo = dict(question="核对 AA000 的 X1 批次材料是否归档，并给出总判断。",
                choices=["三项齐全", "存在缺项", "证据不足"],
                catalog=[dict(id="e1", role="材料", subject="AA000", batch="X1")])
    base = reader.base_user(demo)
    b = base + "\n" + reader.checklist_text(
        reader.plan(demo["question"], demo["catalog"]))
    return dict(A=hashlib.sha256(base.encode()).hexdigest(),
                B=hashlib.sha256(b.encode()).hexdigest(),
                revision=hashlib.sha256(review.REVISION_SYSTEM.encode()).hexdigest(),
                system=hashlib.sha256(protocol["system"].encode()).hexdigest())


def snapshot():
    cfg = data.load_config()
    data.check_baseline(cfg)
    protocol = prompts.get_protocol()
    prompts.assert_frozen(protocol)
    if not (ROOT / "cases_public.json").is_file():
        raise FileNotFoundError("先运行 prepare 生成题面/正文/答案")
    base = load(Path(cfg["r10_root"]) / "base-sha.json")
    if len(base) != 4:
        raise ValueError("基座分片清单缺失")
    files = ["cases_public.json", "bodies.json", "keys.json", "meta.json",
             "order.json", "review-guide.md", "r12_config.json",
             "template-dedup.json"]
    hashes = {name: digest(ROOT / name) for name in files}
    manifest = dict(
        experiment="R12", round="R12",
        model_sha=cfg["r9_adapter_sha256"],
        config_sha=cfg["r9_adapter_config_sha256"],
        r11_manifest_sha256=cfg["r11_manifest_sha256"],
        r11_decisions_sha256=cfg["r11_decisions_sha256"],
        condition=dict(name="R9", kind="qwen", base=str(BASE),
                       adapter=str(data.R9), use_adapter=True),
        protocol=prompts.protocol_summary(protocol),
        prompt_templates=_prompt_hashes(protocol),
        models={"qwen": {"weights_sha256": base}},
        inputs=hashes, scripts=_scripts(), git=_git_state(),
        seeds=cfg["seeds"], counts=dict(cases=48, answerable=36, missing=6,
                                        conflict=6, pairs=24),
        experiment_params=cfg["experiment"], max_reads=3, batch_size=WIDTH,
        max_new_tokens=160, max_revision_requests=48,
        note="A/B 共用公共题面、目录、选项与读取预算；B 额外获得清单与缺口提示；"
             "C 复用 B 的首答与可见集合，至多一次修订。")
    return manifest, protocol


def check():
    public, bodies, keys, meta, pairs = data.build()
    counts = data.audit(public, bodies, keys, meta, pairs)
    print("R12 data", counts, flush=True)
    manifest, _ = snapshot()
    print("R12 plan", fingerprint(manifest), flush=True)
    return manifest


def freeze():
    manifest, _ = snapshot()
    path = ROOT / "manifest.json"
    if path.exists():
        if load(path) != manifest:
            raise ValueError("冻结清单与当前输入/脚本不一致，拒绝覆盖")
        print("R12 already frozen", fingerprint(manifest))
        return manifest
    save(path, manifest)
    print("R12 frozen", fingerprint(manifest), flush=True)
    return manifest


def _cached(path, tag, keys):
    if not path.exists():
        return None
    value = load(path)
    if (value.get("snapshot") != tag or value.get("keys") != keys
            or len(value.get("values") or {}) != len(keys)
            or fingerprint(value["values"]) != value.get("sha256")):
        raise ValueError(f"批次不完整或与本次实验不符，保留现场：{path}")
    return value["values"]


def _batch(path, tag, keys, produce, stop_ok=True):
    saved = _cached(path, tag, keys)
    if saved is not None:
        return saved
    if stop_ok and (ROOT / "STOP").exists():
        raise SystemExit("已暂停：移走 STOP 后重新执行 run 继续")
    values = produce()
    if set(values) != set(keys):
        raise ValueError("返回批次与请求题号不一致")
    save(path, dict(snapshot=tag, keys=keys, sha256=fingerprint(values),
                    values=values))
    return values


def _summary(run):
    return dict(answer=run.get("final") or {},
                reads=list(run.get("reads") or []),
                visible=list(run.get("visible") or []),
                termination=run.get("termination"),
                strict_json_ok=bool(run.get("strict_json_ok")),
                checklist_text=run.get("checklist_text"),
                prompt_sha256=run.get("prompt_sha256"),
                read_attempts=run.get("read_attempts"),
                total_new_tokens=run.get("total_new_tokens"),
                total_latency_s=run.get("total_latency_s"),
                peak_gib=(run.get("vram") or {}).get("torch_max_allocated_gb"),
                events=[dict(step=e.get("step"), kind=e.get("kind"),
                             requested=e.get("requested"),
                             outcome=e.get("outcome"),
                             remaining=e.get("remaining"),
                             satisfied_roles=e.get("satisfied_roles"),
                             missing_roles=e.get("missing_roles"),
                             excluded_ids=e.get("excluded_ids"),
                             conflicts=e.get("conflicts"),
                             prompt_sha256=e.get("prompt_sha256"),
                             new_tokens=e.get("new_tokens"))
                        for e in run.get("events") or []])


def run(rebuild=False):
    cfg = data.load_config()
    public, bodies, keys, meta, pairs = data.build()
    data.audit(public, bodies, keys, meta, pairs)
    manifest, protocol = snapshot()
    path = ROOT / "manifest.json"
    if not path.exists():
        raise FileNotFoundError("先运行 freeze 冻结清单")
    if load(path) != manifest:
        raise ValueError("权重、题面或脚本变化，拒绝混用旧结果")
    tag = fingerprint(manifest)
    order = load(ROOT / "order.json")
    cases = {c["case_id"]: c for c in public}
    if len(order) != 48 or set(order) != set(cases):
        raise ValueError("题目顺序与题面不一致")
    backend = None
    condition = manifest["condition"]

    def model():
        nonlocal backend
        if rebuild:
            raise ValueError("缺少运行批次，离线重建不会调用模型")
        if backend is None:
            from .backends.qwen import QwenBackend
            backend = QwenBackend(condition, manifest, seed=cfg["seeds"]["model"])
            identity = backend.load()
            if identity["adapter_weight_sha256"] != cfg["r9_adapter_sha256"]:
                raise ValueError("实测适配器摘要不符")
            print("R9 loaded", cfg["r9_adapter_sha256"], flush=True)
        return backend

    def run_group(batch, variant):
        b = model()
        if (ROOT / "STOP").exists():
            raise SystemExit("已暂停：移走 STOP 后重新执行 run 继续")
        started = time.time()
        values = reader.run_batch(b, batch, bodies, variant, protocol,
                                  condition, manifest, cfg["seeds"]["model"], WIDTH)
        elapsed = round(time.time() - started, 3)
        out = {}
        for case, value in zip(batch, values):
            value["batch_s"] = elapsed
            value["variant"] = variant
            out[case["case_id"]] = value
        return out

    batches = [order[i:i + WIDTH] for i in range(0, len(order), WIDTH)]
    for i, ids in enumerate(batches):
        variants = ["A", "B"] if i % 2 == 0 else ["B", "A"]
        for variant in variants:
            batch = [cases[cid] for cid in ids]
            keys_ = [c["case_id"] for c in batch]
            values = _batch(ROOT / "initial" / variant / f"{i:02d}.json", tag,
                            keys_, lambda: run_group(batch, variant))
            print("initial", variant, i, len(values), "/", len(ids), flush=True)
    # C：复用 B 的首答和可见集合；只对可修订题请求一次修订。
    def b_runs(cid):
        return load(ROOT / "initial" / "B" / f"{order.index(cid) // WIDTH:02d}.json")["values"][cid]

    decisions = {}
    pending = []
    for cid in order:
        run_b = b_runs(cid)
        packet = review.packet(cases[cid], run_b, bodies[cid])
        before = review.inspect(packet, run_b.get("final") or None)
        if before["repairable"]:
            pending.append((cid, packet, run_b, before))
        else:
            state = before["status"] if before["status"] in ("clear",
                                                             "insufficient_supported") \
                else "blocked"
            decisions[cid] = dict(state=state, before=before, final=run_b.get("final"),
                                  proposed=None, after=None)
    for i in range(0, len(pending), WIDTH):
        chunk = pending[i:i + WIDTH]
        messages = [review.feedback(p, run.get("final"), before)
                    for _, p, run, before in chunk]
        keys_ = [f"{cid}/{hashlib.sha256(json.dumps(m, ensure_ascii=False).encode()).hexdigest()}"
                 for (cid, _, _, _), m in zip(chunk, messages)]

        def revise():
            if (ROOT / "STOP").exists():
                raise SystemExit("已暂停：移走 STOP 后重新执行 run 继续")
            b = model()
            started = time.time()
            outputs = reader.generate_batch(b, [(m, None) for m in messages])
            elapsed = round(time.time() - started, 3)
            return {key: dict(out, batch_s=elapsed,
                              peak_gib=b.vram_peak().get("torch_max_allocated_gb"))
                    for key, out in zip(keys_, outputs)}
        values = _batch(ROOT / "revisions" / f"{i:02d}.json", tag, keys_, revise)
        for (cid, packet, run_b, before), key in zip(chunk, keys_):
            reply = values[key]
            decision = review.decide(packet, run_b.get("final"), reply.get("raw"))
            decision["revision"] = dict(reply, prompt_sha256=key.split("/")[-1])
            decisions[cid] = decision
        print("revisions", i + len(chunk), "/", len(pending), flush=True)
    if backend is not None:
        backend.close()
        backend = None

    rows = []
    for cid in order:
        case = cases[cid]
        run_a = load(ROOT / "initial" / "A" / f"{order.index(cid) // WIDTH:02d}.json")["values"][cid]
        run_b = b_runs(cid)
        decision = decisions[cid]
        rows.append(dict(
            case_id=cid, group_id=case["group_id"], category=case["category"],
            answerability=keys[cid]["answerability"],
            pair_kind=keys[cid]["pair_kind"], template_id=keys[cid]["template_id"],
            A=_summary(run_a), B=_summary(run_b),
            C=dict(state=decision["state"],
                   first=decision.get("before"),
                   final=decision.get("final"),
                   after=decision.get("after"),
                   proposed=decision.get("proposed"),
                   revision=decision.get("revision"),
                   source="B", reads=list(run_b.get("reads") or []),
                   visible=list(run_b.get("visible") or []),
                   checklist_text=run_b.get("checklist_text"),
                   prompt_sha256=run_b.get("prompt_sha256"))))
    result = dict(schema=1, adapter=cfg["r9_adapter_sha256"], snapshot=tag,
                  manifest=manifest, rows=rows,
                  counts=dict(initial_sessions=96, rows=len(rows),
                              revisions=sum(1 for r in rows
                                            if r["C"].get("revision"))))
    save(ROOT / "results.json", result)
    print("rows", len(rows), dict(Counter(r["C"]["state"] for r in rows)), flush=True)
    return result


def revise():
    """修复触发规则后，只重放 C 修订阶段（不新增 A/B 初始会话）。

    首轮结果保留为 results-original.json；本函数复用 B 首答与已有修订输出，
    只对新增可修订题调用一次模型。该阶段在报告中标记为开发诊断回放。
    """
    cfg = data.load_config()
    public, bodies, keys, meta, pairs = data.build()
    data.audit(public, bodies, keys, meta, pairs)
    manifest = load(ROOT / "manifest.json")
    original = load(ROOT / "results.json")
    save(ROOT / "results-original.json", original)
    order = load(ROOT / "order.json")
    cases = {c["case_id"]: c for c in public}
    width = WIDTH

    def b_run(cid):
        batch = order.index(cid) // width
        return load(ROOT / "initial/B" / f"{batch:02d}.json")["values"][cid]

    # 已有修订输出按提示摘要复用。
    existing = {}
    for row in original["rows"]:
        rev = row["C"].get("revision")
        if rev and rev.get("prompt_sha256"):
            existing[rev["prompt_sha256"]] = rev

    decisions, pending = {}, []
    for cid in order:
        run_b = b_run(cid)
        packet = review.packet(cases[cid], run_b, bodies[cid])
        before = review.inspect(packet, run_b.get("final") or None)
        if before["repairable"]:
            messages = review.feedback(packet, run_b.get("final"), before)
            key = hashlib.sha256(json.dumps(messages, ensure_ascii=False)
                                 .encode()).hexdigest()
            pending.append(dict(cid=cid, packet=packet, run=run_b, before=before,
                                messages=messages, key=key))
        else:
            state = before["status"] if before["status"] in (
                "clear", "insufficient_supported") else "blocked"
            decisions[cid] = dict(state=state, before=before,
                                  final=run_b.get("final"), proposed=None,
                                  after=None)
    need = [item for item in pending if item["key"] not in existing]
    backend = None
    if need:
        from .backends.qwen import QwenBackend
        backend = QwenBackend(manifest["condition"], manifest,
                              seed=cfg["seeds"]["model"])
        identity = backend.load()
        if identity["adapter_weight_sha256"] != cfg["r9_adapter_sha256"]:
            raise ValueError("实测适配器摘要不符")
        print("R9 loaded for revision replay", flush=True)
        for i in range(0, len(need), width):
            chunk = need[i:i + width]
            if (ROOT / "STOP").exists():
                raise SystemExit("已暂停：移走 STOP 后重新执行 revise 继续")
            started = time.time()
            outputs = reader.generate_batch(backend,
                                            [(x["messages"], None) for x in chunk])
            elapsed = round(time.time() - started, 3)
            for item, out in zip(chunk, outputs):
                existing[item["key"]] = dict(out, batch_s=elapsed,
                                             peak_gib=backend.vram_peak()
                                             .get("torch_max_allocated_gb"))
            print("revision replay", i + len(chunk), "/", len(need), flush=True)
    if backend is not None:
        backend.close()

    for item in pending:
        reply = existing[item["key"]]
        decision = review.decide(item["packet"], item["run"].get("final"),
                                 reply.get("raw"))
        decision["revision"] = dict(reply, prompt_sha256=item["key"])
        decisions[item["cid"]] = decision
    rows = []
    for row in original["rows"]:
        cid = row["case_id"]
        decision = decisions[cid]
        new_row = dict(row)
        new_row["C"] = dict(state=decision["state"],
                            first=decision.get("before"),
                            final=decision.get("final"),
                            after=decision.get("after"),
                            proposed=decision.get("proposed"),
                            revision=decision.get("revision"),
                            source="B", reads=list(row["B"].get("reads") or []),
                            visible=list(row["B"].get("visible") or []),
                            checklist_text=row["B"].get("checklist_text"),
                            prompt_sha256=row["B"].get("prompt_sha256"))
        rows.append(new_row)
    result = dict(original, rows=rows,
                  counts=dict(initial_sessions=96, rows=len(rows),
                              revisions=sum(1 for r in rows
                                            if r["C"].get("revision"))),
                  revision_replay=dict(old_states=dict(
                      Counter(r["C"]["state"] for r in original["rows"])),
                      new_states=dict(Counter(r["C"]["state"] for r in rows)),
                      reused=len(pending) - len(need), new=len(need),
                      note="触发规则修复后仅重放 C 阶段；A/B 首答与初始会话未变。"))
    save(ROOT / "results.json", result)
    print("revise done", result["revision_replay"], flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "check", "freeze", "run",
                                           "rebuild", "revise", "blind",
                                           "publish", "view"])
    action = parser.parse_args().action
    if action == "prepare":
        data.prepare()
        return
    if action == "check":
        check()
        return
    if action == "freeze":
        freeze()
        return
    if action in ("run", "rebuild"):
        run(action == "rebuild")
        return
    if action == "revise":
        revise()
        return
    if action == "blind":
        from .r12_score import blind
        blind(ROOT)
        return
    if action == "publish":
        from .r12_report import publish
        publish(ROOT)
        return
    raise SystemExit("view 由 r12.ps1 处理")


if __name__ == "__main__":
    main()

