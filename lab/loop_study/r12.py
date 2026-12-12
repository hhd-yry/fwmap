"""R12 运行器：A 普通选读、B 清单辅助、C 复用 B 并至多修订一次。

固定 R9 权重；不训练、不改产品默认。模型只在缺少批次时加载；STOP 在批次
边界暂停；已完成批次不得覆盖。

R12 修复版（2026-12-12 独立验收后）的写入规则：
- 主运行 `results.json` 只写一次，已存在则拒绝覆盖；
- 首次主运行同时留下只写一次的 `results-original.json` 与批次摘要
  `batch-index.json`；
- 修复后重放只能写到独立目录（`replay` 动作），记录父清单、父批次摘要、
  代码摘要和回放 ID；同一目录重复执行必须复用已有批次或明确拒绝；
- 每批原子写入，暂停后只补缺失批次；重复提示键不得再次调用模型；
- 不加载模型的只读历史重建由 `experiments/archive-review/r12/rebuild.py`
  使用归档原版/回放版代码完成。
"""
from pathlib import Path
import argparse
import hashlib
import json
import platform
import shutil
import time
from collections import Counter

from . import r12_data as data
from . import r12_reader as reader
from . import r12_review as review
from .r7_data import BASE, digest, load, prompts, save

ROOT = data.ROOT
WIDTH = 4
TOKENIZER_FILES = ("tokenizer.json", "tokenizer_config.json",
                   "special_tokens_map.json", "vocab.json", "merges.txt",
                   "chat_template.jinja", "chat_template.json",
                   "generation_config.json")
RUNTIME_PACKAGES = ("torch", "transformers", "peft", "bitsandbytes",
                    "accelerate", "safetensors", "tokenizers",
                    "huggingface_hub", "numpy")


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


def _tokenizer():
    files = {name: digest(BASE / name) for name in TOKENIZER_FILES
             if (BASE / name).is_file()}
    return dict(files=files, note="分词器与 chat template 的当前文件摘要；"
                                 "历史运行时状态以本清单补记为可追溯证据。")


def _runtime():
    out = {"python": platform.python_version()}
    try:
        from importlib import metadata
    except ImportError:                                        # pragma: no cover
        metadata = None
    for name in RUNTIME_PACKAGES:
        try:
            out[name] = metadata.version(name) if metadata else None
        except Exception:                                      # noqa: BLE001
            out[name] = None
    return out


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
        tokenizer=_tokenizer(), runtime=_runtime(),
        digest_algorithms=dict(sorted_json="sha256(json.dumps(obj, "
                                            "ensure_ascii=False, sort_keys=True))",
                                raw_bytes="sha256(file bytes)"),
        inputs=hashes, scripts=_scripts(), git=_git_state(),
        seeds=cfg["seeds"], counts=dict(cases=48, answerable=36, missing=6,
                                        conflict=6, pairs=24),
        experiment_params=cfg["experiment"], max_reads=3, batch_size=WIDTH,
        max_new_tokens=160, max_revision_requests=48,
        structured_flags=dict(cases=12, note="缺失/冲突题正文带结构化标记；"
                                            "纯文本识别能力另测。"),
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


def _batch(path, tag, keys, produce, stop_ok=True, meta=None):
    saved = _cached(path, tag, keys)
    if saved is not None:
        return saved
    if stop_ok and (ROOT / "STOP").exists():
        raise SystemExit("已暂停：移走 STOP 后重新执行 run 继续")
    values = produce()
    if set(values) != set(keys):
        raise ValueError("返回批次与请求题号不一致")
    payload = dict(snapshot=tag, keys=keys, sha256=fingerprint(values),
                   values=values)
    if meta:
        payload.update(meta)
    save(path, payload)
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
                             read_attempts=e.get("read_attempts"),
                             satisfied_roles=e.get("satisfied_roles"),
                             missing_roles=e.get("missing_roles"),
                             excluded_ids=e.get("excluded_ids"),
                             conflicts=e.get("conflicts"),
                             prompt_sha256=e.get("prompt_sha256"),
                             new_tokens=e.get("new_tokens"))
                        for e in run.get("events") or []])


def batch_index(root=ROOT):
    """冻结批次摘要：回放/重建据此判断父批次是否被改动。"""
    out = dict(initial={}, revisions={})
    for variant in ("A", "B"):
        for path in sorted((root / "initial" / variant).glob("*.json")):
            value = load(path)
            out["initial"][f"{variant}/{path.name}"] = dict(
                keys=value.get("keys"), sha256=digest(path))
    for path in sorted((root / "revisions").glob("*.json")):
        value = load(path)
        batch_s = sorted({float(v.get("batch_s"))
                          for v in (value.get("values") or {}).values()
                          if v.get("batch_s") is not None})
        out["revisions"][path.name] = dict(
            keys=value.get("keys"), sha256=digest(path),
            batch_s=batch_s[0] if len(batch_s) == 1 else batch_s)
    return out


def run():
    cfg = data.load_config()
    if (ROOT / "results.json").exists():
        raise FileExistsError(
            "主结果已存在，禁止覆盖；修复后重放请用 replay 并指定独立输出目录")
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
        if backend is None:
            from .backends.qwen import QwenBackend
            backend = QwenBackend(condition, manifest, seed=cfg["seeds"]["model"])
            identity = backend.load()
            if identity["adapter_weight_sha256"] != cfg["r9_adapter_sha256"]:
                raise ValueError("实测适配器摘要不符")
            print("R9 loaded", cfg["r9_adapter_sha256"], flush=True)
        return backend

    def run_group(batch, variant, batch_id):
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
            value["batch_id"] = batch_id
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
                            keys_, lambda: run_group(batch, variant, f"{variant}-{i:02d}"))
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
            return {key: dict(out, batch_s=elapsed, batch_id=f"revision-{i // WIDTH:02d}",
                              peak_gib=b.vram_peak().get("torch_max_allocated_gb"))
                    for key, out in zip(keys_, outputs)}
        values = _batch(ROOT / "revisions" / f"{i // WIDTH:02d}.json", tag, keys_, revise)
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
    original = ROOT / "results-original.json"
    if original.exists():
        if load(original) != result:
            raise ValueError("首次主结果与本次结果不同，拒绝覆盖原件")
    else:
        save(original, result)
    save(ROOT / "batch-index.json", batch_index(ROOT))
    print("rows", len(rows), dict(Counter(r["C"]["state"] for r in rows)), flush=True)
    return result


def _revision_outputs(*roots):
    """收集已有修订输出：批次文件按提示键去重，结果行作为补充。"""
    existing = {}
    for root in roots:
        for path in sorted((root / "revisions").glob("*.json")):
            value = load(path)
            for key, reply in (value.get("values") or {}).items():
                existing.setdefault(key, reply)
    return existing


def replay(out, resume=False, rebuild=False, generator=None):
    """修复后 C 阶段回放：只写独立目录，记录父清单/批次摘要，可断点续跑。

    generator 仅用于 CPU 验收：传入 chunk 列表并返回与 chunk 等长的输出列表，
    测试可在不加载模型的情况下验证双次回放、半批中断与复用逻辑。
    """
    out = Path(out).resolve()
    if out == ROOT.resolve():
        raise ValueError("回放不得写入主实验目录；请指定独立输出目录")
    frozen = data.load_frozen(ROOT)
    public, bodies, keys, order = (frozen["public"], frozen["bodies"],
                                   frozen["keys"], frozen["order"])
    cases = frozen["cases"]
    parent_manifest_path = ROOT / "manifest.json"
    parent_manifest = load(parent_manifest_path)
    parent_batch = batch_index(ROOT)
    parent_manifest_sha = dict(
        sorted_json=fingerprint(parent_manifest),
        raw_bytes=digest(parent_manifest_path))
    parent_batch_sha = fingerprint(parent_batch)
    out.mkdir(parents=True, exist_ok=True)
    meta_path = out / "replay.json"
    if meta_path.exists():
        meta = load(meta_path)
        if meta.get("parent_manifest") != parent_manifest_sha \
                or meta.get("parent_batch_index_sha256") != parent_batch_sha:
            raise ValueError("回放目录的父清单/父批次与当前主实验不一致，拒绝混用")
    else:
        meta = dict(replay_id=out.name, created_at=time.strftime(
            "%Y-%m-%dT%H:%M:%S%z", time.localtime()),
            parent_manifest=parent_manifest_sha,
            parent_batch_index_sha256=parent_batch_sha,
            scripts=_scripts(), model_calls=0, reused=0, generated=0)
        save(meta_path, meta)
    result_path = out / "results.json"
    if result_path.exists():
        if not resume:
            raise FileExistsError("回放结果已存在；续跑请加 --resume，"
                                  "覆盖请换新目录")
        return load(result_path)

    def b_run(cid):
        batch = order.index(cid) // WIDTH
        return load(ROOT / "initial/B" / f"{batch:02d}.json")["values"][cid]

    existing = _revision_outputs(ROOT, out)
    for row in (load(ROOT / "results.json").get("rows") or []):
        rev = row["C"].get("revision")
        if rev and rev.get("prompt_sha256"):
            existing.setdefault(rev["prompt_sha256"], rev)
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
    if need and rebuild and generator is None:
        raise ValueError("离线重建缺少修订批次，不能调用模型；请先补齐批次")
    if need and generator is None:
        from .backends.qwen import QwenBackend
        backend = QwenBackend(parent_manifest["condition"], parent_manifest,
                              seed=data.load_config()["seeds"]["model"])
        identity = backend.load()
        if identity["adapter_weight_sha256"] != data.load_config()["r9_adapter_sha256"]:
            raise ValueError("实测适配器摘要不符")
        print("R9 loaded for replay", flush=True)
    if need:
        tag = parent_manifest_sha["sorted_json"]
        for start in range(0, len(pending), WIDTH):
            chunk = pending[start:start + WIDTH]
            path = out / "revisions" / f"{start // WIDTH:02d}.json"
            if path.exists():
                # 续跑：整批复用并核对摘要，绝不重复生成。
                value = load(path)
                if (value.get("snapshot") != tag
                        or fingerprint(value.get("values") or {})
                        != value.get("sha256")):
                    raise ValueError("回放批次不完整，保留现场：" + str(path))
                for key, reply in (value.get("values") or {}).items():
                    existing.setdefault(key, reply)
                continue
            todo = [item for item in chunk if item["key"] not in existing]
            if not todo:
                continue
            if (ROOT / "STOP").exists():
                raise SystemExit("已暂停：移走 STOP 后重新执行 replay 继续")
            keys_ = [item["key"] for item in todo]

            def produce(todo=todo, keys_=keys_, start=start):
                started = time.time()
                if generator is not None:
                    outputs = generator(todo)
                else:
                    outputs = reader.generate_batch(
                        backend, [(item["messages"], None) for item in todo])
                elapsed = round(time.time() - started, 3)
                meta["model_calls"] += len(todo)
                meta["generated"] += len(todo)
                save(meta_path, meta)
                peak = (backend.vram_peak().get("torch_max_allocated_gb")
                        if backend is not None else None)
                return {key: dict(out, batch_s=elapsed,
                                  batch_id=f"replay-{start // WIDTH:02d}",
                                  peak_gib=peak)
                        for key, out in zip(keys_, outputs)}
            values = _batch(path, tag, keys_, produce,
                            meta=dict(parent_batch_index_sha256=parent_batch_sha))
            for key, reply in values.items():
                existing[key] = reply
        if backend is not None:
            backend.close()
            backend = None
    need = [item for item in pending if item["key"] not in existing]
    reused = len(pending) - len(need)
    meta.update(reused=reused, missing=len(need))
    meta.setdefault("generated", 0)
    meta.setdefault("model_calls", 0)
    save(meta_path, meta)

    for item in pending:
        reply = existing[item["key"]]
        decision = review.decide(item["packet"], item["run"].get("final"),
                                 reply.get("raw"))
        decision["revision"] = dict(reply, prompt_sha256=item["key"])
        decisions[item["cid"]] = decision
    rows = []
    for row in load(ROOT / "results.json")["rows"]:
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
    result = dict(schema=1, adapter=parent_manifest["model_sha"],
                  snapshot=parent_manifest_sha["sorted_json"],
                  manifest=parent_manifest, parent=meta, rows=rows,
                  counts=dict(initial_sessions=96, rows=len(rows),
                              revisions=sum(1 for r in rows
                                            if r["C"].get("revision"))),
                  revision_replay=dict(
                      old_states=dict(Counter(
                          r["C"]["state"] for r in
                          (load(ROOT / "results.json").get("rows") or []))),
                      new_states=dict(Counter(r["C"]["state"] for r in rows)),
                      reused=reused, new=len(need),
                      note="只重放 C 阶段；A/B 首答与初始会话沿用父实验。"))
    save(result_path, result)
    for name in data.FROZEN_INPUTS + ("r12_config.json",):
        src = ROOT / name
        if src.is_file():
            shutil.copyfile(src, out / name)
    save(out / "batch-index.json", batch_index(out))
    print("replay done", out, result["revision_replay"], flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "check", "freeze", "run",
                                           "replay", "blind", "publish", "view"])
    parser.add_argument("--out", default=None,
                        help="replay 的独立输出目录")
    parser.add_argument("--resume", action="store_true",
                        help="复用已有回放批次并只补缺失批次")
    parser.add_argument("--rebuild", action="store_true",
                        help="replay 时不加载模型，只用已有批次重建")
    args = parser.parse_args()
    if args.action == "prepare":
        data.prepare()
        return
    if args.action == "check":
        check()
        return
    if args.action == "freeze":
        freeze()
        return
    if args.action == "run":
        run()
        return
    if args.action == "replay":
        if not args.out:
            raise SystemExit("replay 必须用 --out 指定独立输出目录")
        replay(args.out, resume=args.resume, rebuild=args.rebuild)
        return
    if args.action == "blind":
        from .r12_score import blind
        blind(ROOT)
        return
    if args.action == "publish":
        from .r12_report import publish
        publish(ROOT)
        return
    raise SystemExit("view 由 r12.ps1 处理")


if __name__ == "__main__":
    main()
