"""R11: fixed R9, one visible-evidence revision, never loads answer keys."""
import argparse
import hashlib
import json
import time
from collections import Counter
from pathlib import Path

from . import r11_inputs as source
from . import r11_review as review
from .r7_data import BASE, SEED, digest, load, prompts, save

ROOT = source.ROOT
WIDTH = 4


def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def snapshot():
    for name, expected in [("adapter_model.safetensors", source.R9_SHA),
                           ("adapter_config.json", source.R9_CONFIG)]:
        if digest(source.R9 / name) != expected:
            raise ValueError("R9 适配器与登记不符")
    protocol = prompts.get_protocol()
    prompts.assert_frozen(protocol)
    condition = dict(name="R9", kind="qwen", base=str(BASE), adapter=str(source.R9), use_adapter=True)
    scripts = ["r11_inputs.py", "r11_review.py", "r11.py", "r7_eval.py", "run.py",
               "cases.py", "prompts.py", "backends/qwen.py"]
    base = load(source.R10 / "base-sha.json")
    if len(base) != 4:
        raise ValueError("基座权重清单缺失")
    manifest = dict(experiment="R11", model_sha=source.R9_SHA, config_sha=source.R9_CONFIG,
                    archive=source.ARCHIVE_SHA, cases=source.CASES_SHA, seed=SEED,
                    protocol=prompts.protocol_summary(protocol), batch_size=WIDTH,
                    models={"qwen": {"weights_sha256": base}}, condition=condition,
                    inputs=fingerprint(list(source.fresh())), max_revisions=1,
                    scripts={f: digest(Path(__file__).parent / f) for f in scripts})
    return manifest, protocol


def collect(case, run):
    if (run["model"]["adapter_weight_sha256"] != source.R9_SHA or run["condition"] != "R9"
            or run["termination"] in ("host_error", "backend_error")):
        raise ValueError("运行未完成或权重身份不一致")
    p = review.packet(case, run)
    initial = run["final"] if run["strict_json_ok"] else None
    return dict(id=case["case_id"], group=case["group_id"], dataset=case["dataset"],
                packet=p, prompt_sha256=run["prompt_sha256"], reads=run["reads"],
                first=initial, first_raw=run["events"][-1].get("raw") if run["events"] else None,
                termination=run["termination"], initial_s=run["total_latency_s"],
                initial_peak=run["vram"].get("torch_max_allocated_gb"),
                **review.decide(p, initial))


def check_inputs():
    rows = [collect(c, t) for c, t in source.archive()]
    new = list(source.fresh())
    if len({r["id"] for r in rows}) != 48 or len({c["case_id"] for c in new}) != 24:
        raise ValueError("实验输入不完整")
    print("R9 replay", dict(Counter(r["state"] for r in rows)), "fresh", len(new), flush=True)
    return rows, new


def _cached(path, tag, keys):
    if not path.exists():
        return None
    data = load(path)
    if (data["snapshot"] != tag or data["keys"] != keys or len(data["values"]) != len(keys)
            or fingerprint(data["values"]) != data["sha256"]):
        raise ValueError(f"批次不完整或与本次实验不符，保留现场 {path}")
    return data["values"]


def _batch(path, tag, keys, produce):
    saved = _cached(path, tag, keys)
    if saved is not None:
        return saved
    if (ROOT / "STOP").exists():
        raise SystemExit("已暂停，移走 STOP 后使用 run 继续")
    values = produce()
    if len(values) != len(keys):
        raise ValueError("返回的批次大小不符")
    save(path, dict(snapshot=tag, keys=keys, sha256=fingerprint(values), values=values))
    return values


def run(rebuild=False):
    rows, cases = check_inputs()
    manifest, protocol = snapshot()
    frozen = ROOT / "manifest.json"
    if frozen.exists():
        if load(frozen) != manifest:
            raise ValueError("权重、题面或脚本变化，不混用旧结果")
    elif rebuild:
        raise FileNotFoundError(frozen)
    else:
        save(frozen, manifest)
    tag = digest(frozen)
    backend = None
    condition = manifest["condition"]

    def model():
        nonlocal backend
        if rebuild:
            raise ValueError("缺少运行批次，离线重建不会调用模型")
        if backend is None:
            from .backends.qwen import QwenBackend
            backend = QwenBackend(condition, manifest, seed=SEED)
            identity = backend.load()
            if identity["adapter_weight_sha256"] != source.R9_SHA:
                raise ValueError("实测适配器不符")
            print("R9 loaded", source.R9_SHA, flush=True)
        return backend

    def initial_batch():
        from .r7_eval import run_group
        return run_group(model(), [(c, "select") for c in group], protocol, condition, manifest)

    for i in range(0, len(cases), WIDTH):
        group = cases[i:i+WIDTH]
        raw = _batch(ROOT / "initial" / f"{i:02d}.json", tag,
                     [c["case_id"] for c in group], initial_batch)
        rows.extend(collect(case, t) for case, t in zip(group, raw, strict=True))
        print("initial", i + len(group), "/", len(cases), flush=True)
    flagged = [r for r in rows if r["state"] == "flagged"]

    def retry_batch():
        from .r7_eval import generate_batch
        b = model()
        started = time.perf_counter()
        outputs = generate_batch(b, [(m, None) for m in messages])
        elapsed = round(time.perf_counter() - started, 3)
        return [dict(x, batch_s=elapsed, peak_gib=b.vram_peak().get("torch_max_allocated_gb"))
                for x in outputs]

    for i in range(0, len(flagged), WIDTH):
        chunk = flagged[i:i+WIDTH]
        messages = [review.feedback(r["packet"], r["first"], r["before"]) for r in chunk]
        keys = [(r["id"] + "/" + fingerprint(m)) for r, m in zip(chunk, messages)]
        replies = _batch(ROOT / "revisions" / f"{i:02d}.json", tag, keys, retry_batch)
        for row, reply, key in zip(chunk, replies, keys, strict=True):
            row.update(review.decide(row["packet"], row["first"], reply["raw"]))
            row["revision"] = dict(reply, batch=i//WIDTH, prompt_sha256=key.split("/")[-1])
        print("revision", i + len(chunk), "/", len(flagged), flush=True)
    result = dict(schema=1, adapter=source.R9_SHA, snapshot=tag, rows=rows)
    save(ROOT / "results.json", result)
    for dataset in ("new48", "trial24"):
        print(dataset, dict(Counter(r["state"] for r in rows if r["dataset"] == dataset)))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "run", "rebuild", "report"])
    action = parser.parse_args().action
    if action == "check":
        check_inputs()
        print("R9 plan", fingerprint(snapshot()[0]))
        return
    if action != "report":
        run(action == "rebuild")
    from .r11_report import publish
    publish(ROOT)


if __name__ == "__main__":
    main()
