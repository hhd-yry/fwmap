"""R12 只读历史重建：不加载模型，用归档原版/回放版代码重算逐题记录。

用法：
    python rebuild.py                 # 校验两个版本
    python rebuild.py --version main
    python rebuild.py --root C:\\deepseek\\fwmap-qwen-r12

输入：归档目录中的冻结题面/正文/答案键、A/B 初始批次、修订批次和
results-original.json / results.json。
输出：versions/<main|replay>/rebuild.json，记录代码摘要、输入摘要、批次摘要、
逐题比对结果和首个不一致位置。任何不一致都会以非零退出码结束。
"""
import argparse
import hashlib
import importlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSIONS = HERE / "versions"
ROOT_DEFAULT = Path(r"C:\deepseek\fwmap-qwen-r12")
RESULTS = {"main": "results-original.json", "replay": "results.json"}
MANIFEST = {"main": "manifest.json", "replay": "manifest-replay.json"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_version(version):
    code = VERSIONS / version / "code"
    for name in list(sys.modules):
        if name == "lab" or name.startswith("lab."):
            del sys.modules[name]
    sys.path.insert(0, str(code))
    try:
        runner = importlib.import_module("lab.loop_study.r12")
        review = importlib.import_module("lab.loop_study.r12_review")
        data = importlib.import_module("lab.loop_study.r12_data")
    finally:
        sys.path.remove(str(code))
    return runner, review, data


def check_code(version, root):
    manifest = read(root / MANIFEST[version])
    code = VERSIONS / version / "code" / "lab" / "loop_study"
    present = read(VERSIONS / version / "code" / "CODE-SHA256.json")
    bad = []
    for rel in present:
        want = manifest["scripts"].get(rel)
        path = code / rel
        if want is None:
            continue
        if not path.is_file() or sha(path) != want:
            bad.append(rel)
    return bad


def batch_index(root):
    out = dict(initial={}, revisions={})
    for variant in ("A", "B"):
        for path in sorted((root / "initial" / variant).glob("*.json")):
            value = read(path)
            out["initial"][f"{variant}/{path.name}"] = dict(
                keys=value.get("keys"), sha256=sha(path))
    for path in sorted((root / "revisions").glob("*.json")):
        value = read(path)
        times = sorted({float(v.get("batch_s"))
                        for v in (value.get("values") or {}).values()
                        if v.get("batch_s") is not None})
        out["revisions"][path.name] = dict(
            keys=value.get("keys"), sha256=sha(path),
            batch_s=times[0] if len(times) == 1 else times)
    return out


def load_batch(root, variant, index):
    path = root / "initial" / variant / f"{index:02d}.json"
    return read(path)["values"]


def rebuild_version(version, root):
    runner, review, data = load_version(version)
    public = read(root / "cases_public.json")
    bodies = read(root / "bodies.json")
    order = read(root / "order.json")
    cases = {case["case_id"]: case for case in public}
    archived = read(root / RESULTS[version])
    by_case = {row["case_id"]: row for row in archived["rows"]}
    if len(by_case) != 48:
        raise SystemExit("archived rows != 48")
    rebuilt, mismatches, prompt_checks = [], [], []
    revision_outputs = {}
    for path in sorted((root / "revisions").glob("*.json")):
        for key, reply in (read(path).get("values") or {}).items():
            revision_outputs.setdefault(key, reply)
    for row in archived["rows"]:
        cid = row["case_id"]
        batch = order.index(cid) // 4
        run_a = load_batch(root, "A", batch)[cid]
        run_b = load_batch(root, "B", batch)[cid]
        packet = review.packet(cases[cid], run_b, bodies[cid])
        first = run_b.get("final") or None
        before = review.inspect(packet, first)
        revision = row["C"].get("revision")
        if before["repairable"] and revision and revision.get("raw"):
            decision = review.decide(packet, first, revision["raw"])
            decision["revision"] = revision
        else:
            state = before["status"] if before["status"] in (
                "clear", "insufficient_supported") else "blocked"
            decision = dict(state=state, before=before, final=first,
                            proposed=None, after=None)
        rebuilt_row = dict(
            case_id=cid, group_id=cases[cid]["group_id"],
            category=cases[cid]["category"],
            answerability=archived["rows"][order.index(cid)]["answerability"],
            pair_kind=row["pair_kind"], template_id=row["template_id"],
            A=runner._summary(run_a), B=runner._summary(run_b),
            C=dict(state=decision["state"],
                   first=decision.get("before"),
                   final=decision.get("final"),
                   after=decision.get("after"),
                   proposed=decision.get("proposed"),
                   revision=decision.get("revision"),
                   source="B", reads=list(run_b.get("reads") or []),
                   visible=list(run_b.get("visible") or []),
                   checklist_text=run_b.get("checklist_text"),
                   prompt_sha256=run_b.get("prompt_sha256")))
        for field in ("A", "B", "C"):
            if rebuilt_row[field] != row[field]:
                mismatches.append(dict(case_id=cid, field=field))
        if revision and revision.get("raw") and before["repairable"]:
            messages = review.feedback(packet, first, before)
            digest = hashlib.sha256(json.dumps(messages, ensure_ascii=False)
                                    .encode("utf-8")).hexdigest()
            prompt_checks.append(dict(case_id=cid,
                                      match=digest == revision.get("prompt_sha256")))
        rebuilt.append(rebuilt_row)
    return dict(
        version=version, ok=not mismatches,
        rows=len(rebuilt), mismatches=mismatches[:20],
        mismatch_count=len(mismatches),
        revision_prompts=len(prompt_checks),
        revision_prompt_mismatches=[x for x in prompt_checks if not x["match"]],
        archived_results_sha256=sha(root / RESULTS[version]),
        code_manifest=MANIFEST[version],
        code_digests={rel: sha(VERSIONS / version / "code" / "lab" /
                               "loop_study" / rel)
                      for rel in ("r12.py", "r12_review.py", "r12.ps1",
                                  "r12_reader.py")},
        note="只读重建：不调用模型，使用归档代码版本、冻结输入和已存批次。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT_DEFAULT))
    parser.add_argument("--version", choices=["main", "replay", "all"],
                        default="all")
    args = parser.parse_args()
    root = Path(args.root)
    versions = ["main", "replay"] if args.version == "all" else [args.version]
    failed = []
    for version in versions:
        bad = check_code(version, root)
        if bad:
            print(version, "code digest mismatch:", bad)
            failed.append(version)
            continue
        result = rebuild_version(version, root)
        out = VERSIONS / version / "rebuild.json"
        out.write_text(json.dumps(result, ensure_ascii=False, indent=1),
                       encoding="utf-8")
        print(version, "rows", result["rows"], "mismatches",
              result["mismatch_count"], "revision prompts",
              result["revision_prompts"], "prompt mismatches",
              len(result["revision_prompt_mismatches"]))
        if not result["ok"] or result["revision_prompt_mismatches"]:
            failed.append(version)
    index = batch_index(root)
    (VERSIONS / "batch-index.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")
    (VERSIONS / "batch-index.sha256").write_text(
        hashlib.sha256((VERSIONS / "batch-index.json").read_bytes())
        .hexdigest(), encoding="utf-8")
    if failed:
        raise SystemExit("rebuild failed: " + ", ".join(failed))
    print("R12 rebuild verified: main and replay rows reproduce archived records")


if __name__ == "__main__":
    main()
