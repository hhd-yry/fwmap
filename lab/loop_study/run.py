# -*- coding: utf-8 -*-
"""宿主会话：manifest 冻结 → 逐题会话 → runs/ 原子写 → pairs.csv / run-status.json。

协议（逐字复用 R5 常量，见 prompts.py）：
- 选读：每题最多 3 次读取；每回合读一条；重复/非法照扣；第 3 条读完追加
  BUDGET_USER；最多 10 回合；每次贪心生成 ≤160 新 token。
- 提交：单个 JSON 对象；claim∈选项；citations 是非空已读 ID 列表；reason 非空短句。
  严格校验沿用 ``strict_json``/``_final_problem``；格式错误只纠正一次。
- 条件：B（Qwen+adapter-r5）、B+（同权重，首份合法答案后不追加读取、用已读证据
  复核一次，保留 draft/final，复核无效算失败，无剩余回合保留初稿并注明）、
  O2/O4（Ouro 同权重 depth=2/4，接口占位，BACKEND.md 交付后经 backends/ouro_impl.py 接入）。
- 恢复键 = sha256(condition|dataset:case_id|mode|seed)[:16]；临时文件写完原子替换；
  ``--resume`` 只补缺失/未写完记录，正式失败不重跑挑高分。

命令：
  # 1) 冻结 manifest（用例文件/提示指纹/权重摘要/条件/种子/超时一次写死）
  python -m lab.loop_study.run --init-manifest --experiment out/loop-study/dev ^
      --cases val --conditions B,B+,O2,O4 --seed 20261231
  # 2) 运行（--resume 只补缺失）
  python -m lab.loop_study.run --manifest out/loop-study/dev/manifest.json ^
      --condition B --resume
  # 自测（不依赖 GPU）
  python -m lab.loop_study.run --manifest <m> --condition all --backend fake --resume
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import platform
import shutil
import sys
import time
import traceback
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path

from . import (FIXED_DEFAULT, FIXED_KEYS_DEFAULT, LoopStudyError,
               NEW24_DEFAULT, NEW24_KEYS_DEFAULT, OURO_ADAPTER_DEFAULT,
               OURO_REVISION_DEFAULT, OURO_SNAPSHOT_DEFAULT,
               OUT_REPLAY_DEFAULT, QWEN_ADAPTER_DEFAULT, QWEN_BASE_DEFAULT,
               R3_DEFAULT, R5_DEFAULT, R6_WORK, REPO_DIR, SCHEMA, __version__,
               configure_stdio, dump_json_atomic, file_meta, git_state,
               load_json, now_iso, pkg_version, safe_id, sha256_file,
               sha256_json, sha256_text, short_path, write_text_atomic)
from . import backends, cases as C, prompts

DEFAULT_CONDITIONS = ["B", "B+", "O2", "O4"]


def condition_defs(names) -> list[dict]:
    """条件定义（开跑前写进 manifest，冻结后不许改）。"""
    pool = {
        "B": {"name": "B", "kind": "qwen", "use_adapter": True,
              "label": "B：Qwen7B + adapter-r5（R5 协议）"},
        "B+": {"name": "B+", "kind": "qwen", "use_adapter": True,
               "review": True,
               "label": "B+：同权重；首份合法答案后用已读证据复核一次（禁止追加读取）"},
        "O2": {"name": "O2", "kind": "ouro", "depth": 2,
               "label": "O2：Ouro 同权重 total_ut_steps=2"},
        "O4": {"name": "O4", "kind": "ouro", "depth": 4,
               "label": "O4：Ouro 同权重 total_ut_steps=4"},
        "fake": {"name": "fake", "kind": "fake",
                 "label": "fake：确定性假后端（自测）"},
    }
    out = []
    for name in names:
        name = name.strip()
        if not name:
            continue
        if name not in pool:
            raise LoopStudyError(
                f"未知条件：{name}（可选 {', '.join(pool)}）", stage="condition")
        out.append(dict(pool[name]))
    if not out:
        raise LoopStudyError("没有选择任何条件", stage="condition")
    return out


def resume_key_of(condition: str, dataset: str, case_id: str,
                  mode: str, seed: int) -> str:
    return sha256_text(f"{condition}|{dataset}:{case_id}|{mode}|{seed}")[:16]


# ---------------------------------------------------------------- manifest
def _cases_specs_from_args(args) -> list[dict]:
    # --modes-by-kind "new24=select,fixed=direct"：按 cases 种类覆盖该批模式，
    # 使得 accept 批次可在同一 manifest 里让 new24 只选读、old16 双模式。
    modes_by_kind: dict = {}
    for item in (getattr(args, "modes_by_kind", None) or "").split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise LoopStudyError(
                f"--modes-by-kind 格式应为 kind=direct|select，收到：{item}",
                stage="args")
        kind, modes = item.split("=", 1)
        modes_by_kind[kind.strip()] = [m.strip() for m in modes.split("|")
                                       if m.strip()]
    specs: list[dict] = []
    if args.cases:
        for kind in [x.strip() for x in args.cases.split(",") if x.strip()]:
            spec = {"kind": kind}
            if kind == "old16" and args.old16:
                spec["path"] = str(Path(args.old16).resolve())
            if kind in modes_by_kind:
                spec["modes"] = modes_by_kind[kind]
            specs.append(spec)
    if args.archive:
        for d in args.archive:
            specs.append({"kind": "archive",
                          "archive_dir": str(Path(d).resolve())})
    if args.new24 is not None:
        spec = {"kind": "new24", "path": str(Path(args.new24).resolve()),
                "keys": str(Path(args.new24_keys).resolve())}
        if "new24" in modes_by_kind:
            spec["modes"] = modes_by_kind["new24"]
        specs.append(spec)
    if args.fixed is not None:
        spec = {"kind": "fixed", "path": str(Path(args.fixed).resolve()),
                "keys": str(Path(args.fixed_keys).resolve())}
        if "fixed" in modes_by_kind:
            spec["modes"] = modes_by_kind["fixed"]
        specs.append(spec)
    if not specs:
        raise LoopStudyError("没有指定用例：用 --cases blind-v5[,old16,val,train] / "
                             "--archive DIR / --new24 / --fixed", stage="cases")
    return specs


def _qwen_weights_manifest(base: Path, *, hash_weights: bool = True) -> dict:
    """基座权重分片摘要（任务书“权重摘要”）：文件列表 + 各文件 sha256 + 合并 sha。
    --backend fake 自测时跳过 15GB 哈希（字段标 hashed=false），正式清单必哈希。"""
    files = sorted(list(base.glob("*.safetensors")) + list(base.glob("*.bin")))
    entries = []
    shas = {}
    for f in files:
        sha = sha256_file(f) if hash_weights else None
        entries.append({"file": f.name, "bytes": f.stat().st_size,
                        "sha256": sha})
        if sha:
            shas[f.name] = sha
    return {
        "files": entries,
        "weights_sha256": shas,
        "combined_sha256": sha256_json(shas) if shas else None,
        "hashed": bool(hash_weights and shas),
        "note": ("init 时记录基座权重分片 SHA，加载时逐个比对；"
                 "--backend fake 自测清单跳过 15GB 哈希（hashed=false）。"),
    }


def _models_manifest(args) -> dict:
    base = Path(args.qwen_base or QWEN_BASE_DEFAULT)
    adapter = Path(args.qwen_adapter or QWEN_ADAPTER_DEFAULT)
    qwen = {
        "base": str(base.resolve()),
        "base_config_sha256": sha256_file(base / "config.json"),
        "weights": _qwen_weights_manifest(
            base, hash_weights=(getattr(args, "backend", None) != "fake")),
        "adapter": str(adapter.resolve()),
        "adapter_config_sha256": sha256_file(adapter / "adapter_config.json"),
        "adapter_weight_sha256": sha256_file(adapter /
                                             "adapter_model.safetensors"),
        "precision": "4bit-nf4+fp16",
        "decoding": "greedy",
    }
    ouro_md = Path(args.ouro_backend_md or
                   (R6_WORK / "ouro" / "BACKEND.md"))
    snapshot = Path(args.ouro_snapshot or OURO_SNAPSHOT_DEFAULT)
    ouro_adapter = Path(args.ouro_adapter or OURO_ADAPTER_DEFAULT)
    ouro = {
        "backend_md": str(ouro_md),
        "backend_md_exists": ouro_md.is_file(),
        "impl": str(Path(__file__).resolve().parent / "backends" /
                    "ouro_impl.py"),
        # 冻结时只记录路径/revision/期望 SHA；文件可在 Ouro 产物就绪后出现。
        "snapshot": str(snapshot),
        "revision": (args.ouro_revision or OURO_REVISION_DEFAULT),
        "adapter": str(ouro_adapter),
        "adapter_weight_sha256_expected": args.ouro_adapter_sha256,
        "snapshot_config_sha256_expected": args.ouro_snapshot_config_sha256,
        "snapshot_exists": snapshot.is_dir(),
        "adapter_exists": ouro_adapter.is_dir(),
        "template": str(args.ouro_template or
                        (R6_WORK / "ouro" / "ouro_template.py")),
        "template_sha256": sha256_file(Path(
            args.ouro_template or (R6_WORK / "ouro" / "ouro_template.py"))),
        "precision": "fp16",
        "trust_remote_code": True,
        "early_exit_threshold": 1.0,
        "depth_values": [2, 4],
        "note": "Ouro 条件在运行前才校验快照/适配器/环境；冻结只记录身份与期望 SHA。",
    }
    return {"qwen": qwen, "ouro": ouro}


def build_manifest(args) -> dict:
    exp = Path(args.experiment).resolve()
    exp.mkdir(parents=True, exist_ok=True)
    specs = _cases_specs_from_args(args)
    casesets = [C.load_spec(spec) for spec in specs]
    cases, keys, set_summaries = C.merge_cases(casesets)
    protocol = prompts.get_protocol(args.r5_dir)
    prompts.assert_frozen(protocol, allow_drift=args.allow_protocol_drift)
    modes = [m.strip() for m in (args.modes or "direct,select").split(",")
             if m.strip()]
    for m in modes:
        if m not in ("direct", "select"):
            raise LoopStudyError(f"未知模式：{m}", stage="mode")
    conds = condition_defs((args.conditions or "B,B+,O2,O4").split(","))
    models_manifest = _models_manifest(args)
    probes = {c["name"]: backends.probe(c, {"models": models_manifest})
              for c in conds}
    for cond in conds:
        pr = probes.get(cond["name"]) or {}
        cond["available"] = bool(pr.get("available"))
        cond["probe"] = pr
        if cond.get("kind") == "ouro":
            # 冻结时只登记 Ouro 产物身份；文件暂缺不阻塞冻结，运行该条件时才校验
            cond["model_ref"] = {
                "snapshot": models_manifest["ouro"]["snapshot"],
                "revision": models_manifest["ouro"]["revision"],
                "adapter": models_manifest["ouro"]["adapter"],
                "adapter_weight_sha256_expected":
                    models_manifest["ouro"]["adapter_weight_sha256_expected"],
                "snapshot_config_sha256_expected":
                    models_manifest["ouro"]["snapshot_config_sha256_expected"],
                "depth": cond.get("depth"),
                "early_exit_threshold": 1.0,
                "precision": models_manifest["ouro"]["precision"],
            }
        if args.backend == "fake":
            cond["available"] = True
            cond["probe"] = {"kind": "fake", "available": True,
                             "reason": "命令行 --backend fake（自测）"}
    planned = {}
    for cond in conds:
        n = 0
        for case in cases:
            if not case.get("runnable", True):
                continue
            for mode in C.modes_for_case(case, modes):
                n += 1
        planned[cond["name"]] = n
    manifest = {
        "schema": SCHEMA,
        "created_at": now_iso(),
        "experiment": exp.name,
        "experiment_dir": str(exp),
        "framework": {"name": "lab.loop_study",
                      "version": __version__,
                      "command": " ".join(sys.argv),
                      "cwd": str(Path.cwd())},
        "repo": git_state(REPO_DIR),
        "r5_dir": str(Path(protocol["r5_dir"]).resolve()),
        "r3_dir": str(Path(args.r3_dir or R3_DEFAULT).resolve()),
        "protocol": prompts.protocol_summary(protocol),
        "protocol_texts": {
            "system_text": protocol["system"],
            "system_sha256": protocol["system_sha256"],
            "extra_text": protocol["extra"],
            "extra_sha256": protocol["extra_sha256"],
            "direct_user_tmpl": protocol["direct_user_tmpl"],
            "direct_user_tmpl_sha256": protocol["direct_user_tmpl_sha256"],
            "select_user_tmpl": protocol["select_user_tmpl"],
            "select_user_tmpl_sha256": protocol["select_user_tmpl_sha256"],
            "budget_user": protocol["budget_user"],
            "budget_user_sha256": protocol["budget_user_sha256"],
            "final_format_retry": protocol["final_format_retry"],
            "final_format_retry_sha256":
                protocol["final_format_retry_sha256"],
            "review_user": protocol["review_user"],
            "review_user_sha256": protocol["review_user_sha256"],
            "system_source": protocol["system_source"],
            "system_source_sha256": protocol["system_source_sha256"],
            "source": protocol["source"],
            "source_sha256": protocol["source_sha256"],
        },
        "env": {
            "python": sys.version.split()[0],
            "python_exe": sys.executable,
            "platform": platform.platform(),
            "packages": {"torch": pkg_version("torch"),
                         "transformers": pkg_version("transformers"),
                         "peft": pkg_version("peft"),
                         "tokenizers": pkg_version("tokenizers")},
            "gpu": "NVIDIA GeForce RTX 4060 Laptop GPU (8 GB)",
            "ouro_expected": {
                "transformers": "4.56.2",
                "tokenizers": "0.22.2",
                "pythonpath": (r"C:\deepseek\fwmap-loop-r6\env\libs-ouro;"
                               r"C:\deepseek\libs-train;"
                               r"C:\deepseek\libs-bnb"),
                "env_report":
                    r"C:\deepseek\fwmap-loop-r6\reports\env-ouro.json",
                "note": "Ouro 实测可用组合（模型卡 <4.56 与代码矛盾，以实测为准）；"
                        "Ouro 条件必须在 run_phase 指定的 PYTHONPATH 子进程中运行；"
                        "run.py 不修改/覆盖 PYTHONPATH，也不重排 sys.path 中"
                        "已注入的库路径。Qwen 条件仍用 R5 环境 "
                        "(C:\\deepseek\\libs-train;C:\\deepseek\\libs-bnb)。",
            },
        },
        "models": models_manifest,
        "cases": [{**C.freeze_spec(cs), "spec": spec}
                  for cs, spec in zip(casesets, specs)],
        "cases_summary": {
            "n_sets": len(casesets),
            "n_cases": len(cases),
            "n_ready": sum(1 for cs in casesets if cs["status"] == "ready"),
            "unavailable": [{"kind": cs["kind"], "status": cs["status"],
                             "errors": cs["errors"]}
                            for cs in casesets if cs["status"] != "ready"],
            "datasets": sorted({c["dataset"] for c in cases}),
            "data_split": {c["dataset"]: c["dataset_label"]
                           for c in cases
                           if c.get("dataset")},
            "case_ids_by_dataset": {
                ds: [c["case_id"] for c in cases if c["dataset"] == ds]
                for ds in sorted({c["dataset"] for c in cases})},
            "modes_by_dataset": {
                ds: sorted({m for c in cases if c["dataset"] == ds
                            for m in c.get("mode_policy") or []})
                for ds in sorted({c["dataset"] for c in cases})},
        },
        "modes": modes,
        "conditions": conds,
        "decoding": {"do_sample": False, "temperature": 0,
                     "max_new_tokens": protocol["max_new_tokens"],
                     "greedy": True},
        "read_budget": protocol["read_budget"],
        "max_steps": protocol["max_steps"],
        "format_corrections": 1,
        "review": {"enabled": any(c.get("review") for c in conds),
                   "generations": 1,
                   "allow_new_reads": False,
                   "invalid_counts_as_failure": True,
                   "no_steps_policy": "保留初稿并注明",
                   "review_user_sha256": protocol["review_user_sha256"]},
        "seed": int(args.seed),
        "precision": "4bit-nf4+fp16",
        "timeout_s": int(args.timeout_s or 900),
        "resume_key_rule": "sha256(condition|dataset:case_id|mode|seed)[:16]",
        "planned_sessions": planned,
        "notes": [
            "提示/解码/读取预算逐字复用 R5 round5_prompts.py；B+ 复核提示为本轮新增并冻结。",
            "真实归档无标准答案键：评分端按 unscored_no_key 处理，不伪造答案。",
            "Ouro 未就绪时该条件写 blocked_conditions，不生成伪失败记录。",
        ],
    }
    manifest["frozen_sha256"] = _freeze_hash(manifest)
    manifest["manifest_path"] = str((exp / "manifest.json"))
    return manifest


def _freeze_hash(manifest: dict) -> str:
    payload = {k: v for k, v in manifest.items()
               if k not in ("frozen_sha256", "manifest_path")}
    return sha256_json(payload)


def verify_manifest(manifest: dict, *, allow_protocol_drift=False) -> None:
    expected = _freeze_hash(manifest)
    actual = manifest.get("frozen_sha256")
    if actual != expected:
        raise LoopStudyError(
            "manifest 冻结校验失败（清单在冻结后被修改）："
            f"记录 {actual}，重算 {expected}", stage="manifest-freeze",
            paths=[manifest.get("manifest_path")])
    fp = (manifest.get("protocol") or {}).get("frozen_match")
    if not fp and not allow_protocol_drift:
        raise LoopStudyError(
            "manifest 记录的 R5 提示指纹与冻结值不一致；如确需放宽加 "
            "--allow-protocol-drift 并记录原因", stage="protocol-drift")
    # 用例文件指纹必须与 manifest 一致（防止题面/键被替换）
    recorded = manifest.get("cases") or []
    casesets = [C.load_spec(entry.get("spec") or entry)
                for entry in recorded]
    for cs, spec in zip(casesets, recorded):
        # 旧实验 manifest 没有 freeze_schema（按 schema=1 旧公式复算）；
        # 新 manifest 冻结 schema=2（额外覆盖 mode_policy/record_order/
        # fixed_read_ids，审计 P2-d）。
        schema = int(spec.get("freeze_schema") or 1)
        actual = C.frozen_hash(cs, schema)
        if actual != spec.get("frozen_sha256"):
            raise LoopStudyError(
                f"用例文件与 manifest 不符：{cs['kind']} "
                f"recorded_schema={schema} "
                f"recorded={spec.get('frozen_sha256')} "
                f"actual={actual}", stage="cases-freeze")


def _load_manifest(path) -> dict:
    p = Path(path)
    manifest = load_json(p)
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise LoopStudyError(f"不是本工具的 manifest：{p}", stage="manifest",
                             paths=[p])
    manifest["manifest_path"] = str(p.resolve())
    return manifest


# ---------------------------------------------------------------- 会话
def _final_check(obj, *, strict_ok, choices, read_ids):
    from .score import final_problem
    return final_problem(obj, strict=not strict_ok, choices=choices,
                         read_ids=read_ids)


def _event_base(out: dict, step: int, phase: str) -> dict:
    return {
        "step": step, "phase": phase,
        "raw": out.get("raw"),
        "latency_s": out.get("latency_s"),
        "prompt_tokens": out.get("prompt_tokens"),
        "new_tokens": out.get("new_tokens"),
        "requested_depth": out.get("requested_depth"),
        "actual_depth": out.get("actual_depth"),
        "depth_stats": out.get("depth_stats"),
        "error_stage": out.get("error_stage"),
    }


class _HostTimeout(Exception):
    """宿主墙钟超时（run_session 外层捕获为 termination=timeout）。"""


def run_session(backend, case: dict, mode: str, protocol: dict, *,
                condition: dict, manifest: dict, seed: int,
                deadline: float, log=print) -> dict:
    """跑一条 (condition, case, mode)：宿主掌握读取/提交/纠正/复核。"""
    started = time.time()
    cache_reset_before_case = None
    if hasattr(backend, "reset_between_cases"):
        try:
            backend.reset_between_cases()
            cache_reset_before_case = True
        except Exception:                                    # noqa: BLE001
            cache_reset_before_case = False
    from .score import json_obj, strict_json_check
    read_budget = int(protocol["read_budget"])
    max_steps = int(protocol["max_steps"])
    review_cond = bool(condition.get("review"))
    fixed = case.get("fixed_read_ids")
    records = case["records"]
    if fixed:
        messages = prompts.messages_for(case, "direct", protocol)
        visible = [rid for rid in (case.get("record_order") or list(records))
                   if rid in set(fixed)]
        select_mode = False
    elif mode == "direct":
        messages = prompts.messages_for(case, "direct", protocol)
        visible = list(case.get("record_order") or list(records))
        select_mode = False
    else:
        messages = prompts.messages_for(case, "select", protocol)
        visible = []
        select_mode = True
    prompt_initial = [dict(m) for m in messages]

    events: list[dict] = []
    reads: list[str] = []
    read_attempts = 0
    steps = 0
    format_retries = 0
    draft = None
    draft_raw = None
    final = None
    final_problem = ""
    final_strict_ok = False
    termination = "max_steps"
    review_info = None
    llm_latency = 0.0
    total_new = 0
    prompt_tokens_first = None
    backend_error = None

    def gen(phase="answer"):
        nonlocal steps, llm_latency, total_new, prompt_tokens_first
        if time.time() > deadline:
            raise _HostTimeout()
        out = backend.generate(messages, phase=phase)
        steps += 1
        llm_latency += float(out.get("latency_s") or 0)
        total_new += int(out.get("new_tokens") or 0)
        if prompt_tokens_first is None:
            prompt_tokens_first = out.get("prompt_tokens")
        ev = _event_base(out, steps, phase)
        events.append(ev)
        return out, ev

    def _append_assistant(raw):
        messages.append({"role": "assistant", "content": raw})

    try:
        while steps < max_steps:
            out, ev = gen("answer")
            if out.get("error_stage"):
                backend_error = out.get("error_stage")
                termination = "backend_error"
                break
            raw = out.get("raw") or ""
            ev["raw"] = raw
            check = strict_json_check(raw)
            obj = json_obj(raw)
            ev["parsed"] = obj
            ev["strict_json_ok"] = check["strict_json_ok"]
            if isinstance(obj, dict) and "claim" in obj:
                ev["kind"] = "submit"
                read_ids = set(visible) | set(reads)
                problem = _final_check(obj, strict_ok=check["strict_json_ok"],
                                       choices=case["choices"],
                                       read_ids=read_ids)
                if problem and format_retries < 1 and steps < max_steps:
                    # 提交格式不严格（多余正文/字段不全）：只纠正一次
                    format_retries += 1
                    ev["kind"] = "submit_format_retry"
                    ev["final_problem"] = problem
                    _append_assistant(raw)
                    messages.append({"role": "user",
                                     "content": protocol["final_format_retry"]})
                    continue
                final = obj
                final_problem = problem
                final_strict_ok = check["strict_json_ok"]
                draft = obj
                draft_raw = raw
                termination = ("submitted" if not problem
                               else "submitted_with_problem")
                break
            if isinstance(obj, dict) and "read" in obj and select_mode:
                rid = obj.get("read")
                if not isinstance(rid, str) or not rid:
                    ev["kind"] = "invalid_read_request"
                    if format_retries < 1 and steps < max_steps:
                        format_retries += 1
                        _append_assistant(raw)
                        messages.append({"role": "user",
                                         "content": protocol["final_format_retry"]})
                        continue
                    termination = "format_invalid"
                    break
                read_attempts += 1
                _append_assistant(raw)
                if read_attempts > read_budget:
                    ev["kind"] = "read_over_budget"
                    ev["requested"] = rid
                    messages.append({"role": "user",
                                     "content": protocol["budget_user"]})
                    continue
                if rid not in records:
                    ev["kind"] = "read_invalid"
                    ev["requested"] = rid
                    msg = "只接受目录中存在的记录 ID；该请求已消耗一次读取次数。"
                    if read_attempts >= read_budget:
                        msg += protocol["budget_user"]
                    messages.append({"role": "user", "content": msg})
                    continue
                duplicate = rid in reads
                reads.append(rid)
                if rid not in visible:
                    visible.append(rid)
                ev["kind"] = "read_duplicate" if duplicate else "read"
                ev["requested"] = rid
                tool = {"id": rid, "record": records[rid]}
                if duplicate:
                    tool["note"] = "该记录已读过，重复读取消耗一次"
                messages.append({"role": "user",
                                 "content": "工具返回：" + json.dumps(
                                     tool, ensure_ascii=False)})
                if read_attempts >= read_budget:
                    messages.append({"role": "user",
                                     "content": protocol["budget_user"]})
                continue
            # 既不是读取也不是提交：格式纠正一次
            ev["kind"] = "invalid_action"
            if format_retries < 1 and steps < max_steps:
                format_retries += 1
                _append_assistant(raw)
                messages.append({"role": "user",
                                 "content": protocol["final_format_retry"]})
                continue
            termination = "format_invalid"
            break
        if final is not None and review_cond:
            review_info = _run_review(
                backend=backend, case=case, mode=mode, protocol=protocol,
                condition=condition, manifest=manifest, messages=messages,
                events=events, max_steps=max_steps,
                deadline=deadline, draft=draft, draft_raw=draft_raw,
                draft_strict_ok=final_strict_ok,
                draft_problem=final_problem,
                gen=gen, steps_now=lambda: steps,
                append_assistant=_append_assistant,
                json_obj=json_obj, strict_json_check=strict_json_check,
                final_check=_final_check, visible=visible, reads=reads)
            if review_info.get("final") is not None:
                final = review_info["final"]
                final_problem = review_info.get("final_problem", "")
                final_strict_ok = review_info.get("final_strict_json_ok", False)
                termination = review_info.get("termination") or termination
    except _HostTimeout:
        termination = "timeout"
    except Exception:                                         # noqa: BLE001
        termination = "host_error"
        backend_error = "host"
        log("run_session 异常：" + traceback.format_exc())
    finished = time.time()
    last = events[-1] if events else {}
    final_check = strict_json_check((last.get("raw") or "")
                                    if final is None else
                                    json.dumps(final, ensure_ascii=False))
    # 逐事件记录深度（Ouro O2/O4 必须 requested==actual；Qwen 为 None）
    depth_events = [e for e in events
                    if e.get("requested_depth") is not None
                    or e.get("actual_depth") is not None]
    depth = {
        "requested_depths": sorted({e.get("requested_depth")
                                    for e in depth_events
                                    if e.get("requested_depth") is not None}),
        "actual_depths": sorted({e.get("actual_depth")
                                 for e in depth_events
                                 if e.get("actual_depth") is not None}),
        "n_events_with_depth": len(depth_events),
        "all_verified": (all(bool((e.get("depth_stats") or {}).get("verified"))
                             for e in depth_events)
                         if depth_events else None),
        "consistent": (all(e.get("actual_depth") == e.get("requested_depth")
                           for e in depth_events)
                       if depth_events else None),
        "note": ("Qwen 条件无循环深度字段（None）" if not depth_events else
                 "Ouro 条件逐事件记录 requested/actual/depth_stats；"
                 "actual 来自 layer0_calls/model_forwards 实测"),
    }
    model_identity = backend.identity()
    rec = {
        "schema": SCHEMA,
        "resume_key": resume_key_of(condition["name"], case["dataset"],
                                    case["case_id"], mode, seed),
        "experiment": manifest.get("experiment"),
        "condition": condition["name"],
        "condition_kind": condition.get("kind"),
        "condition_label": condition.get("label"),
        "review_condition": review_cond,
        "dataset": case["dataset"],
        "case_id": case["case_id"],
        "group_id": case.get("group_id"),
        "mode": mode,
        "seed": int(seed),
        "backend": backend.kind,
        "prompt": prompt_initial,
        "prompt_sha256": sha256_json(prompt_initial),
        "protocol": {
            "source": (manifest.get("protocol") or {}).get("source"),
            "fingerprint": (manifest.get("protocol") or {}).get("fingerprint"),
            "read_budget": read_budget, "max_steps": max_steps,
            "max_new_tokens": protocol["max_new_tokens"],
            "format_corrections": 1,
        },
        "events": events,
        "reads": reads,
        "visible": visible,
        "read_attempts": read_attempts,
        "steps": steps,
        "draft": draft if review_cond else None,
        "draft_raw": draft_raw if review_cond else None,
        "final": final or {},
        "final_problem": final_problem,
        "final_strict_json_ok": bool(final_strict_ok),
        "strict_json_ok": bool(final_strict_ok),
        "json_extra_text": bool((final_check or {}).get("json_extra_text")),
        "json_missing_fields": (final_check or {}).get("json_missing_fields"),
        "review": review_info,
        "termination": termination,
        "backend_error_stage": backend_error,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z",
                                    time.localtime(started)),
        "finished_at": now_iso(),
        "total_latency_s": round(finished - started, 3),
        "llm_latency_s": round(llm_latency, 3),
        "total_new_tokens": int(total_new),
        "prompt_tokens_first": prompt_tokens_first,
        "model": model_identity,
        "cache_policy": model_identity.get("cache_policy"),
        "cache_reset_verified": model_identity.get("cache_reset_verified"),
        "cache_reset_before_case": cache_reset_before_case,
        "cache_stats": model_identity.get("cache_stats"),
        "depth": depth,
        "case_source": {
            "dataset": case["dataset"],
            "archive": (case.get("source") or {}).get("archive"),
            "archive_run_id": (case.get("source") or {}).get("run_id"),
            "archive_identity_status":
                (case.get("source") or {}).get("identity_status"),
            "archive_catalog_sha256":
                (case.get("source") or {}).get("catalog_sha256"),
            "bank": (case.get("source") or {}).get("bank"),
        },
        "vram": backend.vram_peak(),
        "completed": True,
    }
    return rec


def _run_review(backend, *, case, mode, protocol, condition, manifest, messages,
                events, max_steps, deadline, draft, draft_raw, draft_strict_ok,
                draft_problem, gen, steps_now, append_assistant, json_obj,
                strict_json_check, final_check, visible, reads):
    """B+：首份合法答案后不追加读取的一次复核（P1-1/P1-2 修正版）。

    - 所有生成步骤只由 run_session 的 gen() 计数器递增；复核阶段同样受
      MAX_STEPS 硬上限（steps_now() 读同一计数），不再返回/覆盖
      steps/llm_latency/total_new。
    - 无剩余回合保留初稿时，strict_json_ok/final_problem 取初稿真实判定，
      termination 仍为 submitted_review_skipped。
    - 复核期间宿主超时重新抛 _HostTimeout（外层记 timeout）；后端错误记
      backend_error；仅“模型给出无效复核”记 review_invalid。
    """
    info = {"attempted": False, "outcome": None, "draft": draft,
            "draft_raw": draft_raw, "final": None,
            "final_problem": "", "final_strict_json_ok": False,
            "draft_strict_json_ok": bool(draft_strict_ok),
            "draft_problem": draft_problem or "",
            "termination": "submitted", "events": [],
            "note": ""}
    if steps_now() >= max_steps:
        info["outcome"] = "no_steps"
        info["note"] = ("无剩余回合，保留初稿并注明（未复核）；"
                        "初稿 strict_json_ok 与 final_problem 按初稿真实判定")
        info["final"] = draft
        info["final_problem"] = draft_problem or ""
        info["final_strict_json_ok"] = bool(draft_strict_ok)
        info["termination"] = "submitted_review_skipped"
        return info
    append_assistant(draft_raw)
    messages.append(prompts.review_message(protocol))
    info["attempted"] = True
    retried = False
    while steps_now() < max_steps:
        try:
            out, ev = gen("review")
        except _HostTimeout:
            raise
        except Exception as exc:                             # noqa: BLE001
            info["outcome"] = "backend_error"
            info["termination"] = "backend_error"
            info["note"] = (f"复核阶段宿主/后端错误（{type(exc).__name__}: "
                            f"{exc}）；保留初稿")
            info["final"] = draft
            info["final_problem"] = draft_problem or ""
            info["final_strict_json_ok"] = bool(draft_strict_ok)
            return info
        ev["kind"] = "review"
        info["events"].append(ev)
        if out.get("error_stage"):
            info["outcome"] = "backend_error"
            info["termination"] = "backend_error"
            info["note"] = (f"复核阶段后端错误阶段={out.get('error_stage')}；"
                            "保留初稿")
            info["final"] = draft
            info["final_problem"] = draft_problem or ""
            info["final_strict_json_ok"] = bool(draft_strict_ok)
            return info
        raw = out.get("raw") or ""
        check = strict_json_check(raw)
        obj = json_obj(raw)
        ev["parsed"] = obj
        ev["strict_json_ok"] = check["strict_json_ok"]
        if isinstance(obj, dict) and "claim" in obj and check["strict_json_ok"]:
            problem = final_check(obj, strict_ok=True,
                                  choices=case["choices"],
                                  read_ids=set(visible) | set(reads))
            if not problem:
                info["final"] = obj
                info["final_problem"] = ""
                info["final_strict_json_ok"] = True
                same = (json.dumps(obj, ensure_ascii=False, sort_keys=True)
                        == json.dumps(draft, ensure_ascii=False, sort_keys=True))
                info["outcome"] = "confirmed" if same else "revised"
                info["termination"] = "submitted"
                return info
            info["last_problem"] = problem
        # 复核无效：只纠正一次格式；仍受 MAX_STEPS 硬上限
        if not retried and steps_now() < max_steps:
            retried = True
            append_assistant(raw)
            messages.append({"role": "user",
                             "content": protocol["final_format_retry"]})
            continue
        info["outcome"] = "invalid"
        info["termination"] = "review_invalid"
        info["note"] = ("复核输出无效，按失败计（保留初稿与复核原文）；"
                        f"生成步骤数={steps_now()}/{max_steps}")
        info["final"] = obj if isinstance(obj, dict) else {}
        info["final_strict_json_ok"] = bool(check["strict_json_ok"])
        info["final_problem"] = info.get("last_problem") or \
            "复核输出不是合法最终 JSON"
        return info
    # 复核阶段用尽回合且未得到有效复核 -> 复核无效算失败
    info["outcome"] = "invalid"
    info["termination"] = "review_invalid"
    info["final"] = {}
    info["final_problem"] = "复核未在 MAX_STEPS 内完成，按失败计"
    info["note"] = f"复核用尽回合（{steps_now()}/{max_steps}），无有效复核"
    return info


# ---------------------------------------------------------------- runs 扫描
def scan_runs(exp_dir) -> tuple[dict, list[dict]]:
    runs_dir = Path(exp_dir) / "runs"
    found: dict = {}
    corrupt: list[dict] = []
    if not runs_dir.is_dir():
        return found, corrupt
    for p in sorted(runs_dir.glob("*.json")):
        if p.name.startswith(".") or p.name.startswith("_"):
            continue
        try:
            rec = load_json(p)
        except LoopStudyError as exc:
            corrupt.append({"path": str(p), "error": str(exc)})
            continue
        if not isinstance(rec, dict) or not rec.get("resume_key"):
            corrupt.append({"path": str(p), "error": "不是 run 记录"})
            continue
        rec["_path"] = str(p)
        found[rec["resume_key"]] = rec
    return found, corrupt


def platform_of_session(condition, case, mode, seed) -> str:
    return resume_key_of(condition["name"], case["dataset"], case["case_id"],
                         mode, seed)


# ---------------------------------------------------------------- pairs.csv
PAIR_COLUMNS = [
    "resume_key", "condition", "dataset", "case_id", "group_id", "mode",
    "termination", "steps", "read_attempts", "n_reads", "reads",
    "final_claim", "final_citations", "final_reason_len", "strict_json_ok",
    "cache_reset_verified", "requested_depth", "actual_depth",
    "total_latency_s", "total_new_tokens", "backend_error_stage", "backend",
    "completed",
]


def write_pairs_csv(exp_dir, runs: dict) -> Path:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=PAIR_COLUMNS, lineterminator="\n")
    w.writeheader()
    for rec in sorted(runs.values(), key=lambda r: (
            str(r.get("condition")), str(r.get("dataset")),
            str(r.get("case_id")), str(r.get("mode")))):
        final = rec.get("final") or {}
        w.writerow({
            "resume_key": rec.get("resume_key"),
            "condition": rec.get("condition"),
            "dataset": rec.get("dataset"),
            "case_id": rec.get("case_id"),
            "group_id": rec.get("group_id"),
            "mode": rec.get("mode"),
            "termination": rec.get("termination"),
            "steps": rec.get("steps"),
            "read_attempts": rec.get("read_attempts"),
            "n_reads": len(rec.get("reads") or []),
            "reads": " ".join(rec.get("reads") or []),
            "final_claim": final.get("claim"),
            "final_citations": " ".join(final.get("citations") or []),
            "final_reason_len": len(str(final.get("reason") or "")),
            "strict_json_ok": rec.get("strict_json_ok"),
            "cache_reset_verified": rec.get("cache_reset_verified"),
            "total_latency_s": rec.get("total_latency_s"),
            "total_new_tokens": rec.get("total_new_tokens"),
            "requested_depth": (rec.get("model") or {}).get("requested_depth"),
            "actual_depth": (rec.get("model") or {}).get("actual_depth"),
            "backend_error_stage": rec.get("backend_error_stage"),
            "backend": rec.get("backend"),
            "completed": rec.get("completed"),
        })
    target = Path(exp_dir) / "pairs.csv"
    write_text_atomic(target, buf.getvalue())
    return target


# ---------------------------------------------------------------- 命令
def cmd_init_manifest(args) -> int:
    manifest = build_manifest(args)
    target = Path(args.experiment).resolve() / "manifest.json"
    dump_json_atomic(target, manifest)
    summary = {
        "manifest": str(target),
        "sha256": sha256_file(target),
        "frozen_sha256": manifest["frozen_sha256"],
        "cases": manifest["cases_summary"],
        "modes": manifest["modes"],
        "conditions": [{"name": c["name"], "available": c["available"],
                        "probe": c["probe"].get("reason")}
                       for c in manifest["conditions"]],
        "planned_sessions": manifest["planned_sessions"],
        "seed": manifest["seed"], "timeout_s": manifest["timeout_s"],
        "protocol_frozen_match": manifest["protocol"]["frozen_match"],
        "repo": manifest["repo"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


def _make_plan(manifest, selected_conds, modes, max_cases=None) -> list[dict]:
    spec_sets = [C.load_spec(entry.get("spec") or entry)
                 for entry in manifest.get("cases") or []]
    cases, keys, _ = C.merge_cases(spec_sets)
    plan = []
    for case in cases:
        if not case.get("runnable", True):
            continue
        for cond in selected_conds:
            for mode in C.modes_for_case(case, modes):
                plan.append({"condition": cond, "case": case, "mode": mode,
                             "key": platform_of_session(cond, case, mode,
                                                        manifest["seed"])})
    if max_cases:
        keep = {c["case_id"] for c in cases[:int(max_cases)]}
        plan = [p for p in plan if p["case"]["case_id"] in keep]
    return plan


def cmd_run(args) -> int:
    manifest = _load_manifest(args.manifest)
    verify_manifest(manifest, allow_protocol_drift=args.allow_protocol_drift)
    protocol = prompts.get_protocol(manifest.get("r5_dir"))
    prompts.assert_frozen(protocol, allow_drift=args.allow_protocol_drift)
    exp = Path(manifest["experiment_dir"])
    exp.mkdir(parents=True, exist_ok=True)

    def log(msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        with (exp / "run.log").open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    all_conds = manifest.get("conditions") or []
    if args.condition in (None, "", "all"):
        selected = all_conds
    else:
        names = [x.strip() for x in args.condition.split(",") if x.strip()]
        by_name = {c["name"]: c for c in all_conds}
        missing = [n for n in names if n not in by_name]
        if missing:
            raise LoopStudyError(
                f"manifest 里没有这些条件：{missing}（已冻结：{list(by_name)}）",
                stage="condition")
        selected = [by_name[n] for n in names]
    modes = [m.strip() for m in (args.modes or ",".join(manifest.get("modes")
                                                        or ["direct", "select"]))
             .split(",") if m.strip()]
    plan = _make_plan(manifest, selected, modes, args.max_cases)
    found, corrupt = scan_runs(exp)
    planned_keys = {p["key"] for p in plan}
    existing = planned_keys & set(found)
    if args.force:
        # --force：按计划全部重跑，原子覆盖已有 run 记录（正式分母勿用）
        missing = list(plan)
        log(f"--force：本次将覆盖重跑计划内 {len(missing)} 条 session")
    else:
        missing = [p for p in plan if p["key"] not in found]
    log(f"manifest={manifest['manifest_path']} "
        f"frozen={manifest['frozen_sha256'][:16]}… 用例={manifest['cases_summary']['n_cases']} "
        f"条件={[c['name'] for c in selected]} 运行模式={modes} "
        f"（manifest 冻结模式={manifest.get('modes')}） "
        f"计划={len(plan)} 已存在={len(existing)} "
        f"待跑={len(missing)} 损坏={len(corrupt)}")

    probes = {c["name"]: backends.probe(
        c, {"models": manifest.get("models") or {}}) for c in selected}
    # 运行阶段超时：初始化必须早于 dry-run 分支（审计回归：UnboundLocalError）；
    # 缺省严格使用 manifest 冻结值，不再被 CLI 默认覆盖（P2-a）。
    seed = int(manifest["seed"])
    timeout_s = int(args.timeout_s or manifest.get("timeout_s") or 900)
    if args.backend == "fake":
        for c in selected:
            probes[c["name"]] = {"available": True, "kind": "fake",
                                 "reason": "--backend fake"}
    blocked = {c["name"]: probes[c["name"]] for c in selected
               if not probes[c["name"]].get("available")}
    runnable_conds = [c for c in selected if c["name"] not in blocked]
    if args.dry_run:
        plan_by_cond = Counter(p["condition"]["name"] for p in missing)
        modes_by_dataset = OrderedDict()
        for p in plan:
            ds = p["case"]["dataset"]
            modes_by_dataset.setdefault(ds, [])
            if p["mode"] not in modes_by_dataset[ds]:
                modes_by_dataset[ds].append(p["mode"])
        print(json.dumps({
            "dry_run": True,
            "manifest": manifest["manifest_path"],
            "manifest_modes": manifest.get("modes"),
            "run_modes": modes,
            "timeout_s": timeout_s,
            "manifest_timeout_s": manifest.get("timeout_s"),
            "modes_by_dataset": {k: sorted(v)
                                 for k, v in modes_by_dataset.items()},
            "conditions": [c["name"] for c in selected],
            "runnable_conditions": [c["name"] for c in runnable_conds],
            "blocked_conditions": blocked,
            "planned_sessions": len(plan),
            "pending_sessions": len(missing),
            "pending_by_condition": dict(plan_by_cond),
            "existing_sessions": len(existing),
            "corrupt_runs": corrupt,
            "resume_key_rule": manifest["resume_key_rule"],
        }, ensure_ascii=False, indent=1))
        return 0
    if existing and not args.resume and not args.force:
        raise LoopStudyError(
            f"实验目录已有 {len(existing)} 条完整 run；加 --resume 只补缺失，"
            "或 --force 覆盖重跑（会破坏正式分母，慎用）", stage="resume",
            paths=[str(exp / "runs")])
    if not runnable_conds:
        status = {"schema": SCHEMA, "experiment": str(exp),
                  "started_at": now_iso(), "finished_at": now_iso(),
                  "modes": modes, "manifest_modes": manifest.get("modes"),
                  "conditions": [], "blocked_conditions": [
                      {"condition": c["name"], "kind": c.get("kind"),
                       "stage": probes[c["name"]].get("stage", "backend"),
                       "reason": probes[c["name"]].get("reason"),
                       "probe": probes[c["name"]]} for c in selected],
                  "vram": {}, "counts": {"planned": len(plan), "ran": 0,
                                         "existing": len(existing)},
                  "note": "所有所选条件后端均未就绪；未生成任何伪失败记录"}
        dump_json_atomic(exp / "run-status.json", status)
        write_pairs_csv(exp, found)
        log("所有所选条件后端均未就绪：" + "; ".join(
            f"{n}: {p.get('reason')}" for n, p in blocked.items()))
        return 4

    seed = int(manifest["seed"])
    status = {
        "schema": SCHEMA,
        "experiment": str(exp),
        "manifest": manifest["manifest_path"],
        "manifest_sha256": sha256_file(manifest["manifest_path"]),
        "modes": modes,
        "manifest_modes": manifest.get("modes"),
        "started_at": now_iso(),
        "conditions": [],
        "blocked_conditions": [
            {"condition": c["name"], "kind": c.get("kind"),
             "stage": probes[c["name"]].get("stage", "backend"),
             "reason": probes[c["name"]].get("reason"),
             "probe": probes[c["name"]]} for c in selected
            if c["name"] in blocked],
        "vram": {},
        "nvidia_smi_end": None,
        "counts": {"planned": len(plan), "ran": 0, "skipped_existing": len(existing),
                   "host_failures": 0},
        "note": "Ouro 未就绪只写 blocked_conditions，不生成伪失败记录",
    }
    ran = 0
    overwritten = 0
    overwrite_dir = exp / "runs" / "_overwritten" / time.strftime(
        "%Y%m%d-%H%M%S")
    for cond in runnable_conds:
        pending = [p for p in plan if p["condition"]["name"] == cond["name"]
                   and (args.force or p["key"] not in found)]
        if not pending:
            log(f"[{cond['name']}] 没有待跑 session（--resume 已完成）")
            status["conditions"].append({
                "condition": cond["name"], "kind": cond.get("kind"),
                "status": "done", "n_ran": 0,
                "n_planned": sum(1 for p in plan
                                 if p["condition"]["name"] == cond["name"]),
                "note": "全部已存在（resume 跳过）"})
            continue
        log(f"[{cond['name']}] 加载后端（{cond.get('kind')}），待跑 {len(pending)}")
        try:
            backend = backends.load_backend(cond, manifest,
                                            backend_override=args.backend,
                                            seed=seed)
            identity = backend.load()
        except backends.BackendUnavailable as exc:
            status["blocked_conditions"].append(
                {"condition": cond["name"], "kind": cond.get("kind"),
                 "stage": exc.stage, "reason": str(exc)})
            log(f"[{cond['name']}] 后端阻塞：{exc}")
            continue
        except Exception as exc:                             # noqa: BLE001
            status["blocked_conditions"].append(
                {"condition": cond["name"], "kind": cond.get("kind"),
                 "stage": "load", "reason": f"{type(exc).__name__}: {exc}"})
            log(f"[{cond['name']}] 后端加载异常：{traceback.format_exc()}")
            continue
        log(f"[{cond['name']}] 后端就绪："
            f"{json.dumps({k: identity.get(k) for k in ('model','adapter_weight_sha256','requested_depth','actual_depth')}, ensure_ascii=False)}")
        cond_ran = 0
        cond_fail = 0
        try:
            for n, item in enumerate(pending, 1):
                case, mode = item["case"], item["mode"]
                deadline = time.time() + timeout_s
                rec = run_session(backend, case, mode, protocol,
                                  condition=cond, manifest=manifest,
                                  seed=seed, deadline=deadline, log=log)
                rec["_path"] = str(exp / "runs" / f"{rec['resume_key']}.json")
                # --force：覆盖前把旧记录备份到 runs/_overwritten/<时间戳>/
                if args.force and Path(rec["_path"]).exists():
                    overwrite_dir.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(rec["_path"],
                                 overwrite_dir / Path(rec["_path"]).name)
                    overwritten += 1
                dump_json_atomic(rec["_path"], rec)
                found[rec["resume_key"]] = rec
                ran += 1
                cond_ran += 1
                if rec["termination"] in ("host_error", "backend_error"):
                    cond_fail += 1
                log(f"[{cond['name']}] {n}/{len(pending)} {case['dataset']}/"
                    f"{case['case_id']} {mode} -> {rec['termination']} "
                    f"steps={rec['steps']} reads={rec['reads']} "
                    f"{rec['total_latency_s']}s strict={rec['strict_json_ok']}")
        finally:
            vram = None
            try:
                vram = backend.vram_peak()
            except Exception:                                # noqa: BLE001
                pass
            try:
                backend.close()
            except Exception:                                # noqa: BLE001
                pass
            status["conditions"].append({
                "condition": cond["name"], "kind": cond.get("kind"),
                "status": "done", "n_ran": cond_ran,
                "n_planned": sum(1 for p in plan
                                 if p["condition"]["name"] == cond["name"]),
                "host_failures": cond_fail,
                "identity": identity, "vram": vram,
                "cache": {"policy": (identity or {}).get("cache_policy"),
                          "reset_verified": (identity or {}).get(
                              "cache_reset_verified"),
                          "stats": (identity or {}).get("cache_stats")},
                "depth": {"requested": (identity or {}).get("requested_depth"),
                          "actual": (identity or {}).get("actual_depth"),
                          "verified": (identity or {}).get(
                              "depth_verified")}})
            status["vram"][cond["name"]] = {
                "torch": vram, "nvidia_smi_end": backends.vram_snapshot()}
            dump_json_atomic(exp / "run-status.json", status)
    status["finished_at"] = now_iso()
    status["nvidia_smi_end"] = backends.vram_snapshot()
    status["counts"]["ran"] = ran
    status["counts"]["overwritten_backed_up"] = overwritten
    if overwritten:
        status["overwrite_backup_dir"] = str(overwrite_dir)
    dump_json_atomic(exp / "run-status.json", status)
    pairs = write_pairs_csv(exp, found)
    log(f"完成：本次新跑 {ran} 条（其中覆盖备份 {overwritten} 条）；"
        f"pairs.csv={pairs}；"
        f"blocked={[b['condition'] for b in status['blocked_conditions']]}")
    print(json.dumps({
        "experiment": str(exp),
        "ran": ran,
        "overwritten_backed_up": overwritten,
        "overwrite_backup_dir": (str(overwrite_dir) if overwritten else None),
        "total_runs_in_dir": len(found),
        "blocked_conditions": status["blocked_conditions"],
        "pairs_csv": str(pairs),
        "run_status": str(exp / "run-status.json"),
    }, ensure_ascii=False, indent=1))
    return 0 if not status["blocked_conditions"] else 4


def main(argv=None) -> int:
    configure_stdio()
    ap = argparse.ArgumentParser(
        description="lab.loop_study.run —— 宿主会话（manifest 冻结 / 逐题运行 / 恢复）")
    ap.add_argument("--init-manifest", action="store_true",
                    help="构建并冻结 manifest（一次写死提示/权重/用例/条件/种子/超时）")
    ap.add_argument("--manifest", help="已冻结的 manifest.json（运行模式）")
    ap.add_argument("--experiment", help="实验输出目录（init 模式必填，如 out/loop-study/dev）")
    ap.add_argument("--cases", help="离线题库：blind-v5,old16,val,train 逗号分隔")
    ap.add_argument("--archive", action="append", default=None,
                    help="真实归档目录（可重复；走 build_catalog 冻结）")
    ap.add_argument("--new24", nargs="?", const=str(NEW24_DEFAULT), default=None,
                    help="新24 JSONL（默认 R6 accept 路径）")
    ap.add_argument("--new24-keys", default=str(NEW24_KEYS_DEFAULT))
    ap.add_argument("--fixed", nargs="?", const=str(FIXED_DEFAULT), default=None,
                    help="固定证据 JSON（默认 R6 accept 路径）")
    ap.add_argument("--fixed-keys", default=str(FIXED_KEYS_DEFAULT))
    ap.add_argument("--old16", default=None, help="old16-v3.json 覆盖路径")
    ap.add_argument("--modes", default=None,
                    help="init 阶段：该批模式（缺省 direct,select）；"
                         "运行阶段：不给则严格使用 manifest 冻结的 modes")
    ap.add_argument("--modes-by-kind", default=None,
                    help='按 cases 种类覆盖模式，如 "new24=select,fixed=direct"'
                         "（逗号分隔条目，条目内多模式用 | 分隔）")
    ap.add_argument("--conditions", default="B,B+,O2,O4",
                    help="冻结到 manifest 的条件：B,B+,O2,O4")
    ap.add_argument("--condition", default="all",
                    help="本次运行哪些条件（all 或逗号分隔）")
    ap.add_argument("--seed", type=int, default=20261231)
    ap.add_argument("--timeout-s", type=int, default=None,
                    help="init 阶段默认 900 并写入 manifest；运行阶段缺省时"
                         "严格使用 manifest['timeout_s']（不再被 CLI 默认覆盖）")
    ap.add_argument("--max-cases", type=int, default=None,
                    help="只跑用例列表前 N 题（自测/冒烟用；正式实验不要用）")
    ap.add_argument("--resume", action="store_true",
                    help="只补缺失/未写完记录（正式失败不重跑）")
    ap.add_argument("--force", action="store_true", help="覆盖已有记录（慎用）")
    ap.add_argument("--dry-run", action="store_true", help="只打印计划，不加载模型/不写 run")
    ap.add_argument("--backend", choices=["auto", "fake"], default="auto",
                    help="auto=真实后端；fake=确定性假后端（自测）")
    ap.add_argument("--r5-dir", default=None)
    ap.add_argument("--r3-dir", default=None)
    ap.add_argument("--qwen-base", default=None)
    ap.add_argument("--qwen-adapter", default=None)
    ap.add_argument("--ouro-backend-md", default=None)
    ap.add_argument("--ouro-snapshot", default=None,
                    help="Ouro 本地快照路径（冻结 manifest 记录；文件可稍后到）")
    ap.add_argument("--ouro-revision", default=None)
    ap.add_argument("--ouro-adapter", default=None,
                    help="Ouro LoRA 适配器路径（可选；文件可稍后到）")
    ap.add_argument("--ouro-adapter-sha256", default=None,
                    help="期望的 Ouro 适配器权重 sha256（训练后回填核对）")
    ap.add_argument("--ouro-snapshot-config-sha256", default=None,
                    help="期望的 Ouro 快照 config.json sha256")
    ap.add_argument("--ouro-template", default=None,
                    help="ouro_template.py 路径（默认 work/r6/ouro/ouro_template.py）")
    ap.add_argument("--allow-protocol-drift", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.init_manifest:
            if not args.experiment:
                raise LoopStudyError("--init-manifest 需要 --experiment 目录",
                                     stage="args")
            return cmd_init_manifest(args)
        if not args.manifest:
            raise LoopStudyError("运行模式需要 --manifest（或加 --init-manifest）",
                                 stage="args")
        if args.backend == "fake":
            args.backend = "fake"
        else:
            args.backend = None
        return cmd_run(args)
    except LoopStudyError as exc:
        print(json.dumps({"ok": False, **exc.as_dict()}, ensure_ascii=False,
                         indent=1), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("已中断（已写记录保留；--resume 只补缺失）", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
