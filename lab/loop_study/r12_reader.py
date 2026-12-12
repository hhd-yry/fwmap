"""R12 读取器：公共目录视图、角色清单、预算、逐次事件与批量生成。

模型只看到题面、选项和带元数据的目录；正文按 ID 单条返回。B 条件额外获得
由题面、目录和已读事实导出的核对清单与缺口提示；提示只陈述事实与预算，
不替模型给出结论。
"""
from concurrent.futures import ThreadPoolExecutor, Future
from queue import Queue
from pathlib import Path
import hashlib
import json
import re
import time

from . import prompts as protocol_module
from .score import strict_json_check

SUBJECT = re.compile(r"[A-Z]{2}\d{3}")
BATCH = re.compile(r"(?<![A-Z])[A-Z]\d{1,3}(?![0-9])")
WINDOW_WORDS = ("窗口", "公告", "时段")
ACTUAL_WORDS = ("回执", "收件", "交稿", "签收")


def sha256_json(obj):
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True)
                          .encode("utf8")).hexdigest()


def infer_kind(question, catalog):
    if "归档" in question or "齐全" in question or "缺项" in question:
        return "three"
    if any(w in question for w in ("窗口", "时段", "收件", "交稿", "征集")):
        return "time"
    roles = " ".join(c["role"] for c in catalog)
    if any(w in roles for w in WINDOW_WORDS) and any(w in roles for w in ACTUAL_WORDS):
        return "time"
    return "current"


def target_of(question):
    subject = SUBJECT.search(question)
    if not subject:
        raise ValueError("题面缺少主体编号")
    rest = question.replace(subject.group(0), "")
    batch = BATCH.search(rest)
    if not batch:
        raise ValueError("题面缺少批次")
    return subject.group(0), batch.group(0)


def required_roles(question, catalog, kind):
    if kind == "time":
        roles = []
        for c in catalog:
            role = c["role"]
            if any(w in role for w in WINDOW_WORDS):
                if "窗口" not in roles:
                    roles.append("窗口")
            elif any(w in role for w in ACTUAL_WORDS):
                if "实际" not in roles:
                    roles.append("实际")
        return roles
    roles = []
    for c in catalog:
        if c["role"] in question and c["role"] not in roles:
            roles.append(c["role"])
    return roles


def plan(question, catalog):
    """仅依据公开题面和目录生成角色清单；不读取正文、答案或隐藏字段。"""
    kind = infer_kind(question, catalog)
    subject, batch = target_of(question)
    roles = required_roles(question, catalog, kind)
    if not roles:
        raise ValueError("无法从题面与目录确定必要角色")
    entries = {}
    for role in roles:
        candidates = []
        for c in catalog:
            if kind == "time":
                matched = (("窗口" in role and any(w in c["role"] for w in WINDOW_WORDS))
                           or ("实际" in role and any(w in c["role"] for w in ACTUAL_WORDS)))
            else:
                matched = c["role"] == role
            if not matched:
                continue
            if c.get("subject") == subject and c.get("batch") == batch:
                state = "match"
            elif c.get("subject") in (None, "", "未知") or c.get("batch") in (None, "", "未知"):
                state = "unknown"
            elif c.get("subject") != subject:
                state = "subject_mismatch"
            else:
                state = "batch_mismatch"
            candidates.append(dict(id=c["id"], role=c["role"], state=state))
        entries[role] = dict(role=role, candidates=candidates, status="unknown",
                             value=None, record_id=None, proof=None)
    return dict(kind=kind, subject=subject, batch=batch, roles=roles,
                entries=entries, excluded=[], conflicts=[],
                satisfied=[], missing=list(roles), visible=[])


def _facts_of(body):
    """把一条正文投影成可核对的字段（只保留登记字段）。"""
    out = {}
    for key in ("status", "start", "end", "actual", "box", "count"):
        if key in body:
            out[key] = body[key]
    if "status_entries" in body:
        out["status_entries"] = body["status_entries"]
    if "entries" in body:
        out["entries"] = body["entries"]
    return out


def _is_insufficient(body):
    if body.get("conflict") or len(body.get("entries") or []) > 1:
        return "conflict"
    if body.get("missing"):
        return "missing"
    for key in ("status", "actual", "count"):
        if key in body and (body[key] is None or body[key] == ""):
            return "missing"
    return None


def update(checklist, eid, body, remaining):
    """成功读取后更新清单；返回 (checklist, hint)。不修改已读正文。"""
    role = body.get("role")
    matched_role = None
    for name, entry in checklist["entries"].items():
        if checklist["kind"] == "time":
            if (("窗口" in name and any(w in (role or "") for w in WINDOW_WORDS))
                    or ("实际" in name and any(w in (role or "") for w in ACTUAL_WORDS))):
                matched_role = name
                break
        elif role == name:
            matched_role = name
            break
    if matched_role is None:
        return checklist, f"已读 {eid}，该记录不属于题面要求的核对角色。"
    if (body.get("subject"), body.get("batch")) != (checklist["subject"],
                                                    checklist["batch"]):
        if eid not in checklist["excluded"]:
            checklist["excluded"].append(eid)
        return checklist, (f"已读 {eid}（{body.get('role')}）属于 "
                           f"{body.get('subject')}/{body.get('batch')}，与目标 "
                           f"{checklist['subject']}/{checklist['batch']} 不一致，已排除；"
                           f"仍缺 " + ("、".join(checklist["missing"]) or "无") +
                           f"。剩余 {remaining} 次读取。")
    entry = checklist["entries"][matched_role]
    proof = _is_insufficient(body)
    if proof:
        entry["status"] = proof
        entry["proof"] = eid
        entry["value"] = None
        entry["record_id"] = eid
    else:
        value = _facts_of(body)
        if entry["status"] == "satisfied" and entry["value"] != value:
            entry["status"] = "conflict"
            entry["proof"] = eid
            if eid not in checklist["conflicts"]:
                checklist["conflicts"].append(eid)
        else:
            entry["status"] = "satisfied"
            entry["value"] = value
            entry["record_id"] = eid
    checklist["visible"].append(eid)
    checklist["satisfied"] = [r for r, e in checklist["entries"].items()
                              if e["status"] in ("satisfied", "missing", "conflict")]
    checklist["missing"] = [r for r, e in checklist["entries"].items()
                            if e["status"] == "unknown"]
    detail = ("已核实 " + matched_role + "。") if entry["status"] == "satisfied" else (
        f"{matched_role}记录存在明确缺失。" if entry["status"] == "missing"
        else f"{matched_role}记录存在同等有效冲突。")
    if checklist["excluded"]:
        detail += "已排除 " + "、".join(checklist["excluded"]) + "。"
    detail += ("仍缺 " + "、".join(checklist["missing"]) + "。"
               if checklist["missing"] else "角色已读齐。")
    detail += f"剩余 {remaining} 次读取。"
    return checklist, detail


def checklist_text(checklist):
    lines = ["核对清单（由题面与目录生成，只列待核实角色和候选，不含结论）：",
             f"目标：主体 {checklist['subject']}，批次 {checklist['batch']}",
             "需核实角色：" + "、".join(checklist["roles"])]
    for role, entry in checklist["entries"].items():
        parts = []
        for c in entry["candidates"]:
            tag = {"match": "相符", "subject_mismatch": "主体不符",
                   "batch_mismatch": "批次不符", "unknown": "未知"}[c["state"]]
            parts.append(f"{c['id']}（{tag}）")
        lines.append(f"  {role}：候选 " + ("、".join(parts) if parts else "目录中无候选"))
    return "\n".join(lines)


def base_user(case):
    subject, batch = target_of(case["question"])
    catalog = "\n".join(
        f"  {c['id']}（角色={c['role']}，主体={c.get('subject') or '未知'}，"
        f"批次={c.get('batch') or '未知'}）" for c in case["catalog"])
    return (f"题面：{case['question']}\n"
            f"选项：{' / '.join(case['choices'])}\n\n"
            f"本次可读记录目录：\n{catalog}\n\n"
            "每回合只输出 {\"read\":\"记录ID\"}；最多读 3 条（非法 ID 与重复读取也消耗次数）。"
            "读够后输出最终 JSON：{\"claim\":\"选项原文\",\"citations\":[\"实际读到的记录ID\"],"
            "\"reason\":\"说明成立条件、关键事实或证据缺口\"}。只输出一个 JSON 对象。")


def initial_messages(case, variant, protocol):
    plan_ = plan(case["question"], case["catalog"])
    text = base_user(case)
    if variant == "B":
        text = text.replace("\n\n每回合只输出", "\n\n" + checklist_text(plan_) +
                            "\n\n每回合只输出")
    return [{"role": "system", "content": protocol["system"]},
            {"role": "user", "content": text}], plan_


def final_check(obj, choices, visible_ids):
    if not isinstance(obj, dict):
        return "不是 JSON 对象"
    claim = obj.get("claim")
    if not isinstance(claim, str) or claim not in choices:
        return "claim 不是本题选项原文"
    cites = obj.get("citations")
    if not isinstance(cites, list) or not cites:
        return "缺少 citations"
    if any(not isinstance(c, str) or c not in visible_ids for c in cites):
        return "citations 包含未读材料 ID"
    if len(cites) != len(set(cites)):
        return "citations 有重复编号"
    if not isinstance(obj.get("reason"), str) or not obj["reason"].strip():
        return "reason 不能为空"
    return ""


def _event(out, step, phase, messages, checklist, kind, read_ids, read_attempts):
    """事件中的可见集合与剩余预算都来自实际返回序列和累计尝试数。

    旧版用“已匹配角色数”反推 remaining，并把排除记录/未匹配角色排除在
    visible_ids 之外，导致事件与真实返回不一致。这里统一为：
    - visible_ids：截至该事件成功返回过的唯一记录编号（与读取轨迹一致）；
    - read_attempts：截至该事件的累计读取尝试（含重复、非法 ID、超预算）；
    - remaining：3 - read_attempts（不小于 0）。
    """
    return dict(step=step, phase=phase, kind=kind,
                prompt_sha256=sha256_json(messages),
                raw=out.get("raw"), new_tokens=out.get("new_tokens"),
                latency_s=out.get("latency_s"),
                visible_ids=list(read_ids),
                satisfied_roles=list(checklist["satisfied"]),
                missing_roles=list(checklist["missing"]),
                excluded_ids=list(checklist["excluded"]),
                conflicts=list(checklist["conflicts"]),
                read_attempts=read_attempts,
                remaining=max(0, 3 - read_attempts))


def run_one(stream, case, bodies, variant, protocol, condition, manifest, seed, deadline):
    started = time.time()
    try:
        stream.b.reset_between_cases()
    except Exception:                                          # noqa: BLE001
        pass
    messages, checklist = initial_messages(case, variant, protocol)
    prompt_initial = [dict(m) for m in messages]
    events, reads, visible = [], [], []
    read_attempts = steps = format_retries = 0
    final, final_strict = None, False
    termination = "max_steps"
    llm_latency = total_new = 0.0
    backend_error = None

    def gen(phase="answer"):
        nonlocal steps, llm_latency, total_new
        if time.time() > deadline:
            raise TimeoutError()
        out = stream.generate(messages, phase=phase)
        steps += 1
        llm_latency += float(out.get("latency_s") or 0)
        total_new += int(out.get("new_tokens") or 0)
        return out

    try:
        while steps < 10:
            out = gen()
            if out.get("error_stage"):
                backend_error = out["error_stage"]
                termination = "backend_error"
                break
            raw = out.get("raw") or ""
            check = strict_json_check(raw)
            obj = check["parsed"]
            ev = _event(out, steps, "answer", messages, checklist, "answer",
                        visible, read_attempts)
            ev["raw"] = raw
            ev["parsed"] = obj
            ev["strict_json_ok"] = check["strict_json_ok"]
            events.append(ev)
            if isinstance(obj, dict) and "claim" in obj:
                read_ids = set(visible) | set(reads)
                problem = ("回复不是严格 JSON：" + str(check["json_missing_fields"])
                           if not check["strict_json_ok"] else
                           final_check(obj, case["choices"], read_ids))
                if problem and format_retries < 1 and steps < 10:
                    format_retries += 1
                    ev["kind"] = "submit_format_retry"
                    ev["final_problem"] = problem
                    messages.append({"role": "assistant", "content": raw})
                    messages.append({"role": "user",
                                     "content": protocol["final_format_retry"]})
                    continue
                final = obj
                final_strict = check["strict_json_ok"]
                termination = ("submitted" if not problem
                               else "submitted_with_problem")
                break
            if isinstance(obj, dict) and "read" in obj:
                rid = obj.get("read")
                if not isinstance(rid, str) or not rid:
                    ev["kind"] = "invalid_read_request"
                    if format_retries < 1 and steps < 10:
                        format_retries += 1
                        messages.append({"role": "assistant", "content": raw})
                        messages.append({"role": "user",
                                         "content": protocol["final_format_retry"]})
                        continue
                    termination = "format_invalid"
                    break
                read_attempts += 1
                ev["read_attempts"] = read_attempts
                ev["remaining"] = max(0, 3 - read_attempts)
                messages.append({"role": "assistant", "content": raw})
                if read_attempts > 3:
                    ev["kind"] = "read_over_budget"
                    ev["requested"] = rid
                    messages.append({"role": "user",
                                     "content": protocol["budget_user"]})
                    continue
                if rid not in {c["id"] for c in case["catalog"]}:
                    ev["kind"] = "read_invalid"
                    ev["requested"] = rid
                    ev["outcome"] = "invalid_id"
                    msg = "只接受目录中存在的记录 ID；该请求已消耗一次读取次数。"
                    if read_attempts >= 3:
                        msg += protocol["budget_user"]
                    messages.append({"role": "user", "content": msg})
                    continue
                duplicate = rid in reads
                if not duplicate:
                    reads.append(rid)
                    visible.append(rid)
                ev["kind"] = "read_duplicate" if duplicate else "read"
                ev["requested"] = rid
                ev["outcome"] = "duplicate" if duplicate else "ok"
                body = bodies.get(rid)
                if body is None:
                    raise ValueError("读取器缺少正文")
                if not duplicate:
                    checklist, hint = update(checklist, rid, body,
                                             max(0, 3 - read_attempts))
                ev.update(visible_ids=list(visible),
                          satisfied_roles=list(checklist["satisfied"]),
                          missing_roles=list(checklist["missing"]),
                          excluded_ids=list(checklist["excluded"]),
                          conflicts=list(checklist["conflicts"]),
                          read_attempts=read_attempts,
                          remaining=max(0, 3 - read_attempts))
                tool = "工具返回：" + json.dumps({"id": rid, "record": body},
                                                ensure_ascii=False)
                if duplicate:
                    tool += "\n该记录已读过，重复读取消耗一次。"
                if variant == "B" and not duplicate:
                    tool += "\n" + hint
                messages.append({"role": "user", "content": tool})
                if read_attempts >= 3:
                    messages.append({"role": "user",
                                     "content": protocol["budget_user"]})
                continue
            ev["kind"] = "invalid_action"
            if format_retries < 1 and steps < 10:
                format_retries += 1
                messages.append({"role": "assistant", "content": raw})
                messages.append({"role": "user",
                                 "content": protocol["final_format_retry"]})
                continue
            termination = "format_invalid"
            break
    except TimeoutError:
        termination = "timeout"
    except Exception:                                          # noqa: BLE001
        termination = "host_error"
        backend_error = "host"
    finished = time.time()
    model_identity = stream.b.identity()
    record = dict(
        schema=1,
        resume_key=hashlib.sha256(f"R12|{variant}|{case['case_id']}|{seed}"
                                  .encode()).hexdigest()[:16],
        experiment="R12", condition=variant, condition_kind="qwen",
        dataset="r12", case_id=case["case_id"], group_id=case["group_id"],
        category=case["category"], mode="select", seed=seed, backend="qwen",
        prompt=prompt_initial, prompt_sha256=sha256_json(prompt_initial),
        events=events, reads=reads, visible=visible, read_ids=list(visible),
        excluded_ids=list(checklist["excluded"]),
        read_attempts=read_attempts, steps=steps, final=final or {},
        final_strict_json_ok=final_strict, strict_json_ok=final_strict,
        termination=termination, backend_error_stage=backend_error,
        checklist=checklist, checklist_text=(checklist_text(checklist)
                                             if variant == "B" else None),
        started_at=time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        finished_at=time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(finished)),
        total_latency_s=round(finished - started, 3),
        llm_latency_s=round(llm_latency, 3),
        total_new_tokens=int(total_new),
        model=model_identity, vram=stream.b.vram_peak(),
        completed=True)
    return record


def generate_batch(backend, requests):
    """与 r7_eval.generate_batch 相同的批量生成；单次调用上限 160 token。"""
    torch = backend._torch
    tok = backend.tok
    tok.padding_side = "left"
    rendered = [tok.apply_chat_template(msg, tokenize=False,
                                        add_generation_prompt=True)
                for msg, future in requests]
    inp = tok(rendered, return_tensors="pt", padding=True).to("cuda")
    lengths = inp["attention_mask"].sum(dim=1).tolist()
    with torch.inference_mode():
        out = backend.model.generate(**inp, max_new_tokens=160, do_sample=False,
                                     pad_token_id=tok.eos_token_id, use_cache=True)
    answers = out[:, inp["input_ids"].shape[1]:].tolist()
    results = []
    for seq, n in zip(answers, lengths):
        if tok.eos_token_id in seq:
            seq = seq[:seq.index(tok.eos_token_id) + 1]
        results.append(dict(raw=tok.decode(seq, skip_special_tokens=True),
                            prompt_tokens=n, new_tokens=len(seq)))
    return results


class Stream:
    kind = "qwen"

    def __init__(self, q, backend):
        self.q = q
        self.b = backend
        self.n = 0

    def generate(self, messages, phase="answer"):
        self.n += 1
        future = Future()
        self.q.put((messages, future))
        return future.result()


def run_batch(backend, cases, bodies, variant, protocol, condition, manifest,
              seed=71212, width=4):
    q = Queue()

    def session(case):
        try:
            return run_one(Stream(q, backend), case, bodies[case["case_id"]],
                           variant, protocol, condition, manifest, seed,
                           time.time() + 1800)
        finally:
            q.put(None)

    with ThreadPoolExecutor(max_workers=len(cases)) as pool:
        handles = [pool.submit(session, case) for case in cases]
        active = len(cases)
        while active:
            items = [q.get() for _ in range(active)]
            pending = [i for i in items if i is not None]
            active = len(pending)
            if not active:
                break
            started = time.time()
            values = generate_batch(backend, pending)
            latency = round(time.time() - started, 4)
            for (_, future), value in zip(pending, values):
                future.set_result(dict(value, latency_s=latency))
        return [h.result() for h in handles]


