"""R12 匿名理由包、评分合并、同题转移表与采用判定。

评分只读取运行结果、参考键与已登记理由分；推理代码不导入本模块。
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import random
import statistics
from pathlib import Path

from .r12_data import ROOT, load_config
from .r7_data import digest, load, save

CONDITIONS = ("A", "B", "C")


def _id(packet):
    return sha256(json.dumps(packet, ensure_ascii=False, sort_keys=True)
                  .encode("utf8")).hexdigest()[:12]


def _packet(case, summary, answer, key):
    records = {}
    visible = list(summary.get("visible") or [])
    for eid in visible:
        body = summary.get("_bodies", {}).get(eid) if summary.get("_bodies") else None
        if body:
            records[eid] = body
    return dict(question=case["question"], choices=case["choices"],
                records=records, visible=sorted(visible),
                answer=answer, expected=key["expected_claim"],
                sets=key["sufficient_sets"])


def blind(root=ROOT):
    """为 A/B/C 的最终对外答案生成匿名包；C 未确认时不计入评阅。"""
    cfg = load_config()
    results = load(root / "results.json")
    keys = load(root / "keys.json")
    bodies = load(root / "bodies.json")
    cases = {c["case_id"]: c for c in load(root / "cases_public.json")}
    packets, index = {}, {}
    for row in results["rows"]:
        cid = row["case_id"]
        case, key = cases[cid], keys[cid]
        for cond in CONDITIONS:
            if cond == "C":
                if row["C"]["state"] not in ("clear", "accepted",
                                             "insufficient_supported"):
                    continue
                answer = row["C"].get("final")
                summary = dict(visible=row["C"].get("visible") or [],
                               _bodies={eid: bodies[cid][eid] for eid in
                                        row["C"].get("visible") or []})
            else:
                summary = dict(row[cond])
                answer = summary.get("answer")
                summary["_bodies"] = {eid: bodies[cid][eid] for eid in
                                      summary.get("visible") or []}
            if not isinstance(answer, dict) or not answer.get("reason"):
                continue
            packet = _packet(case, summary, answer, key)
            aid = _id(packet)
            packets.setdefault(aid, packet)
            index[f"{cid}/{cond}"] = aid
    order = list(packets)
    random.Random(cfg["seeds"]["blind"]).shuffle(order)
    save(root / "evaluation/blind.json", {aid: packets[aid] for aid in order})
    save(root / "evaluation/index.json", index)
    print("R12 unique anonymous reasons", len(packets), flush=True)
    return dict(packets=len(packets), rows=len(index))


def _ratings(root):
    ratings = load(root / "evaluation/ratings.json")
    if ratings["blind_sha"] != digest(root / "evaluation/blind.json"):
        raise ValueError("评分包摘要不符")
    packets = load(root / "evaluation/blind.json")
    if set(ratings["grades"]) != set(packets):
        raise ValueError("评分覆盖不完整")
    return ratings


def _auto_summary(row, cond, bodies, cases):
    """从结果行还原匿名包所需的摘要；C 只取对外展示的最终答案。"""
    cid = row["case_id"]
    if cond == "C":
        if row["C"]["state"] not in ("clear", "accepted", "insufficient_supported"):
            return None
        visible = row["C"].get("visible") or []
        return dict(visible=visible,
                    _bodies={eid: bodies[cid][eid] for eid in visible})
    summary = dict(row[cond])
    summary["_bodies"] = {eid: bodies[cid][eid]
                          for eid in summary.get("visible") or []}
    return summary


def build_index(root, results):
    """为任意一版结果重建匿名包索引；用于主版/回放版独立复算。"""
    blind = load(root / "evaluation/blind.json")
    keys = load(root / "keys.json")
    bodies = load(root / "bodies.json")
    cases = {c["case_id"]: c for c in load(root / "cases_public.json")}
    index = {}
    for row in results["rows"]:
        cid = row["case_id"]
        for cond in CONDITIONS:
            summary = _auto_summary(row, cond, bodies, cases)
            if summary is None:
                continue
            answer = (row["C"].get("final") if cond == "C"
                      else summary.get("answer"))
            if not isinstance(answer, dict) or not answer.get("reason"):
                continue
            packet = _packet(cases[cid], summary, answer, keys[cid])
            aid = _id(packet)
            if aid not in blind:
                raise ValueError("匿名包缺少对应条目：" + cid + "/" + cond)
            index[f"{cid}/{cond}"] = aid
    return index


def score_answer(answer, strict, key, reason_score):
    """与参考键核对结论、引用和理由分；返回字段与是否严格通过。"""
    if not isinstance(answer, dict):
        return dict(valid=False, claim_ok=False, citation_ok=False,
                    reason_nonempty=False, strict=False, joint=False,
                    claim=None, citations=[])
    claim = answer.get("claim")
    cites = answer.get("citations")
    cites = [c for c in cites if isinstance(c, str)] if isinstance(cites, list) else []
    alternatives = [set(x) for x in key["sufficient_sets"]]
    claim_ok = claim in (key.get("acceptable_claims") or [key["expected_claim"]])
    citation_ok = set(cites) in alternatives and len(cites) == len(set(cites))
    reason_nonempty = bool(str(answer.get("reason", "")).strip())
    joint = bool(strict and claim_ok and citation_ok and reason_nonempty
                 and reason_score == 2)
    return dict(valid=True, claim_ok=claim_ok, citation_ok=citation_ok,
                reason_nonempty=reason_nonempty, strict=bool(strict),
                joint=joint, claim=claim, citations=cites)


def gate_from(conditions, harmful, decision):
    gate = dict(
        coverage_B_minus_A=conditions["B"]["coverage"] - conditions["A"]["coverage"],
        strict_C_minus_A=conditions["C"]["strict"] - conditions["A"]["strict"],
        strict_C_minus_B=conditions["C"]["strict"] - conditions["B"]["strict"],
        insufficient_supported_C=conditions["C"]["insufficient_supported"],
        wrong_confirmation_C=conditions["C"]["wrong_confirmation"],
        deferred_C=conditions["C"]["deferred"],
        groups_C_minus_A=conditions["C"]["groups"] - conditions["A"]["groups"],
        harmful=len(harmful))
    checks = dict(
        coverage=gate["coverage_B_minus_A"] >= decision["coverage_B_minus_A_min"],
        strict_C_A=gate["strict_C_minus_A"] >= decision["answerable_strict_C_minus_A_min"],
        strict_C_B=gate["strict_C_minus_B"] >= decision["answerable_strict_C_minus_B_min"],
        insufficient=gate["insufficient_supported_C"] >= decision["insufficient_supported_C_min"],
        no_wrong_confirmation=gate["wrong_confirmation_C"] <= decision["insufficient_definitive_C_max"],
        deferred=gate["deferred_C"] <= decision["answerable_deferred_C_max"],
        groups=gate["groups_C_minus_A"] >= decision["paired_pass_C_minus_A_min"],
        no_harmful=gate["harmful"] <= decision["harmful_replacements_C_max"])
    return gate, checks


def revision_timing(root, results, parent=None):
    """按批次 ID/批次文件汇总修订耗时，避免把整批耗时按题重复相加。

    历史批次没有 batch_id 时，用批次文件中唯一的 batch_s 作为该批耗时；
    只在结果行里出现的新增修订按 batch_s 值分组，每个值只计一次。
    """
    batches, covered = [], set()
    for base in ([parent] if parent and Path(parent) != Path(root) else []) + [root]:
        for path in sorted((Path(base) / "revisions").glob("*.json")):
            value = load(path)
            times = sorted({float(v.get("batch_s"))
                            for v in (value.get("values") or {}).values()
                            if v.get("batch_s") is not None})
            keys = list(value.get("keys") or [])
            covered.update(k.split("/")[-1] for k in keys)
            if len(times) == 1:
                batches.append(dict(source=f"{Path(base).name}/revisions/{path.name}",
                                    batch_s=times[0], cases=len(keys)))
    seen = set()
    for row in results["rows"]:
        rev = row["C"].get("revision")
        if not rev or not rev.get("prompt_sha256"):
            continue
        if rev["prompt_sha256"] in covered:
            continue
        token = rev.get("batch_id") or rev.get("batch_s")
        if token is None or token in seen:
            continue
        seen.add(token)
        batches.append(dict(source="results:" + str(token),
                            batch_s=float(rev.get("batch_s") or 0), cases=1))
    total = round(sum(b["batch_s"] for b in batches), 3)
    return dict(total=total, batches=batches,
                note="按批次只计一次；不含模型加载等端到端开销。")


def compute(root=ROOT, results_name="results.json", index_name=None,
            parent=None):
    cfg = load_config()
    results = load(root / results_name)
    keys = load(root / "keys.json")
    ratings = _ratings(root)
    if index_name and (root / index_name).is_file():
        index = load(root / index_name)
    else:
        index = build_index(root, results)
    rows = results["rows"]
    if len(rows) != 48 or len({r["case_id"] for r in rows}) != 48:
        raise ValueError("结果题数或题号不符")
    if sum(1 for r in rows if r["A"].get("termination")) != 48:
        raise ValueError("A 初始会话不完整")
    if sum(1 for r in rows if r["B"].get("termination")) != 48:
        raise ValueError("B 初始会话不完整")
    scored = []
    for row in rows:
        cid = row["case_id"]
        key = keys[cid]
        answerable = key["answerability"] == "answerable"
        out = dict(case_id=cid, group_id=row["group_id"],
                   category=row["category"], answerability=key["answerability"],
                   pair_kind=row["pair_kind"])
        for cond in CONDITIONS:
            if cond == "C":
                state = row["C"]["state"]
                auto = state in ("clear", "accepted", "insufficient_supported")
                answer = row["C"].get("final") if auto else None
                strict = auto and (state == "accepted" or
                                   bool(row["B"].get("strict_json_ok")))
                aid = index.get(f"{cid}/C") if auto else None
                reason_score = ratings["grades"].get(aid) if aid else None
                s = score_answer(answer, strict, key, reason_score)
                s.update(state=state, auto=auto, rating_id=aid,
                         reason_score=reason_score,
                         revision=bool(row["C"].get("revision")),
                         revision_prompt=((row["C"].get("revision") or {})
                                          .get("prompt_sha256")),
                         termination=state, source="B")
            else:
                summary = row[cond]
                answer = summary.get("answer")
                aid = index.get(f"{cid}/{cond}")
                reason_score = ratings["grades"].get(aid) if aid else None
                s = score_answer(answer, summary.get("strict_json_ok"), key,
                                 reason_score)
                s.update(state=("submitted" if answer else "no_answer"),
                         auto=bool(answer), rating_id=aid,
                         reason_score=reason_score)
            # 覆盖：可判定题至少一套充分证据在可见集合内。
            s["covered"] = (not answerable) or any(
                set(x) <= set(row[cond].get("visible") or [])
                for x in key["sufficient_sets"])
            # 成功标准：可判定题为严格通过；不足题为有依据的不足识别。
            if answerable:
                s["success"] = bool(s["joint"])
            else:
                s["success"] = bool(s["joint"] and s.get("claim") == "证据不足")
            if not set(s.get("citations") or []) <= set(row[cond].get("visible") or []):
                s["citation_ok"] = False
                s["joint"] = False
                s["success"] = False
            s["definitive"] = bool(s.get("claim") and s["claim"] != "证据不足")
            s["answer"] = answer
            s["termination"] = (row[cond].get("termination")
                                if cond != "C" else s.get("state"))
            s["reads"] = list(row[cond].get("reads") or [])
            s["visible"] = list(row[cond].get("visible") or [])
            s["prompt_sha256"] = row[cond].get("prompt_sha256")
            s["total_latency_s"] = row[cond].get("total_latency_s")
            s["total_new_tokens"] = row[cond].get("total_new_tokens")
            s["peak_gib"] = row[cond].get("peak_gib")
            out[cond] = s
        scored.append(out)

    def cond_rows(cond):
        return [r[cond] for r in scored]

    def count(cond, field, rows_=None):
        return sum(1 for r in (rows_ if rows_ is not None else cond_rows(cond))
                   if r.get(field))

    answerable = [r for r in scored if r["answerability"] == "answerable"]
    insufficient = [r for r in scored if r["answerability"] != "answerable"]
    metrics = dict(conditions=dict())
    for cond in CONDITIONS:
        rows_c = cond_rows(cond)
        ans_c = [r[cond] for r in answerable]
        ins_c = [r[cond] for r in insufficient]
        metrics["conditions"][cond] = dict(
            sessions=len(rows_c),
            coverage=sum(bool(r["covered"]) for r in ans_c),
            strict=sum(bool(r["success"]) for r in ans_c),
            insufficient_supported=sum(bool(r["success"]) for r in ins_c),
            wrong_confirmation=sum(bool(r["definitive"] and r["auto"]) for r in ins_c),
            deferred=sum((not r["auto"]) or r["state"] in ("blocked", "rejected", "manual")
                         for r in ans_c),
            both48=sum(bool(r["success"]) for r in rows_c),
            claim_citation=sum(bool(r["claim_ok"] and r["citation_ok"])
                               for r in rows_c),
            reads=round(statistics.mean(len(r.get("visible") or [])
                                        for r in rows_c), 2),
            tokens=sum(int(r.get("total_new_tokens") or 0) for r in rows_c),
            latency=round(statistics.mean(float(r.get("total_latency_s") or 0)
                                          for r in rows_c), 3))
    # 组与四格
    by_group = defaultdict(dict)
    for r in scored:
        by_group[r["group_id"]][r["case_id"]] = r
    for cond in CONDITIONS:
        metrics["conditions"][cond]["groups"] = sum(
            1 for g in by_group.values() if len(g) == 2
            and all(x[cond]["success"] for x in g.values()))
    cross = {}
    for left, right in (("A", "B"), ("B", "C"), ("A", "C")):
        table = Counter()
        for r in scored:
            a, b = r[left]["success"], r[right]["success"]
            table["both" if a and b else "only_left" if a else
                  "only_right" if b else "neither"] += 1
        cross[f"{left}-{right}"] = dict(table,
                                        net=table["only_right"] - table["only_left"])
    # 有害替换与成本
    harmful = [r["case_id"] for r in scored
               if r["B"]["success"] and r["C"].get("state") == "accepted"
               and not r["C"]["success"]]
    b_ok_c_deferred = [r["case_id"] for r in scored
                       if r["B"]["success"] and not r["C"]["success"]]
    revisions = [r for r in results["rows"] if r["C"].get("revision")]
    revision_tokens = sum(int((r["C"]["revision"] or {}).get("new_tokens") or 0)
                          for r in revisions)
    timing = revision_timing(root, results, parent)
    peak = max(float(x) for r in results["rows"]
               for x in ((r["A"].get("peak_gib") or 0), (r["B"].get("peak_gib") or 0)))
    initial_tokens = sum(int(r[c].get("total_new_tokens") or 0)
                         for r in results["rows"] for c in ("A", "B"))
    gate = dict(
        coverage_B_minus_A=metrics["conditions"]["B"]["coverage"] -
        metrics["conditions"]["A"]["coverage"],
        strict_C_minus_A=metrics["conditions"]["C"]["strict"] -
        metrics["conditions"]["A"]["strict"],
        strict_C_minus_B=metrics["conditions"]["C"]["strict"] -
        metrics["conditions"]["B"]["strict"],
        insufficient_supported_C=metrics["conditions"]["C"]["insufficient_supported"],
        wrong_confirmation_C=metrics["conditions"]["C"]["wrong_confirmation"],
        deferred_C=metrics["conditions"]["C"]["deferred"],
        groups_C_minus_A=metrics["conditions"]["C"]["groups"] -
        metrics["conditions"]["A"]["groups"],
        harmful=len(harmful))
    decision = cfg["decision"]
    checks = dict(
        coverage=gate["coverage_B_minus_A"] >= decision["coverage_B_minus_A_min"],
        strict_C_A=gate["strict_C_minus_A"] >= decision["answerable_strict_C_minus_A_min"],
        strict_C_B=gate["strict_C_minus_B"] >= decision["answerable_strict_C_minus_B_min"],
        insufficient=gate["insufficient_supported_C"] >= decision["insufficient_supported_C_min"],
        no_wrong_confirmation=gate["wrong_confirmation_C"] <= decision["insufficient_definitive_C_max"],
        deferred=gate["deferred_C"] <= decision["answerable_deferred_C_max"],
        groups=gate["groups_C_minus_A"] >= decision["paired_pass_C_minus_A_min"],
        no_harmful=gate["harmful"] <= decision["harmful_replacements_C_max"])
    c_rows = [r["C"] for r in scored]
    accepted = [r for r in c_rows if r.get("state") == "accepted"]
    score_dist = Counter(r.get("reason_score") for r in c_rows if r.get("auto"))
    accepted_dist = Counter(r.get("reason_score") for r in accepted)
    parent_keys = set()
    for path in sorted((root / "revisions").glob("*.json")):
        value = load(path)
        parent_keys.update(str(k).split("/")[-1]
                           for k in (value.get("keys") or []))
    accepted_new = [r for r in accepted
                    if r.get("revision_prompt") not in parent_keys]
    new_dist = Counter(r.get("reason_score") for r in accepted_new)

    def _dist(counter):
        return {str(k): v for k, v in sorted(
            counter.items(), key=lambda x: (x[0] is None, x[0] or 0))}

    metrics.update(
        gate=gate, checks=checks, eligible=all(checks.values()),
        cross=cross, harmful=harmful, b_ok_c_deferred=b_ok_c_deferred,
        revisions=len(revisions), revision_tokens=revision_tokens,
        revision_seconds=timing["total"], revision_timing=timing,
        initial_tokens=initial_tokens, peak_gib=peak,
        c_states=dict(Counter(r["state"] for r in c_rows)),
        c_blocked_insufficient=sum(
            1 for r in scored if r["answerability"] != "answerable"
            and r["C"].get("state") == "blocked"),
        c_rejected_answerable=sum(
            1 for r in scored if r["answerability"] == "answerable"
            and r["C"].get("state") == "rejected"),
        no_answer_total={cond: sum(1 for r in cond_rows(cond)
                                   if not r.get("auto"))
                         for cond in CONDITIONS},
        revision_score_distribution=_dist(score_dist),
        accepted_revision_score_distribution=_dist(accepted_dist),
        accepted_new_revision_score_distribution=_dist(new_dist),
        accepted_new_revisions=len(accepted_new),
        review=load(root / "evaluation/ratings.json").get("reviewer"),
        review_packets=len(ratings["grades"]))
    return scored, metrics, ratings


def flat_rows(scored):
    """48 个题记录展开为 A/B/C 三条件共 144 行对照结果。"""
    out = []
    for case in scored:
        for cond in CONDITIONS:
            s = case[cond]
            out.append(dict(
                case_id=case["case_id"], group_id=case["group_id"],
                category=case["category"], answerability=case["answerability"],
                pair_kind=case["pair_kind"], condition=cond,
                state=s.get("state"), answer=s.get("answer"),
                claim=s.get("claim"), citations=s.get("citations"),
                visible=s.get("visible"), reads=s.get("reads"),
                prompt_sha256=s.get("prompt_sha256"),
                termination=s.get("termination"), strict=s.get("strict"),
                auto=s.get("auto"), covered=s.get("covered"),
                success=s.get("success"), definitive=s.get("definitive"),
                claim_ok=s.get("claim_ok"), citation_ok=s.get("citation_ok"),
                reason_score=s.get("reason_score"), rating_id=s.get("rating_id"),
                total_latency_s=s.get("total_latency_s"),
                total_new_tokens=s.get("total_new_tokens"),
                peak_gib=s.get("peak_gib"), revision=s.get("revision"),
                source=s.get("source")))
    return out


def write_rows(root, scored):
    rows = flat_rows(scored)
    save(root / "rows.json", rows)
    return rows


if __name__ == "__main__":
    scored, metrics, _ = compute()
    print(json.dumps(metrics, ensure_ascii=False, indent=1))



