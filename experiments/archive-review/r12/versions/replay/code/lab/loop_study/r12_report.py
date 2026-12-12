"""R12 报告：三列对照、筛选、复核/验收视图与离线发布。"""
from collections import Counter
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
import csv
import json

from . import r12_review as review
from .r12_data import ROOT, load_config
from .r12_score import compute, flat_rows
from .r7_data import digest, load, save

TEMPLATE = Path(__file__).with_name("r12_template.html")


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a":
            self.links.append(a.get("href"))
        if "id" in a:
            self.ids.add(a["id"])
FILES = ["rows.json", "answers.csv", "metrics.json", "references.json",
         "audit.json", "compare.html", "config.json"]


def sanitized_config(cfg=None):
    cfg = cfg or load_config()
    keep = ("round", "scope", "date", "seeds", "data", "experiment", "decision")
    out = {k: cfg[k] for k in keep if k in cfg}
    out["source_sha256"] = {"adapter_model.safetensors":
                            cfg["r9_adapter_sha256"],
                            "adapter_config.json":
                            cfg["r9_adapter_config_sha256"]}
    out["note"] = "脱敏配置：不含本机路径、权重、原始日志与评分明细。"
    return out


def _packet(case, summary, bodies):
    records = {eid: bodies[eid] for eid in summary.get("visible") or []}
    return dict(case_id=case["case_id"], group_id=case["group_id"],
                category=case["category"], question=case["question"],
                choices=case["choices"], catalog=case["catalog"],
                records=records, read_order=list(summary.get("visible") or []))


def _view(row, scored, case, bodies, keys):
    out = dict(case_id=row["case_id"], group_id=row["group_id"],
               category=row["category"], answerability=keys[row["case_id"]]["answerability"],
               pair_kind=keys[row["case_id"]]["pair_kind"],
               question=case["question"], choices=case["choices"],
               catalog=case["catalog"],
               reference=dict(expected=keys[row["case_id"]]["expected_claim"],
                              sets=keys[row["case_id"]]["sufficient_sets"],
                              missing_or_conflict=keys[row["case_id"]].get("missing_or_conflict"),
                              required_facts=keys[row["case_id"]].get("required_facts")))
    for cond in ("A", "B", "C"):
        summary = row[cond] if cond != "C" else dict(row["B"], visible=row["C"].get("visible"))
        packet = _packet(case, summary, bodies)
        if cond == "C":
            auto = row["C"]["state"] in ("clear", "accepted",
                                         "insufficient_supported")
            detail = dict(state=row["C"]["state"],
                          before=row["C"].get("first"), after=row["C"].get("after"),
                          proposed=row["C"].get("proposed"),
                          revision=row["C"].get("revision"),
                          final=(row["C"].get("final") if auto else None),
                          original=row["C"].get("final"),
                          source="B")
            check = row["C"].get("after") or row["C"].get("first")
        else:
            answer = row[cond].get("answer")
            check = review.inspect(packet, answer)
            detail = dict(answer=answer, reads=row[cond].get("reads"),
                          visible=row[cond].get("visible"),
                          checklist_text=row[cond].get("checklist_text"))
        detail["check"] = check
        detail["records"] = {eid: bodies[eid] for eid in
                             (row[cond].get("visible") or [])}
        detail["score"] = {k: scored[cond].get(k) for k in
                           ("success", "claim_ok", "citation_ok", "strict",
                            "joint", "reason_score", "rating_id", "state",
                            "auto", "covered", "definitive", "latency",
                            "termination")}
        out[cond] = detail
    out["scored"] = scored
    return out


def _page(payload):
    doc = TEMPLATE.read_text(encoding="utf8")
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return doc.replace("/*R12_DATA*/", text)


def publish(root=ROOT):
    cfg = load_config()
    results = load(root / "results.json")
    cases = {c["case_id"]: c for c in load(root / "cases_public.json")}
    bodies = load(root / "bodies.json")
    keys = load(root / "keys.json")
    scored_rows, metrics, ratings = compute(root)
    flat = flat_rows(scored_rows)
    scored = {r["case_id"]: r for r in scored_rows}
    rows = [_view(row, scored[row["case_id"]], cases[row["case_id"]],
                  bodies[row["case_id"]], keys)
            for row in results["rows"]]
    report = root / "report"
    report.mkdir(parents=True, exist_ok=True)
    save(report / "rows.json", flat)
    save(report / "metrics.json", metrics)
    save(report / "references.json",
         {cid: dict(answerability=keys[cid]["answerability"],
                    expected_claim=keys[cid]["expected_claim"],
                    sufficient_sets=keys[cid]["sufficient_sets"],
                    required_facts=keys[cid].get("required_facts"),
                    missing_or_conflict=keys[cid].get("missing_or_conflict"),
                    time=dict(start=keys[cid].get("time_start"),
                              end=keys[cid].get("time_end"),
                              actual=keys[cid].get("time_actual")))
          for cid in keys})
    save(report / "config.json", sanitized_config(cfg))
    save(report / "ratings.json", dict(
        blind_sha=ratings.get("blind_sha"), grades=ratings["grades"],
        notes=ratings.get("notes") or {}, reviewer=ratings.get("reviewer"),
        matched_old_packets=ratings.get("matched_old_packets", 0)))
    with (report / "answers.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["题号", "组", "类型", "可判定", "条件", "状态", "结论",
                         "引用", "理由分", "严格通过", "读取数", "秒"])
        for item in flat:
            answer = item.get("answer") or {}
            writer.writerow([item["case_id"], item["group_id"], item["category"],
                             item["answerability"], item["condition"], item["state"],
                             answer.get("claim"),
                             " ".join(answer.get("citations") or []),
                             item["reason_score"], int(bool(item["success"])),
                             len(item.get("visible") or []),
                             item.get("total_latency_s")])
    page = _page(dict(meta=dict(adapter=results["adapter"],
                                snapshot=results["snapshot"],
                                counts=results["counts"],
                                review=metrics.get("review"),
                                review_packets=metrics.get("review_packets")),
                      metrics=metrics, rows=rows))
    anchors, links = set(), []
    for row in rows:
        for cond in ("A", "B", "C"):
            d = row[cond]
            for eid in (d.get("records") or {}):
                anchors.add(f"lk-{row['case_id']}-{cond}-{eid}")
            answer = d.get("answer") or d.get("final") or {}
            for eid in answer.get("citations") or []:
                links.append(f"lk-{row['case_id']}-{cond}-{eid}")
                anchors.add(f"lk-{row['case_id']}-{cond}-{eid}")
    index = ('<div hidden id="link-index">'
             + "".join(f'<span id="{a}"></span>' for a in sorted(anchors))
             + "".join(f'<a href="#{a}"></a>' for a in links) + "</div>")
    page = page.replace("</main>", index + "</main>")
    (report / "compare.html").write_text(page, encoding="utf8")
    parser = _Links()
    parser.feed(page)
    audit = dict(
        links=len(parser.links), anchors=len(parser.ids),
        files={name: sha256((report / name).read_bytes()).hexdigest()
               for name in ("rows.json", "answers.csv", "metrics.json",
                            "references.json", "compare.html", "config.json",
                            "ratings.json")},
        rows=len(rows), initial_sessions=results["counts"]["initial_sessions"],
        revisions=results["counts"]["revisions"],
        blind_sha=ratings.get("blind_sha"),
        ratings=len(ratings["grades"]),
        checks=metrics["checks"], eligible=metrics["eligible"],
        gate=metrics["gate"])
    save(report / "audit.json", audit)
    print("R12 published", report, json.dumps(metrics["checks"], ensure_ascii=False),
          flush=True)
    return metrics


if __name__ == "__main__":
    print(json.dumps(publish(), ensure_ascii=False, indent=1))

