"""Render and recheck the offline archive report. Standard library only."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse
import json

if __package__:
    from . import r11_review as review
    from .r11_finalize import finalize
else:  # Portable ZIP
    import r11_review as review
    from r11_finalize import finalize


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check(data):
    require(data["adapter"] == "4c7f47a366d57d64f57ea652b5181eb315f5765d8f657add5e8911e63dd0ece6"
            and data["schema"] == 1, "R9 identity")
    summary = {}
    for dataset, prefix, n in [("new48", "hold10", 48), ("trial24", "trial", 24)]:
        rows = [r for r in data["rows"] if r["dataset"] == dataset]
        expected = {f"{prefix}-{i:02d}-{s}" for i in range(1, n//2+1) for s in "ab"}
        require(len(rows) == n and {r["id"] for r in rows} == expected, "missing or duplicate records")
        counts = Counter()
        for r in rows:
            cid, packet = r["id"], r["packet"]
            require(r["group"] == cid[:-2] and list(packet["records"]) == r["reads"]
                    and len(r["reads"]) <= 3, cid + " invalid visibility")
            retry = r.get("revision")
            before = review.inspect(packet, r["first"])
            require((before["status"] == "flagged") == bool(retry), cid + " revision count")
            if retry:
                messages = review.feedback(packet, r["first"], before)
                raw = json.dumps(messages, ensure_ascii=False, separators=(",", ":")).encode()
                require(sha256(raw).hexdigest() == retry["prompt_sha256"], cid + " prompt drift")
                require(isinstance(retry["raw"], str) and 0 <= retry["new_tokens"] <= 160, cid)
            decision = review.decide(packet, r["first"], retry["raw"] if retry else None)
            for key, value in decision.items():
                require(r[key] == value, cid + " " + key)
            if r["first"] is not None:
                require(json.loads(r["first_raw"]) == r["first"], cid + " original drift")
            counts[finalize(r)["state"]] += 1
        initial = counts["clear"] + counts["kept"]
        summary[dataset] = dict(total=n, first_clear=initial, accepted=counts["accepted"],
                                kept=counts["kept"], manual=counts["manual"],
                                rejected=counts["rejected"], blocked=counts["blocked"],
                                final_clear=initial+counts["accepted"])
    require(len(data["rows"]) == 72, "unexpected dataset")
    return summary


def render(data):
    doc = Path(__file__).with_name("r11_template.html").read_text(encoding="utf8")
    summary = check(data)
    rows = [finalize(r) for r in data["rows"]]
    payload = json.dumps(dict(data, rows=rows, summary=summary), ensure_ascii=False, separators=(",", ":"))
    return doc.replace("/*R11_DATA*/", payload.replace("<", "\\u003c").replace(">", "\\u003e")
                       .replace("&", "\\u0026"))


def publish(root, output=None):
    data = json.loads((root / "results.json").read_text(encoding="utf-8-sig"))
    require(sha256((root / "manifest.json").read_bytes()).hexdigest() == data["snapshot"], "manifest drift")
    output = output or root / "report"
    page = render(data)
    output.mkdir(parents=True, exist_ok=True)
    processed = dict(summary=check(data), rows=[finalize(r) for r in data["rows"]])
    for name, text in [("compare.html", page), ("results.json", json.dumps(data, ensure_ascii=False, indent=1)),
                       ("decisions.json", json.dumps(processed, ensure_ascii=False, indent=1))]:
        tmp = output / (name + ".tmp")
        tmp.write_bytes(text.encode("utf8"))
        tmp.replace(output / name)
    print(output, check(data))


def verify(folder):
    data = json.loads((folder / "results.json").read_text(encoding="utf8"))
    doc = (folder / "compare.html").read_text(encoding="utf8")
    require(render(data) == doc, "HTML differs from input")
    processed = json.loads((folder / "decisions.json").read_text(encoding="utf8"))
    require(processed == dict(summary=check(data), rows=[finalize(r) for r in data["rows"]]), "final drift")
    print("R11 verified 72 decisions and HTML", check(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="folder containing compare.html and results.json")
    verify(parser.parse_args().folder)
