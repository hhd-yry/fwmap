"""Post-run validation of the frozen R11 proposals. No inference, no grading keys.

The original prompt/trigger and its literal decision stay reproducible. The final
gate recognizes limited paraphrases without accepting arbitrary extra assertions.
"""
import re
from itertools import permutations

if __package__:
    from . import r11_review as review
else:
    import r11_review as review


def _time(p, calc, text):
    """Match the window and receipt independently, not by order of appearance."""
    tag = review.SLOT.search(p["question"])[0]
    lo, hi, actual = re.findall(review.STAMP, " ".join(calc["facts"].values()))
    def stamp(s):
        return re.escape(review.compact(s))
    end = stamp(hi)
    if lo[:10] == hi[:10]:
        end = f"(?:{end}|{stamp(hi[-5:])})"
    tag = "(?:" + re.escape(tag) + ")?"
    window = (r"(?:征集时段公告)?" + tag + r"(?:征集时段|窗口)?(?:自|为)?"
              + stamp(lo) + "至" + end + r"(?:起点与终点均计入|含两端)?")
    receipt = r"(?:交稿回执(?:显示)?)?" + tag + r"(?:交稿(?:时间|时刻)?)?(?:为)?" + stamp(actual)
    conclusion = (r"在(?:征集)?时段内" if calc["claim"] == "在时段内"
                  else r"(?:不在(?:征集)?时段内|在(?:征集)?时段外)")
    return bool(re.fullmatch(r"(?:根据)?(?:" + window + receipt + "|" + receipt + window
                             + r")因此(?:交稿(?:回执|时刻)?|应记为)?" + conclusion, text))


def _grounded(p, calc, proposed):
    text = review.compact(proposed["reason"])
    if p["kind"] == "time":
        return _time(p, calc, text)
    text = re.sub(r"^根据(?:材料|记录)", "", text)
    tag = review.SLOT.search(p["question"])[0]
    text = text.removeprefix(tag + "的")
    return any(text == review.compact("".join(parts) + "因此" + calc["claim"])
               for parts in permutations(calc["facts"].values()))


def recheck(p, answer):
    verdict = review.inspect(p, answer)
    if verdict["status"] == "blocked":
        return verdict
    issues = list(verdict["issues"])
    if p["kind"] == "time" and isinstance(answer, dict) and isinstance(answer.get("reason"), str):
        # Only the reason diagnostic can be replaced. The computed claim, visible
        # ID checks and JSON checks remain mandatory.
        reason_issue = "起止、交稿时间或区间关系待核实"
        if _grounded(p, verdict, answer):
            issues = [issue for issue in issues if issue != reason_issue]
        elif reason_issue not in issues:
            issues.append(reason_issue)
    return dict(verdict, issues=issues, status="flagged" if issues else "clear")


def finalize(row):
    p, first = row["packet"], row["first"]
    check = recheck(p, first)
    proposed = row.get("proposed")
    seen = "revision" in row
    out = dict(row, trigger=row["before"], initial_decision=row["state"],
               before=check, final=first)
    if check["status"] != "flagged":
        state = "kept" if seen and check["status"] == "clear" else check["status"]
        return dict(out, state=state)
    if not seen:
        return dict(out, state="manual")
    after = recheck(p, proposed)
    if after["status"] == "clear" and not _grounded(p, check, proposed):
        after = dict(after, status="flagged", issues=["修订包含无法绑定到已读事实的内容"])
    if after["status"] == "clear":
        return dict(out, state="accepted", final=proposed, after=after)
    return dict(out, state="rejected", after=after)
