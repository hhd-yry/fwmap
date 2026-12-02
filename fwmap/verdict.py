"""逐项裁决：一条可核对的主张 + 支持/反证 + 状态 + 理由。

这一层不重跑分析、不重新问模型：只读已经保存的裁决文件（`verdict.json`），
把它渲染成能点开原始材料的卡片。重建首页时不允许重新判断。

四种状态（见 任务书 第三节）：
  vulnerable  缺陷成立：关键前提能核对，材料共同证实
  suspected   疑似漏洞：有正面证据，但还差一个会改变结论的事实
  refuted     此条告警已排除：直接反证覆盖了这条告警的对象和条件
  unfinished  未完成研判：输入缺失、解析失败、预算用尽……

内部历史值（CONFIRMED / REFUTED …）保留在 report.json，不在这里改写。
"""
from __future__ import annotations

import html
import json
import os
import re

VULNERABLE = "vulnerable"
SUSPECTED = "suspected"
REFUTED = "refuted"
UNFINISHED = "unfinished"

STATUS_LABEL = {
    VULNERABLE: "缺陷成立",
    SUSPECTED: "疑似漏洞",
    REFUTED: "此条告警已排除",
    UNFINISHED: "未完成研判",
}

ROLE_LABEL = {
    "requirement": "要求",
    "counter": "反证",
    "support": "支持",
    "corroborate": "佐证",
}

REQUIRED = ("id", "claim", "status", "reason", "location")


def validate(v: dict) -> list[str]:
    """返回缺什么；空列表表示这条裁决可渲染。"""
    bad = [k for k in REQUIRED if not v.get(k)]
    if v.get("status") not in STATUS_LABEL:
        bad.append("status(非法值)")
    if not isinstance(v.get("evidence"), list):
        bad.append("evidence(不是列表)")
    elif not v.get("evidence") and v.get("status") in (VULNERABLE, REFUTED):
        # 成立与排除必须有依据；疑似/未完成允许只写缺口
        bad.append("evidence(空)")
    for ev in v.get("evidence") or []:
        if not ev.get("path"):
            bad.append("evidence.path")
            break
    return bad


def load(path: str) -> dict:
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def load_items(path: str, run_id: str = "") -> list[dict]:
    """读裁决清单，兼容两种落盘格式：裸列表（旧）与 {run, items}（新）。

    给了 run_id 且文件里记的是另一次运行，就当作没有——复用输出目录时
    不能把上一轮的裁决带进来。
    """
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if run_id and data.get("run") and str(data["run"]) != str(run_id):
            return []
        items = data.get("items")
        return items if isinstance(items, list) else []
    return []


def save(path: str, v: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(v, fh, ensure_ascii=False, indent=1)


def _loc(v: dict) -> str:
    loc = v.get("location") or {}
    bits = []
    if loc.get("path"):
        bits.append(f"`{loc['path']}`")
    if loc.get("function"):
        bits.append(f"`{loc['function']}`")
    if loc.get("addr"):
        bits.append(f"@ {loc['addr']}")
    if loc.get("stmt"):
        bits.append(f"语句 #{loc['stmt']}")
    return " → ".join(bits) if bits else "（未记录位置）"


def _href(ev: dict) -> str:
    p = str(ev.get("path") or "")
    if ev.get("anchor"):
        return f"{p}#{ev['anchor']}"
    line = ev.get("line")
    return p + (f"#L{line}" if line else "")


def card_markdown(v: dict) -> list[str]:
    """一张结果卡：状态、位置、依据、可核对材料、缺口、用户动作。"""
    label = STATUS_LABEL.get(v.get("status"), v.get("status"))
    lines = [f"> **{label} · {v.get('claim')}**", ">"]
    lines.append(f"> 位置：{_loc(v)}")
    lines.append(f"> 判断依据：{v.get('reason')}")
    evs = v.get("evidence") or []
    if evs:
        links = []
        for ev in evs:
            role = ROLE_LABEL.get(ev.get("role"), ev.get("role") or "材料")
            name = ev.get("id") or role
            links.append(f"[{role} {name}]({_href(ev)})")
        lines.append("> 可核对材料：" + " · ".join(links))
    gaps = v.get("gaps") or []
    if gaps:
        lines.append("> 缺的事实：" + "；".join(str(g) for g in gaps))
    if v.get("coverage"):
        lines.append(f"> 适用范围：{v['coverage']}")
    if v.get("action"):
        lines.append(f"> 用户动作：{v['action']}")
    if v.get("decided_by"):
        lines.append(f"> 判断来源：{v['decided_by']}")
    support = v.get("support") or {}
    if support and not support.get("verified"):
        lines.append("> 材料来源：未核对（手动导入，未能核对本次运行号与程序摘要）")
    return lines


def render_material(src: str, dst: str, title: str = "", transform=None) -> str:
    """把原始材料转成带行号的 HTML，行锚点 `#L12` 可直接定位。

    `transform` 是逐行变换（脱敏用）：只替换行内容，不增删行，锚点不变。
    """
    with open(src, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    lines = text.splitlines()
    if transform is not None:
        lines = [transform(line) for line in lines]
    rows = []
    for i, line in enumerate(lines, 1):
        rows.append(f'<tr><td class="n"><a id="L{i}" href="#L{i}">{i}</a></td>'
                    f"<td><code>{html.escape(line) or '&nbsp;'}</code></td></tr>")
    body = "\n".join(rows)
    page = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>{html.escape(title or os.path.basename(src))}</title>
<style>
 body{{font-family:Consolas,"Microsoft YaHei",monospace;margin:24px auto;max-width:1100px;
      padding:0 18px;background:#fff;color:#1f2937}}
 h1{{font-family:"Microsoft YaHei";font-size:18px}}
 table{{border-collapse:collapse;width:100%}}
 td{{vertical-align:top;padding:1px 6px;font-size:13px}}
 td.n{{width:3em;text-align:right;color:#98a2b3;user-select:none}}
 td.n a{{color:#98a2b3;text-decoration:none}}
 tr:target{{background:#fff7cc}}
 code{{white-space:pre-wrap;word-break:break-all}}
</style></head><body>
<h1>{html.escape(title or os.path.basename(src))}</h1>
<table>{body}</table>
</body></html>"""
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write(page)
    return dst


def _md_inline(text: str) -> str:
    """转义后把反引号变成 <code>，别把 markdown 记号原样留在页面上。"""
    s = html.escape(str(text or ""))
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", s)


def _loc_html(v: dict) -> str:
    loc = v.get("location") or {}
    bits = []
    if loc.get("path"):
        bits.append(f"<code>{html.escape(str(loc['path']))}</code>")
    if loc.get("function"):
        bits.append(f"<code>{html.escape(str(loc['function']))}</code>")
    if loc.get("addr"):
        bits.append("@ " + html.escape(str(loc["addr"])))
    if loc.get("stmt"):
        bits.append("语句 #" + html.escape(str(loc["stmt"])))
    return " → ".join(bits) if bits else "（未记录位置）"


def _card_html(v: dict) -> str:
    label = STATUS_LABEL.get(v.get("status"), v.get("status"))
    links = []
    for ev in v.get("evidence") or []:
        role = ROLE_LABEL.get(ev.get("role"), ev.get("role") or "材料")
        name = html.escape(str(ev.get("id") or role))
        links.append(f'<a href="{html.escape(_href(ev))}">{role} {name}</a>')
    rows = [f'<p><b>位置</b>：{_loc_html(v)}</p>',
            f'<p><b>判断依据</b>：{_md_inline(v.get("reason"))}</p>',
            f'<p><b>可核对材料</b>：{" · ".join(links) or "（无）"}</p>']
    if v.get("gaps"):
        rows.append("<p><b>缺的事实</b>："
                    + _md_inline("；".join(str(g) for g in v["gaps"])) + "</p>")
    if v.get("coverage"):
        rows.append(f'<p><b>适用范围</b>：{_md_inline(v["coverage"])}</p>')
    if v.get("action"):
        rows.append(f'<p><b>用户动作</b>：{_md_inline(v["action"])}</p>')
    if v.get("decided_by"):
        rows.append(f'<p><b>判断来源</b>：{_md_inline(v["decided_by"])}</p>')
    support = v.get("support") or {}
    if support and not support.get("verified"):
        rows.append('<p><b>材料来源</b>：未核对（手动导入，未能核对本次运行号与程序摘要）</p>')
    return (f'<div class="card" id="{html.escape(str(v.get("id") or ""))}">'
            f'<h2>{label} · {_md_inline(v.get("claim"))}</h2>'
            + "".join(rows) + "</div>")


def render_list(vs: list[dict], outdir: str, *, title: str = "逐项裁决",
                demo_note: str = "") -> str:
    """把一批准裁决渲染成一页，便于从首页一次看全。"""
    cards = "\n".join(_card_html(v) for v in vs)
    note = (f'<p class="note"><b>说明</b>：{html.escape(demo_note)}</p>'
            if demo_note else "")
    page = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
 body{{font-family:"Microsoft YaHei",system-ui,sans-serif;max-width:900px;margin:32px auto;
      padding:0 18px;line-height:1.8;color:#1f2937}}
 h1{{font-size:22px;border-bottom:2px solid #e5e7eb;padding-bottom:8px}}
 .card{{border:1px solid #e5e7eb;border-radius:8px;padding:14px 18px;background:#fcfcfd;
      margin:14px 0}}
 .card h2{{font-size:17px;margin:0 0 8px}}
 .note{{background:#fff7ed;border-left:4px solid #f59e0b;padding:8px 12px}}
 code{{background:#f3f4f6;padding:1px 5px;border-radius:4px;font-size:13px}}
 a{{color:#1d4ed8}}
</style></head><body>
<h1>{html.escape(title)}</h1>
{note}
{cards}
</body></html>"""
    path = os.path.join(outdir, "verdicts.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)
    return path


def render_report(v: dict, outdir: str, *, demo_note: str = "") -> dict:
    """从已保存的裁决生成一页报告（不重新判断）。"""
    md = ["# 逐项裁决报告", ""]
    if demo_note:
        md += [f"> **{demo_note}**", ""]
    md += card_markdown(v)
    md += ["", "## 怎么核对", "",
           "卡片里的「可核对材料」直接跳到原始文件的行；材料是只读的，判断不在这里重算。"]
    text = "\n".join(md) + "\n"
    md_path = os.path.join(outdir, "report.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(text)

    note = (f'<p class="note"><b>演示示例</b>：{html.escape(demo_note)}</p>'
            if demo_note else "")
    page = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>逐项裁决报告</title>
<style>
 body{{font-family:"Microsoft YaHei",system-ui,sans-serif;max-width:900px;margin:32px auto;
      padding:0 18px;line-height:1.8;color:#1f2937}}
 h1{{font-size:22px;border-bottom:2px solid #e5e7eb;padding-bottom:8px}}
 .card{{border:1px solid #e5e7eb;border-radius:8px;padding:14px 18px;background:#fcfcfd}}
 .card h2{{font-size:18px;margin:0 0 10px}}
 .note{{background:#fff7ed;border-left:4px solid #f59e0b;padding:8px 12px}}
 code{{background:#f3f4f6;padding:1px 5px;border-radius:4px;font-size:13px}}
 a{{color:#1d4ed8}}
</style></head><body>
<h1>逐项裁决报告</h1>
{note}
{_card_html(v)}
<p class="note">卡片里的「可核对材料」直接跳到原始文件的行；材料是只读的，判断不在这里重算。</p>
</body></html>"""
    html_path = os.path.join(outdir, "report.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    return {"md": md_path, "html": html_path}
