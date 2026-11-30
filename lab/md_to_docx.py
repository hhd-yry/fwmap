"""把 markdown 转成 docx（够用即可：标题/段落/列表/表格/代码块/粗体）。"""
import re
import sys

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Pt

BOLD = re.compile(r"\*\*(.+?)\*\*")
TOKEN = re.compile(r"\*\*(.+?)\*\*|`([^`]+)`")


def _set_font(run, size=None, mono=False):
    name = "Consolas" if mono else "Microsoft YaHei"
    run.font.name = name
    # 代码块里也会混中文；eastAsia 必须给中文字体，否则渲染器找不到字形会显示乱码
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    if size:
        run.font.size = Pt(size)


def _add_runs(par, text, mono=False):
    pos = 0
    for m in TOKEN.finditer(text):
        if m.start() > pos:
            r = par.add_run(text[pos:m.start()])
            _set_font(r, mono=mono)
        if m.group(1) is not None:
            r = par.add_run(m.group(1))
            _set_font(r, mono=mono)
            r.bold = True
        else:
            r = par.add_run(m.group(2))
            _set_font(r, size=9.5, mono=True)
        pos = m.end()
    if pos < len(text):
        r = par.add_run(text[pos:])
        _set_font(r, mono=mono)


def _split_row(line):
    cells = line.strip().strip("|").split("|")
    return [c.strip() for c in cells]


def convert(md_path, docx_path):
    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "Microsoft YaHei"
    style.font.size = Pt(10.5)
    style.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")

    lines = open(md_path, encoding="utf-8").read().splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        raw = line.rstrip()

        if raw.startswith("```"):
            i += 1
            block = []
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(12)
            r = p.add_run("\n".join(block))
            _set_font(r, size=9, mono=True)
            i += 1
            continue

        if raw.startswith("|") and i + 1 < len(lines) and set(
                lines[i + 1].strip().replace("|", "").replace("-", "")
                .replace(":", "").strip()) == set():
            header = _split_row(raw)
            i += 2
            body = []
            while i < len(lines) and lines[i].startswith("|"):
                body.append(_split_row(lines[i]))
                i += 1
            table = doc.add_table(rows=1, cols=len(header))
            table.style = "Table Grid"
            for j, h in enumerate(header):
                cell = table.rows[0].cells[j]
                cell.text = ""
                _add_runs(cell.paragraphs[0], h)
            for row in body:
                cells = table.add_row().cells
                for j, val in enumerate(row[:len(header)]):
                    cells[j].text = ""
                    _add_runs(cells[j].paragraphs[0], val)
            doc.add_paragraph()
            continue

        if raw.startswith("# "):
            h = doc.add_heading(level=0)
            _add_runs(h, raw[2:].strip())
        elif raw.startswith("## "):
            h = doc.add_heading(level=1)
            _add_runs(h, raw[3:].strip())
        elif raw.startswith("### "):
            h = doc.add_heading(level=2)
            _add_runs(h, raw[4:].strip())
        elif raw.startswith("> "):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(14)
            _add_runs(p, raw[2:].strip())
        elif raw.startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            _add_runs(p, raw[2:].strip())
        elif re.match(r"^\d+\. ", raw):
            # 保留作者写的编号：Word 的 List Number 会跨列表连续编号（1-5 之后接着 6-9）
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(12)
            _add_runs(p, raw.strip())
        elif raw.strip() == "---":
            pass
        elif raw.strip():
            p = doc.add_paragraph()
            _add_runs(p, raw.strip())
        i += 1

    doc.save(docx_path)
    print("written:", docx_path)


if __name__ == "__main__":
    convert(sys.argv[1], sys.argv[2])
