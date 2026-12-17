"""读取本机历史运行的显示信息。列表不读取报告正文，选中记录时只读核对顶层报告。"""

from __future__ import annotations

import hashlib
import json
import re
import stat
import tkinter as tk
import unicodedata
from datetime import datetime
from pathlib import Path
from tkinter import ttk

from desk import prefstore
from desk.reportreader import ReportReader
from fwmap import evidencefacts, modelidentity, timing

_MAX_RUN_BYTES = 2 * 1024 * 1024
_MAX_JSON_BYTES = 16 * 1024 * 1024
PREFS_FILE = Path(__file__).with_name("preferences.json")
KNOWN_GOOD_FILE = Path(__file__).with_name("preferences.known-good.json")
_STATUS_TEXT = {
    "completed": "已完成", "partial": "部分完成", "failed": "失败",
    "pending": "待处理", "running": "运行中", "cancelled": "已取消",
    "canceled": "已取消", "stopped": "已停止",
}
_VERDICT_TEXT = {"vulnerable": "成立", "suspected": "疑似",
                 "refuted": "已排除", "unfinished": "未完成"}

_STAGE_TITLES = {"unpack": "解包", "static": "静态分析", "vm": "运行观察",
                 "report": "报告", "model": "模型复核", "doctor": "环境检查"}
_MODE_STAGES = {
    "auto": ("unpack", "static", "vm", "report", "model"),
    "report": ("unpack", "static", "report", "model"),
    "vm": ("unpack", "vm", "report"),
    "doctor": ("doctor",),
    "special": (),
    "offline": (),
}
_STAGE_RULES = {
    "unpack": (("正在解包", "解包"), ("诊断页", "解包完成", "输入已是解包目录", "rootfs")),
    "static": (("四层分析", "静态分析", "端点和链"), ("组件清单", "逐项裁决", "LLM 复核")),
    "vm": (("VM", "虚拟机", "运行检查", "运行观察"),
           ("BusyBox echo 校验通过", "VM 已完成")),
    "report": (("报告",), ("本次首页", "报告：", "[已完成]")),
    "model": (("[llm]", "模型"), ("逐项裁决", "组件清单", "模型复核完成")),
    "doctor": (("检查环境", "环境检查", "MISS"), ("通过", "缺项", "环境检查完成")),
}


def classify_failure(text: str, code: int) -> tuple[str, str]:
    """把失败输出归到用户能行动的类别，并说明已保留什么。"""
    low = (text or "").lower()
    if "unrecognized arguments" in low:
        return ("参数不兼容", "界面与后台参数不一致，任务未启动。")
    if any(k in low for k in ("vmware", "vmrun", "createdirectoryinguest",
                              "虚拟机", "guest tools")):
        return ("环境未就绪", "VM 或 VMware Tools 未就绪；主机报告仍保留，可稍后重试运行检查。")
    if any(k in low for k in ("binwalk", "unsquashfs", "qemu", "7z")):
        return ("依赖缺失", "解包/模拟依赖未安装或不可用；已产出的文件仍保留。")
    if any(k in low for k in ("memoryerror", "out of memory", "cuda out of memory",
                              "显存", "内存不足", "oom")):
        return ("模型资源不足", "显存或内存不足；静态结果仍保留，可关闭其它程序后重试。")
    if "解包" in text:
        return ("输入不支持或解包失败", "已保留诊断页与候选目录，可在「运行日志」查看原因。")
    if code != 0:
        return ("任务未完成", "已保留输出目录与运行日志，可查看已生成的部分结果。")
    return ("", "")


def _plain_path(path: Path, directory=True) -> bool:
    """拒绝符号链接及 Windows 目录联接。"""
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    if directory:
        return stat.S_ISDIR(info.st_mode)
    return stat.S_ISREG(info.st_mode) and info.st_size <= _MAX_RUN_BYTES


def _safe_dir(path: Path) -> bool:
    return (not path.drive.startswith("\\\\")
            and all(_plain_path(p) for p in reversed(path.parents)) and _plain_path(path))


def _display_name(value) -> str:
    if not isinstance(value, str):
        return ""
    tail = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return "".join(c for c in tail if not unicodedata.category(c).startswith("C")).strip()[:100]


def _model_text(llm) -> str:
    if not isinstance(llm, dict):
        return "未记录"

    def concise(name):
        size = re.search(r"(?<!\d)\d+(?:\.\d+)?[bB]\b", name)
        return size[0].upper() if size else name[:32]

    actual = _display_name(llm.get("loaded"))
    configured = _display_name(llm.get("configured"))
    if not actual:
        return f"配置 {concise(configured)}，加载未记录" if configured else "未记录"
    if configured and actual.casefold() != configured.casefold():
        if concise(actual) == concise(configured):
            return f"{actual[:32]}（配置不同）"
        return f"{concise(actual)}（配置 {concise(configured)}）"
    return concise(actual)


def _read_record(folder: Path):
    file = folder / "run.json"
    try:
        if not _plain_path(file, directory=False):
            return None
        with file.open("rb") as stream:
            data = stream.read(_MAX_RUN_BYTES + 1)
        if len(data) > _MAX_RUN_BYTES:
            return None
        run = json.loads(data.decode("utf-8-sig"))
        if not isinstance(run, dict) or not any(
            isinstance(run.get(k), str) and run[k].strip()
            for k in ("input", "mode", "run_id", "status", "started_at")
        ):
            return None
        try:
            started = run.get("started_at")
            if not isinstance(started, str) or len(started) < 16:
                raise ValueError
            dt = datetime.fromisoformat(started)
            stamp, when = dt.timestamp(), dt.strftime("%Y-%m-%d %H:%M")
        except (ValueError, OverflowError, OSError):
            # 文件修改时间仅用于旧记录排序，不冒充运行时间。
            stamp, when = file.lstat().st_mtime, "未记录"
    except (OSError, ValueError, RecursionError):
        return None
    label = _display_name(run.get("input")) or _display_name(folder.name)
    if run.get("input_kind") == "dir":
        # 末级往往只有解包工具的名字，改用归档名，不推断原镜像。
        if label.lower() in ("7z", "rootfs", "binwalk"):
            label = _display_name(folder.name)
        label = f"解包目录 · {label}"
    if run.get("mode") == "rv64-reference":
        label, kind = "RV64 参考板", "参考板"
    elif run.get("mode") == "vm-only":
        kind = "运行检查"
    elif run.get("host_only") is True:
        kind = "主机报告"
    elif run.get("host_only") is False or run.get("mode") == "auto":
        kind = "分析报告"
    else:
        kind = "历史记录"
    imported, exported = run.get("offline_import"), run.get("offline_export")
    exchange = "未记录"
    if isinstance(imported, dict) and imported.get("execution_id"):
        exchange = "已导入结果"
    elif isinstance(exported, dict) and exported.get("bundle_id"):
        exchange = "已导出观察包"
    return stamp, {
        "path": str(folder), "label": label or "未命名", "when": when, "kind": kind,
        "status": _STATUS_TEXT.get(run["status"], "未记录")
                  if isinstance(run.get("status"), str) else "未记录",
        "model": _model_text(run.get("llm")), "exchange": exchange,
    }


def one_record(path: Path) -> dict | None:
    """读取手动选中的归档。无法读取时不推断其状态。"""
    try:
        folder = Path(path).absolute()
        result = _read_record(folder) if _safe_dir(folder) else None
        return result[1] if result else None
    except (OSError, ValueError):
        return None


def record_run_id(path) -> str:
    """读取当前目录 run.json 的运行编号；读取失败返回空串，不猜上一条。"""
    try:
        folder = Path(path).absolute()
        if not _safe_dir(folder):
            return ""
        raw = _read_json_capped(folder / "run.json", _MAX_RUN_BYTES)
        return str(raw.get("run_id") or "") if isinstance(raw, dict) else ""
    except (OSError, ValueError):
        return ""


def _file_digest(path: Path, limit: int):
    try:
        info = path.lstat()
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def record_signature(path):
    """当前目录记录内容的轻量指纹：取不到返回 None，不把未知当相同。"""
    try:
        folder = Path(path).absolute()
        if not _safe_dir(folder):
            return None
        parts = []
        for name in ("run.json", "unpack.json"):
            file = folder / name
            if not file.exists():
                parts.append((name, "missing"))
                continue
            digest = _file_digest(file, _MAX_JSON_BYTES)
            if digest is None:
                return None
            parts.append((name, digest))
        return tuple(parts)
    except (OSError, ValueError):
        return None


def checked_recover_context(folder):
    """列表与详情使用同一套只读校验。返回上下文和可单独显示的警告。"""
    from desk.projectrecord import INVALID_DIRECTORIES, _read_run, directory_list
    try:
        folder = Path(folder).absolute()
        if not _safe_dir(folder):
            return None, INVALID_DIRECTORIES
        run, _ = _read_run(folder)
        if not run:
            return None, INVALID_DIRECTORIES
        entries, _, warning = directory_list(folder, run)
        if not entries:
            return None, warning
        from fwmap import recover
        diag = recover.load_diagnosis(str(folder))
        if diag.get("candidates") != entries or diag.get("run") != run:
            return None, INVALID_DIRECTORIES
    except (OSError, ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        return None, INVALID_DIRECTORIES
    return {"parent": str(folder), "run_id": str(run.get("run_id") or ""),
            "candidates": entries, "diag": diag}, ""


def _children(parent, prefix=""):
    try:
        for entry in parent.iterdir():
            try:
                if entry.name.startswith(prefix) and _plain_path(entry):
                    yield entry
            except OSError:
                continue
    except OSError:
        return


def recent_records(roots, limit=20) -> list[dict]:
    """只枚举已知输出层级，不进入解包目录，不跨链接。"""
    if limit <= 0:
        return []
    rows = {}
    for base in roots:
        try:
            root = Path(base).absolute()
            if not _safe_dir(root):
                continue
        except (OSError, ValueError):
            continue
        for folder in _children(root):
            candidates = (_children(folder, "rv64-ref-") if folder.name == "rv64-assets"
                          else (folder,))
            for path in candidates:
                item = _read_record(path)
                if item:
                    rows[path] = item
    ordered = sorted(rows.values(), key=lambda v: (v[0], v[1]["path"]), reverse=True)
    return [record for _, record in ordered[:limit]]


def _read_json_capped(path: Path, limit=_MAX_JSON_BYTES):
    try:
        info = path.lstat()
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def record_counts(folder) -> dict:
    """静态结果计数：候选/保留/判词分开，未复核不靠相减猜。

    判词文件缺失、JSON 损坏、缺 items、明细无编号或编号重复时，
    判词与未复核一律显示“无法核对”；有效空列表仍得到 0。
    """
    folder = Path(folder)
    report_path = folder / "report.json"
    report_raw = _read_json_capped(report_path) if report_path.is_file() else None
    report_ok = isinstance(report_raw, dict)
    report = report_raw if report_ok else {}
    stats = report.get("stats") if isinstance(report.get("stats"), dict) else {}
    candidates = stats.get("chains") if isinstance(stats.get("chains"), int) else None
    kept = stats.get("kept") if isinstance(stats.get("kept"), int) else None

    verdict_path = folder / "verdicts.json"
    verdict_raw = _read_json_capped(verdict_path) if verdict_path.is_file() else None
    verdict_ok = False
    items = []
    if not verdict_path.is_file():
        verdict_error = "判词文件缺失"
    elif not isinstance(verdict_raw, dict):
        verdict_error = "判词 JSON 不是对象"
    elif "items" not in verdict_raw:
        verdict_error = "判词清单缺失（items）"
    elif verdict_raw.get("items") is None:
        verdict_error = "判词清单为 null"
    elif not isinstance(verdict_raw.get("items"), list):
        verdict_error = "判词清单类型错误"
    elif any(not isinstance(x, dict) for x in verdict_raw["items"]):
        verdict_error = "判词明细不是对象"
    else:
        verdict_ok = True
        verdict_error = ""
        items = list(verdict_raw["items"])
    formal = [x for x in items if not x.get("_independent")]
    independent = [x for x in items if x.get("_independent")]
    ids = [str(x.get("id") or "").strip() for x in formal]
    unnumbered = [x for x in formal if not str(x.get("id") or "").strip()]
    duplicates = sorted({i for i in ids if i and ids.count(i) > 1})

    missing = []
    if not report_ok:
        candidates = kept = None
        missing.append("报告 JSON 缺失或无法读取" if not report_path.is_file()
                       else "报告 JSON 不是对象")
    if not verdict_ok:
        missing.append(verdict_error)
    if unnumbered:
        missing.append(f"{len(unnumbered)} 条判词缺少编号")
    if duplicates:
        missing.append("判词编号重复：" + "、".join(duplicates[:6]))
    if kept is not None and len(formal) > kept:
        missing.append("判词数超过保留数（口径需核对）")
    exact = (verdict_ok and not unnumbered and not duplicates
             and kept is not None and len(formal) <= kept)
    if verdict_ok and kept is None:
        missing.append("保留数缺失，未复核数无法核对")
    status = None
    unknown = None
    unreviewed = None
    gaps = None
    gap_ids = []
    if exact:
        status = {key: 0 for key in _VERDICT_TEXT}
        unknown = 0
        for item in formal:
            key = str(item.get("status") or "")
            if key in status:
                status[key] += 1
            else:
                unknown += 1
        unreviewed = kept - len(formal)
        gap_items = [x for x in formal if x.get("gaps") or x.get("action")]
        gaps = len(gap_items)
        gap_ids = [str(x.get("id")) for x in gap_items[:6]]
    return {"candidates": candidates, "kept": kept,
            "verdicts": len(formal) if exact else None,
            "status": status, "unknown": unknown,
            "independent": len(independent) if verdict_ok else None,
            "unreviewed": unreviewed,
            "gaps": gaps, "gap_ids": gap_ids,
            "missing": missing}


def record_facts(folder) -> dict:
    """当前记录的观察事实与离线导入状态（只读 run.json）。"""
    folder = Path(folder)
    run_raw = _read_json_capped(folder / "run.json", _MAX_RUN_BYTES)
    run = run_raw if isinstance(run_raw, dict) else {}
    facts = evidencefacts.facts_from_run(run) if run else None
    imported = run.get("offline_import") if isinstance(run.get("offline_import"), dict) else {}
    stages = run.get("stages") if isinstance(run.get("stages"), list) else []
    stage_state = {str(s.get("name")): s for s in stages if isinstance(s, dict)}
    vm_ok = (stage_state.get("vm") or {}).get("ok")
    log_ok = (stage_state.get("log_obs") or {}).get("ok")
    offline = ""
    if imported.get("execution_id"):
        offline = f"已导入离线结果（执行 {imported['execution_id'][:12]}…）"
    elif isinstance(run.get("offline_export"), dict):
        offline = "已导出观察包"
    return {"facts": facts, "offline": offline,
            "vm_ok": vm_ok if isinstance(vm_ok, bool) else None,
            "log_ok": log_ok if isinstance(log_ok, bool) else None}


def record_lines(folder) -> list[str]:
    """报告记录页的当前记录摘要：计数、观察事实、计时、专项复核。"""
    folder = Path(folder)
    counts = record_counts(folder)
    facts_info = record_facts(folder)
    run_raw = _read_json_capped(folder / "run.json", _MAX_RUN_BYTES)
    run = run_raw if isinstance(run_raw, dict) else {}
    report_raw = _read_json_capped(folder / "report.json")
    report = report_raw if isinstance(report_raw, dict) else {}
    lines = []
    if counts["candidates"] is not None and counts["kept"] is not None:
        base = (f"静态：候选 {counts['candidates']} · 保留 {counts['kept']}")
        if counts["verdicts"] is not None and counts["status"] is not None:
            s = counts["status"]
            lines.append(
                base + f" · 判词 {counts['verdicts']}"
                f"（成立 {s['vulnerable']} / 疑似 {s['suspected']} / "
                f"已排除 {s['refuted']} / 未完成 {s['unfinished']}）"
                f" · 未复核 {counts['unreviewed']}")
            if counts["unknown"]:
                lines.append(f"判词：另有 {counts['unknown']} 条状态无法归类")
        else:
            reasons = [m for m in counts["missing"]
                       if "判词" in m or "重复" in m]
            lines.append(base + " · 判词/未复核：无法核对"
                         + (f"（{'；'.join(reasons)}）" if reasons else ""))
    else:
        lines.append("静态计数：无法核对（" + "；".join(counts["missing"]) + "）")
    if counts["independent"]:
        lines.append(f"独立检查：{counts['independent']} 条（不计入静态线索）")
    if counts.get("gaps"):
        ids = "、".join(counts["gap_ids"])
        lines.append(f"结论缺口：{counts['gaps']} 条仍缺依据"
                     + (f"（{ids}）" if ids else "") + "，见「判词明细」")
    facts = facts_info.get("facts")
    if facts:
        lines.append("运行观察：" + evidencefacts.summary_text(facts))
        if facts_info.get("offline"):
            lines.append(f"离线状态：{facts_info['offline']}")
        if facts_info.get("vm_ok") is False or facts_info.get("log_ok") is False:
            lines.append("初次运行：VM/日志观察未成功（主机报告保留；"
                         + ("离线结果见上" if facts_info.get("offline") else "尚无离线结果")
                         + "）")
    timing_view = timing.view(run, report)
    lines.append(f"耗时：{timing.ANALYSIS_NAME} {timing_view['analysis_display']}"
                 f" · {timing.HOST_NAME} {timing_view['host_display']}"
                 "（不含事后导入和独立复核）")
    reviews_dir = folder / "reviews"
    found = []
    if reviews_dir.is_dir():
        for path in sorted(reviews_dir.glob("*/review.json"))[:100]:
            data = _read_json_capped(path, _MAX_RUN_BYTES)
            if isinstance(data, dict):
                found.append(data)
    if found:
        submitted = [r for r in found if r.get("status") == "submitted"]
        latest = found[-1]
        latest_timing = timing.view({}, {}, latest)
        lines.append(f"专项复核：{len(found)} 份（已提交 {len(submitted)}）；"
                     f"最新 {latest.get('review_id')} "
                     f"{latest_timing['review_display']}")
    return lines


# 展示层不执行后台任务。各页沿用 App 已有的回调，共用一份当前记录。


INK = "#162b40"
MUTED = "#52687b"
TEAL = "#09695e"
LIGHT = "#f0f4f7"
PAPER = "#ffffff"
LINE = "#d8e2e8"


def _read_setting(reader, path):
    """读不到原始字节时没有可比对的版本，重读不能代替修复。"""
    (value, state, reason), version = reader(path)
    if version is None:
        reason += f"。不会覆盖 {path.name}。请记下输入并关闭简洁版，恢复访问或备份后修复，再重开"
    return (value, state, reason), version


class Workspace:
    def __init__(self, app, roots):
        self.app = a = app
        self.roots = roots
        self.ui = "Microsoft YaHei UI" if a.tk.call("tk", "windowingsystem") == "win32" else "sans-serif"
        self.running = False
        self.pages, self.tabs, self.records = {}, {}, {}
        self.page = ""
        self.current = tk.StringVar(a, "未打开记录")
        self.detail = tk.StringVar(a, "")
        self.log_title = tk.StringVar(a, "还没有任务日志")
        self._history_path = None
        self._confirmed_config = None
        self._confirmed_revision = None
        self._rollback_review = None
        self._last_backup_config = None
        self.backup_window = self.backup_body = None
        self.model_detail_window = None
        self.model_detail_body = None
        self.model_detail_for = ""
        self._record_signature = None
        self.report_reader = ReportReader(self.app)
        self.selected_report = None
        self.ledger_window = None
        self.ledger_body = None
        self.review_note = "选择一份报告后，这里会显示专项复核需要的材料。"
        self.inputs = []
        a.status = tk.StringVar(a, "就绪")
        a.configure(bg=LIGHT)
        style = ttk.Style(a)
        style.configure("Paper.TCheckbutton", background=PAPER, foreground=INK,
                        font=(self.ui, 10))
        style.configure("Report.Treeview", rowheight=max(27, round(a.winfo_fpixels("24p"))),
                        font=(self.ui, 9), background=PAPER, fieldbackground=PAPER, foreground=INK)
        style.map("Report.Treeview", background=[("selected", "#d4eee9")],
                  foreground=[("selected", "#064941")])
        style.configure("Report.Treeview.Heading", font=(self.ui, 9, "bold"))
        header = self.row(a, bg="#112c40")
        self.label(header, "fwmap", 15, "bold", "#8ce3d1").pack(side="left", padx=(22, 25))
        self.label(header, "简洁版", 9, "normal", "#b0c9d7").pack(side="right", padx=20)
        self.body = tk.Frame(a, bg=LIGHT)
        self.body.pack(fill="both", expand=True, padx=18, pady=12)
        self.body.grid_rowconfigure(0, weight=1)
        self.body.grid_columnconfigure(0, weight=1)
        for key, title in (("new", "新任务"), ("history", "报告记录"), ("files", "离线文件"),
                           ("settings", "模型与设置"), ("log", "运行日志")):
            tab = tk.Button(header, text=title, font=(self.ui, 10, "bold"), relief="flat",
                            borderwidth=0, cursor="hand2", padx=14, pady=13, takefocus=True,
                            activebackground="#20435a", activeforeground=PAPER,
                            command=lambda k=key: self.show(k))
            tab.pack(side="left")
            self.tabs[key] = tab
            part = tk.Frame(self.body, bg=LIGHT)
            self.pages[key] = part
        self.new_page(a)
        self.history_page(a)
        self.files_page(a)
        self.settings_page(a)
        self.log_page(a)
        self.footer(a)
        a.target.trace_add("write", self.target_changed)
        a.model.trace_add("write", lambda *_: a._validate_model(quiet=True))
        for v in (a.llm, a.model, a.host_only, a.special_base, a.special_adapter):
            v.trace_add("write", lambda *_: self.preferences(refresh=False))
        for v in (a.model, a.special_base, a.special_adapter):
            v.trace_add("write", self._paths_changed)
        self.preferences()
        self.show("new")
        self.refresh()

    @staticmethod
    def row(parent, pady=0, **options):
        options.setdefault("bg", parent["bg"])
        bar = tk.Frame(parent, **options)
        bar.pack(fill="x", pady=pady)
        return bar

    def card(self, parent, grow=False):
        box = tk.Frame(parent, bg=PAPER, padx=17, pady=12, highlightthickness=1,
                       highlightbackground=LINE)
        box.pack(fill="both" if grow else "x", expand=grow, pady=(0, 8))
        return box

    def label(self, parent, text="", size=9, weight="normal", color=MUTED, **kwargs):
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, bd=0,
                        font=(self.ui, size, weight), anchor="w", justify="left", **kwargs)

    def title(self, parent, text):
        self.label(parent, text, 12, "bold", INK).pack(side="left", fill="x")

    def note(self, parent, text="", **kwargs):
        item = self.label(parent, text, **kwargs)
        item.pack(fill="x", pady=(3, 0))
        item.bind("<Configure>", lambda ev: item.configure(wraplength=max(160, ev.width - 6)))
        return item

    def new_page(self, a):
        page = self.pages["new"]
        card = self.card(page)
        self.title(self.row(card), "选择固件")
        fields = self.row(card, (9, 3))
        a.target = tk.StringVar(a)
        name = ttk.Entry(fields, textvariable=a.target, font=(self.ui, 10), width=18)
        name.pack(side="left", fill="x", expand=True)
        pick = ttk.Button(fields, text="选固件文件…", command=a._choose_file)
        pick.pack(side="left", padx=(8, 6))
        directory = ttk.Button(fields, text="选目录…", command=a._choose)
        directory.pack(side="left")
        self.inputs.extend([name, pick, directory])
        a.hint = self.label(card, color="#ac3529")
        a.cap = self.note(card)

        options = self.card(page)
        self.title(self.row(options), "本次选项")
        opts = self.row(options, (7, 1))
        a.llm, a.host_only = tk.BooleanVar(a), tk.BooleanVar(a)
        for var, caption in ((a.llm, "用本地模型复核"), (a.host_only, "仅生成主机报告")):
            option = ttk.Checkbutton(opts, text=caption, variable=var, style="Paper.TCheckbutton")
            option.pack(side="left", padx=(0, 25))
            self.inputs.append(option)
        m2row = self.row(options, (7, 0))
        m2check = ttk.Checkbutton(
            m2row, text="资源不足时先等待（试用）", variable=a.m2_enabled,
            style="Paper.TCheckbutton", command=a._m2_toggle)
        m2check.pack(side="left")
        self.inputs.append(m2check)
        a.m2_button = ttk.Button(m2row, text="资源状态与等待…", command=a._m2_open_panel)
        a.m2_button.pack(side="left", padx=(10, 0))
        a.m2_status_label = self.label(
            m2row, textvariable=a.m2_compact, color=TEAL, size=8)
        a.m2_status_label.pack(side="left", padx=(12, 0), fill="x", expand=True)
        self.plan = self.note(options, color=TEAL)
        commands = self.row(options, (12, 0))
        a.b_auto = tk.Button(commands, text="一键分析", font=(self.ui, 11, "bold"),
                             fg=PAPER, bg=TEAL, activebackground="#075249", activeforeground=PAPER,
                             disabledforeground="#c0dad9", padx=22, pady=6, bd=0, cursor="hand2",
                             command=lambda: a._start("auto"))
        a.b_auto.pack(side="left")
        a.b_report = ttk.Button(commands, text="完整报告（HTML）", command=lambda: a._start("report"))
        a.b_vm = ttk.Button(commands, text="固件运行检查", command=lambda: a._start("vm"))
        a.b_vm.pack(side="right")
        a.btn_hint = self.note(options)
        self._new_stage_card(page)
        last = self.card(page)
        top = self.row(last)
        self.title(top, "最近记录")
        self.last_link = ttk.Button(top, text="查看全部", command=lambda: self.show("history"))
        self.last_link.pack(side="right")
        a.b_projects_new = ttk.Button(top, text="项目记录…", command=a._show_projects)
        a.b_projects_new.pack(side="right", padx=(0, 6))
        self.recent_list = tk.Frame(last, bg=PAPER)
        self.recent_list.pack(fill="x", pady=(4, 0))
        self.recent_rows = []
        for _ in range(3):
            row = self.row(self.recent_list, (3, 1))
            action = tk.Button(row, text="查看记录", fg=TEAL, bg=PAPER, font=(self.ui, 9, "bold"),
                               relief="flat", borderwidth=0, padx=9, pady=1, cursor="hand2",
                               activeforeground=TEAL, activebackground="#ddf0ed")
            action.pack(side="right", padx=(10, 0))
            detail = self.label(row)
            detail.pack(side="right")
            name = self.label(row, color=INK, width=1, size=10)
            name.pack(side="left", expand=True, fill="x")
            self.recent_rows.append((row, name, detail, action))
        self.row_count = 0
        page.bind("<Configure>", self.fit_rows)

    def _new_stage_card(self, page):
        card = self.card(page)
        self.title(self.row(card), "任务进度")
        self.stage_labels = {}
        for key in ("unpack", "static", "vm", "report", "model", "doctor"):
            line = self.row(card, (2, 0))
            self.label(line, _STAGE_TITLES[key], color=INK, width=12).pack(side="left")
            value = self.label(line, "未开始", weight="bold")
            value.pack(side="left")
            self.stage_labels[key] = value
        self.failure = tk.StringVar(self.app, "")
        self.failure_label = self.note(card, textvariable=self.failure,
                                       color="#ac3529")
        self.log_buffer = ""
        self.stage_mode = ""

    def start_stages(self, mode):
        self.stage_mode = mode
        self.log_buffer = ""
        selected = set(_MODE_STAGES.get(mode, ()))
        self.failure.set("")
        for key, label in self.stage_labels.items():
            label.configure(text="已跳过", fg=MUTED)
        for key in _MODE_STAGES.get(mode, ()):
            label = self.stage_labels[key]
            if key == "model" and not self.app.llm.get():
                label.configure(text="已跳过", fg=MUTED)
            elif key == "vm" and self.app.host_only.get():
                label.configure(text="已跳过", fg=MUTED)
            else:
                label.configure(text="未开始", fg=MUTED)
        for key in _MODE_STAGES.get(mode, ()):
            if self.stage_labels[key].cget("text") == "未开始":
                self._set_stage(key, "进行中")
                break

    def _set_stage(self, key, text):
        label = self.stage_labels.get(key)
        if label is None:
            return
        label.configure(text=text, fg={"完成": TEAL, "进行中": "#1d4ed8",
                                       "未完成": "#ac3529", "已跳过": MUTED}.get(text, MUTED))

    def _advance_stage(self, selected, key):
        idx = selected.index(key)
        if idx + 1 < len(selected):
            nxt = selected[idx + 1]
            if self.stage_labels[nxt].cget("text") == "未开始":
                self._set_stage(nxt, "进行中")

    def _observation_stage(self, key, text, current) -> bool:
        """运行观察消息分三类：明确成功、无适用、未完成。

        旧逻辑把所有“运行观察：”都当完成，连“没有适用项”也显示完成。
        返回 True 表示已处理，不再走通用完成词匹配。
        """
        if "运行观察" not in text:
            return False
        if "没有适用" in text:
            # 无适用项不是完成，也不是失败；即使 VM 检查先报过成功，
            # 日志观察这一项仍应显示为已跳过，而不是“完成”。
            self._set_stage(key, "已跳过")
            return True
        if "未完成" in text or "没做完" in text:
            if current != "已跳过":
                self._set_stage(key, "未完成")
            return True
        if "[+]" in text:
            self._set_stage(key, "完成")
            return True
        if "[i]" in text:
            # “[i] 运行观察：<说明>”表示本次观察未完成，不能算完成。
            if current != "已跳过":
                self._set_stage(key, "未完成")
            return True
        return False

    def on_log(self, text, tag=""):
        self.log_buffer = (self.log_buffer + text)[-40000:]
        if not self.running:
            return
        selected = _MODE_STAGES.get(self.stage_mode, ())
        for key in selected:
            label = self.stage_labels.get(key)
            if label is None or label.cget("text") == "已跳过":
                continue
            starts, dones = _STAGE_RULES.get(key, ((), ()))
            current = label.cget("text")
            if key == "vm" and self._observation_stage(key, text, current):
                if label.cget("text") == "完成":
                    self._advance_stage(selected, key)
                continue
            # 模型复核发生在静态阶段内部，完成标记可能早于“进行中”切换，单独认。
            if key == "model" and self.app.llm.get() \
                    and any(w in text for w in dones) and current != "已跳过":
                self._set_stage(key, "完成")
                continue
            if any(w in text for w in dones) and current in ("进行中", "未开始"):
                self._set_stage(key, "完成")
                self._advance_stage(selected, key)
            elif any(w in text for w in starts) and current == "未开始":
                self._set_stage(key, "进行中")
            if "[!]" in text and label.cget("text") == "进行中" \
                    and any(w in text for w in starts):
                self._set_stage(key, "未完成")

    def finish_stages(self, code):
        partial = False
        if self.stage_mode == "doctor":
            for key in _MODE_STAGES.get("doctor", ()):
                self._set_stage(key, "完成" if code == 0 else "未完成")
            if code != 0:
                partial = True
        else:
            for key in _MODE_STAGES.get(self.stage_mode, ()):
                label = self.stage_labels.get(key)
                if label is None:
                    continue
                if label.cget("text") in ("进行中", "未开始"):
                    # 没有完成证据的阶段不能补成“完成”。
                    self._set_stage(key, "未完成")
                    partial = True
                elif label.cget("text") == "未完成":
                    partial = True
        kept = getattr(self.app, "last_outdir", "") or "（未生成输出目录）"
        if code != 0:
            kind, detail = classify_failure(self.log_buffer, code)
            self.failure.set(f"失败分类：{kind} — {detail}\n"
                             f"已保留：{kept}；可查看：运行日志与已生成的部分结果。")
        elif partial:
            self.failure.set(f"部分阶段未完成 — 已保留：{kept}；"
                             "可查看已完成的阶段和已生成的部分结果，失败原因见运行日志。")
        return self.stage_summary()

    def stage_summary(self):
        return " · ".join(
            f"{_STAGE_TITLES[k]} {self.stage_labels[k].cget('text')}"
            for k in _MODE_STAGES.get(self.stage_mode, ())
            if k in self.stage_labels)

    def history_page(self, a):
        page = self.pages["history"]
        head = self.row(page, (0, 8))
        self.title(head, "报告记录")
        a.b_archive = ttk.Button(head, text="打开已有归档…", command=a._open_archive)
        a.b_archive.pack(side="right")
        ttk.Button(head, text="刷新列表", command=self.refresh).pack(side="right", padx=6)
        a.b_projects = ttk.Button(head, text="项目记录…", command=a._show_projects)
        a.b_projects.pack(side="right", padx=6)
        self.label(head, "选一行查看记录，双击打开报告").pack(side="left", padx=12)
        lower = tk.Frame(page, bg=LIGHT)
        lower.pack(side="top", fill="x", pady=(0, 8))
        sel = self.card(lower)
        self.label(sel, textvariable=self.current, size=10, weight="bold", color=INK).pack(fill="x")
        self.note(sel, textvariable=self.detail)
        self.summary = tk.StringVar(a, "")
        self.note(sel, textvariable=self.summary, color=INK)
        links = self.row(sel, (6, 1))
        a.b_open = ttk.Button(links, text="打开输出目录", command=a._open_out, state="disabled")
        a.b_open.pack(side="left")
        a.b_share = ttk.Button(links, text="导出可分享报告", command=a._share_observation)
        a.b_share.pack(side="left", padx=6)
        self.b_model_detail = ttk.Button(links, text="展开当次模型详情…",
                                         command=self.show_model_detail, state="disabled")
        self.b_model_detail.pack(side="left", padx=6)
        a.b_recover = ttk.Button(links, text="继续主机分析…", command=a._recover, state="disabled")
        a.b_recover.pack(side="right")
        ttk.Separator(sel).pack(fill="x", pady=8)
        review = self.row(sel)
        self.label(review, "日志专项复核", 10, "bold", INK).pack(side="left")
        a.b_special_list = ttk.Button(review, text="查看复核记录…", command=a._show_special_reviews,
                                      state="disabled")
        a.b_special_list.pack(side="right")
        a.b_special = ttk.Button(review, text="用专项模型复核", command=a._special_review,
                                 state="disabled")
        a.b_special.pack(side="right", padx=6)
        a.special_hint = self.note(sel)
        area = tk.Frame(page, bg=LIGHT)
        area.pack(fill="both", expand=True)
        self.columns = ("when", "label", "kind", "status", "model", "exchange")
        self.tree = ttk.Treeview(area, columns=self.columns, show="headings", selectmode="browse",
                                 height=5, style="Report.Treeview")
        scale = max(1., a.winfo_fpixels("1i") / 96)
        fit = min(scale, 1.15)          # 高 DPI 下不把列宽等比放大，避免横向被截断
        for col, title, w in zip(self.columns, ("开始时间", "输入或记录名称", "类型", "状态", "实际加载", "离线文件"),
                                 (130, 180, 75, 75, 140, 100)):
            self.tree.heading(col, text=title, anchor="w")
            self.tree.column(col, width=round(w * fit), stretch=False, minwidth=60)
        scroll = ttk.Scrollbar(area, orient="vertical", command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.select_record)
        self.tree.bind("<Double-Button-1>", self.double_click)
        self.tree.bind("<Return>", self.double_click)

    def files_page(self, a):
        box = self.card(self.pages["files"])
        self.title(self.row(box), "离线文件")
        self.note(box, "仅在需要手动传递虚拟机文件时使用。导出和导入都关联下方这份记录。")
        self.note(box, textvariable=self.current, size=10, weight="bold", color=INK)
        self.note(box, textvariable=self.detail)
        buttons = self.row(box, (12, 0))
        ttk.Button(buttons, text="选择报告记录", command=lambda: self.show("history")).pack(side="left")
        a.b_pack = ttk.Button(buttons, text="导出观察包", command=a._export_observation)
        a.b_pack.pack(side="left", padx=8)
        a.b_attach = ttk.Button(buttons, text="导入观察结果", command=a._import_observation)
        a.b_attach.pack(side="left")
        demo = self.card(self.pages["files"])
        self.title(self.row(demo), "参考板演示")
        self.note(demo, "独立的 RV64 启动演示，有单独的记录。不会使用新任务里选择的固件。")
        a.b_pack_ref = ttk.Button(demo, text="创建 RV64 参考板包", command=a._pack_reference)
        a.b_pack_ref.pack(anchor="w", pady=(9, 0))

    def settings_page(self, a):
        page = self.pages["settings"]
        paths = self.card(page)
        bar = self.row(paths)
        self.title(bar, "模型设置")
        save = ttk.Button(bar, text="保存简洁版设置", command=a._save_cfg)
        save.pack(side="right")
        self.b_save = save
        self.inputs.append(save)
        self.note(paths, "普通复核用于本次任务。专项复核读取已归档的系统日志，最多选读 3 条材料。选择目录仅修改输入，可保存或取消编辑。")
        a.model, a.special_base, a.special_adapter = [tk.StringVar(a) for _ in range(3)]
        for caption, variable, browse in (("普通复核模型", a.model, a._choose_model),
                                           ("专项复核基座", a.special_base, a._choose_special_base),
                                           ("专项适配器", a.special_adapter, a._choose_special_adapter)):
            fields = self.row(paths, (7, 0))
            self.label(fields, caption, color=INK, width=15).pack(side="left")
            path = ttk.Entry(fields, textvariable=variable, width=15)
            path.pack(side="left", fill="x", expand=True)
            chooser = ttk.Button(fields, text="选择…", command=browse)
            chooser.pack(side="left", padx=(6, 0))
            self.inputs.extend((path, chooser))
        a.model_hint = self.note(paths)
        self.base_note = self.note(paths, color=TEAL)
        pref = self.card(page)
        bar = self.row(pref)
        self.title(bar, "当前偏好、回退依据与适用任务")
        self.b_ledger = ttk.Button(bar, text="查看模型台账…", command=self.show_ledger)
        self.b_ledger.pack(side="right")
        self.b_backup_paths = ttk.Button(bar, text="核对回退路径…", command=self.show_backup_paths)
        self.b_backup_paths.pack(side="right", padx=6)
        self.pref_source = self.note(pref, color=TEAL)
        self.pref_plan = self.note(pref, color=INK)
        self.pref_verified = self.note(pref, color=INK)
        self.pref_tasks = self.note(pref, color=INK)
        self.pref_error = self.note(pref, color="#ac3529")
        self.verify_confirm = tk.BooleanVar(a, False)
        self.verify_confirm.trace_add("write", self._confirmation_changed)
        confirm = ttk.Checkbutton(
            pref, variable=self.verify_confirm, style="Paper.TCheckbutton",
            text="我确认当前配置已在本机实际使用成功；记录后只作为回退依据（此步不加载模型）")
        confirm.pack(anchor="w", pady=(6, 0))
        self.inputs.append(confirm)
        actions = self.row(pref, (8, 0))
        self.b_mark = ttk.Button(actions, text="记录为已验证可用", command=self.mark_verified)
        self.b_mark.pack(side="left")
        self.b_rollback = ttk.Button(actions, text="回退到已验证配置",
                                     command=self.rollback_verified)
        self.b_rollback.pack(side="left", padx=6)
        self.b_cancel = ttk.Button(actions, text="取消编辑", command=self.cancel_edit)
        self.b_cancel.pack(side="right")
        self.inputs.extend((self.b_mark, self.b_rollback, self.b_cancel))
        tools = self.card(page)
        bar = self.row(tools)
        self.title(bar, "环境与其他选项")
        a.b_doctor = ttk.Button(bar, text="检查环境", command=lambda: a._start("doctor"))
        a.b_doctor.pack(side="right")
        self.note(tools, "环境检查只核对依赖。勾选普通复核后会同时检查模型路径，不加载权重。")
        params = self.row(tools, (8, 0))
        a.port, a.binary, a.dyn = tk.IntVar(a, value=80), tk.StringVar(a), tk.BooleanVar(a)
        self.label(params, "端口", color=INK).pack(side="left")
        port = ttk.Spinbox(params, from_=80, to=65535, width=7, textvariable=a.port)
        port.pack(side="left", padx=(6, 20))
        self.label(params, "目标二进制", color=INK).pack(side="left")
        binary = ttk.Entry(params, textvariable=a.binary, width=16)
        binary.pack(side="left", padx=6)
        self.label(params, "留空自动选择").pack(side="left")
        self.inputs.extend([port, binary])
        a.chk_dyn = ttk.Checkbutton(tools, variable=a.dyn, style="Paper.TCheckbutton")
        a.chk_dyn.pack(anchor="w", pady=(7, 0))

    def log_page(self, a):
        page = self.pages["log"]
        self.label(page, textvariable=self.log_title, size=11, weight="bold", color=INK).pack(
            fill="x", pady=(0, 9))
        holder = tk.Frame(page, bg=INK)
        holder.pack(fill="both", expand=True)
        a.log = tk.Text(holder, wrap="none", width=30, height=6, padx=12, pady=10, bd=0,
                        font=("Consolas", 10), background="#112536", foreground="#e2e8f0",
                        insertbackground=PAPER, state="disabled")
        ys = ttk.Scrollbar(holder, orient="vertical", command=a.log.yview)
        xs = ttk.Scrollbar(holder, orient="horizontal", command=a.log.xview)
        a.log.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        a.log.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)
        for name, color in (("err", "#fca5a5"), ("ok", "#86efac"),
                            ("info", "#93c5fd"), ("dim", "#a0b6ca")):
            a.log.tag_configure(name, foreground=color)

    def footer(self, a):
        # 等待状态放在各页签之外，不随表单一起锁定。
        self.wait_bar = tk.Frame(a, bg="#e7f5f2", padx=18, pady=6)
        self.wait_message = tk.StringVar(a, "")
        self.cancel_wait = ttk.Button(self.wait_bar, text="取消等待",
                                      command=a._m2_cancel_wait)
        self.cancel_wait.pack(side="right")
        ttk.Button(self.wait_bar, text="资源详情…", command=a._m2_open_panel).pack(
            side="right", padx=8)
        self.label(self.wait_bar, textvariable=self.wait_message, color=TEAL,
                   width=1).pack(side="left", fill="x", expand=True)
        self.foot = self.row(a, bg=PAPER, padx=18, pady=10)
        a.pb = ttk.Progressbar(a, mode="indeterminate")
        a.b_report_open = ttk.Button(self.foot, text="打开报告", command=a._open_report, state="disabled")
        a.b_report_open.pack(side="right")
        a.b_stop = ttk.Button(self.foot, text="停止", command=a._stop, state="disabled")
        a.b_stop.pack(side="right", padx=8)
        self.label(self.foot, textvariable=a.status, color=INK, width=1).pack(fill="x", expand=True)
        self.label(self.foot, textvariable=self.current, width=1).pack(fill="x", expand=True)

    def wait_notice(self, text: str, *, preflight=False):
        self.wait_message.set(text)
        if not text:
            self.wait_bar.pack_forget()
            return
        self.cancel_wait.configure(text="取消预检" if preflight else "取消等待")
        if not self.wait_bar.winfo_manager():
            self.wait_bar.pack(before=self.body, fill="x")

    def show(self, key):
        if self.page and self.page != key:
            self.pages[self.page].grid_remove()
        self.page = key
        self.pages[key].grid(row=0, column=0, sticky="nsew")
        for name, tab in self.tabs.items():
            tab.configure(bg="#235169" if key == name else "#112c40",
                          fg=PAPER if key == name else "#d2dfeb")
        if key == "history" and not self.running:
            self.refresh()
        elif key == "settings":
            self.preferences()
            # 用户主动刷新可核对不同的摘要。同名路径仍需展开全文。
            if self._rollback_review == "refresh" and self._pref_readings[1][0] is not None:
                self._finish_backup_review("回退依据已刷新。请核对摘要，如需回退请再点「回退到已验证配置」。")

    def _current_config(self):
        a = self.app
        return {key: getattr(a, key).get().strip() for key in prefstore.CONFIG_KEYS}

    def _pref_label(self, config):
        model = _display_name(config.get("model")) or "未指定"
        base = _display_name(config.get("special_base"))
        adapter = _display_name(config.get("special_adapter"))
        if base and adapter:
            special = base + " + " + adapter
        elif base or adapter:
            special = "未配齐基座和适配器"
        else:
            special = "未配置"
        return f"普通 {model}；专项 {special}"

    def _apply_config(self, config):
        a = self.app
        cfg = prefstore.clean_config(config)
        a.model.set(cfg["model"])
        a.special_base.set(cfg["special_base"])
        a.special_adapter.set(cfg["special_adapter"])
        self.verify_confirm.set(False)
        self.preferences()

    def _confirmation_changed(self, *_):
        """勾选时记住当时三项路径；取消勾选时清空确认基准。"""
        checked = self.verify_confirm.get()
        self._confirmed_config = self._current_config() if checked else None
        self._confirmed_revision = self._good_revision if checked else None

    def _paths_changed(self, *_):
        """任一实际路径改动后撤销旧确认，必须针对新路径重新勾选。"""
        if self.verify_confirm.get() and self._confirmed_config != self._current_config():
            self.verify_confirm.set(False)

    def show_pref_error(self, message: str) -> None:
        self.pref_error.configure(text=message)

    def clear_pref_error(self) -> None:
        self.pref_error.configure(text="")

    def settings_conflict(self, error):
        """沿用失败后刷新得到的原因，普通版本冲突仍提示用户重读。"""
        if error == prefstore.PREF_CHANGED and self._disk_revision is None:
            return self._pref_readings[0][2]
        if error == prefstore.BASIS_CHANGED and self._good_revision is None:
            return self._pref_readings[1][2]
        return error

    def cancel_edit(self):
        """恢复已保存值；文件不变，普通复核开关不随取消改变。"""
        if self.running:
            return
        (saved, state, reason), self.app._prefs_revision = _read_setting(prefstore.read_preferences, PREFS_FILE)
        if saved is None:
            saved = prefstore.clean_config(getattr(self.app, "_saved_prefs", {}))
            note = "恢复本次会话内存中的设置"
        else:
            self.app._saved_prefs = saved
            note = "恢复已保存的设置"
        self._apply_config(saved)
        if state not in ("", "missing"):
            self.show_pref_error(reason)
            note += f"（{reason}）"
        else:
            self.clear_pref_error()
        self.app.status.set(f"已取消编辑，{note}，未写盘。")

    def mark_verified(self):
        """仅记录勾选时那份三项路径；必须由用户确认已在本机实际使用成功。"""
        if self.running:
            return
        current = self._current_config()
        if not any(current.values()):
            msg = "不能记录为已验证可用：当前没有填写模型路径。"
            self.show_pref_error(msg)
            self.app.status.set(msg)
            return
        if not self.verify_confirm.get():
            msg = "不能记录为已验证可用：请先勾选确认这份配置已在本机实际使用成功。"
            self.show_pref_error(msg)
            self.app.status.set(msg)
            return
        if self._confirmed_config != current:
            self.verify_confirm.set(False)
            msg = ("不能记录为已验证可用：当前三项路径与勾选确认时不一致，"
                   "请重新核对并勾选确认。")
            self.show_pref_error(msg)
            self.app.status.set(msg)
            return
        result = self.app._check_settings(current)
        if not result["ok"]:
            msg = "不能记录为已验证可用：" + prefstore.describe(result) + "。"
            self.show_pref_error(msg)
            self.app.status.set(msg)
            return
        ok, error = prefstore.save_known_good(
            KNOWN_GOOD_FILE, current, basis_kind="user-confirmed", expected=self._confirmed_revision,
            basis_text="用户勾选确认：该配置已在本机实际加载/使用成功（工具未在此步加载模型）")
        if not ok:
            self.preferences()
            if error == prefstore.BASIS_CHANGED:
                self.verify_confirm.set(False)
                msg = f"{self.settings_conflict(error)}，确认后重新勾选。"
            else:
                msg = f"回退依据保存失败：{error}；原依据未改变。"
            self.show_pref_error(msg)
            self.app.status.set(msg)
            return
        self.verify_confirm.set(False)
        self.clear_pref_error()
        self.preferences()
        if (self._pref_readings[1][0] or {}).get("config") == current:
            self._rollback_review = None
        msg = "已记录回退依据（仅记录依据，不改变已保存偏好）；依据：用户勾选确认。"
        warnings = prefstore.describe_warnings(result)
        if warnings:
            msg += "提示：" + warnings
        self.app.status.set(msg)

    def rollback_verified(self):
        """回退到有依据的已验证配置；无依据或目标不可用时保留当前值。"""
        if self.running:
            return
        displayed = self._good_revision
        (snapshot, _, reason), version = _read_setting(prefstore.read_known_good, KNOWN_GOOD_FILE)
        if snapshot is None:
            msg = f"无法回退：{reason}；当前设置保持不变。"
            self.show_pref_error(msg)
            self.app.status.set(msg)
            self.preferences()
            return
        if self._rollback_review:
            # 失败后的自动刷新不等于用户已经看过新值。连点不能越过冲突。
            self.preferences()
            self.show_pref_error(prefstore.BASIS_CHANGED)
            self.app.status.set(prefstore.BASIS_CHANGED)
            return
        target = snapshot["config"]
        if not any(target.values()):
            msg = "无法回退：已验证配置没有模型路径；当前设置保持不变。"
            self.show_pref_error(msg)
            self.app.status.set(msg)
            self.preferences()
            return
        result = self.app._check_settings(target)
        if not result["ok"]:
            msg = ("无法回退：已验证配置已不可用（" + prefstore.describe(result)
                   + "）；当前设置保持不变。")
            self.show_pref_error(msg)
            self.app.status.set(msg)
            self.preferences()
            return
        # 显示、校验与最终写入必须基于同一份回退记录，同时保护偏好文件。
        source = (KNOWN_GOOD_FILE, version if displayed == version else None)
        ok, error = prefstore.save_preferences(
            PREFS_FILE, target, expected=self.app._prefs_revision, source=source)
        if not ok:
            if error == prefstore.BASIS_CHANGED:
                self._rollback_review = "refresh"
            self.preferences()
            if error in (prefstore.BASIS_CHANGED, prefstore.PREF_CHANGED):
                msg = self.settings_conflict(error)
            else:
                msg = f"回退失败：无法写入偏好文件（{error}）；当前已保存值保持不变。"
            self.show_pref_error(msg)
            self.app.status.set(msg)
            return
        self.app._saved_prefs = target
        self._apply_config(target)
        self.clear_pref_error()
        self.preferences()
        basis = snapshot["basis"]
        kind = {"user-confirmed": "用户确认", "simulated": "模拟依据",
                "actual-run": "实际运行"}.get(basis["kind"], basis["kind"])
        self.app.status.set(
            f"已回退到已验证可用配置（{kind}：{basis['text']}）；原版配置未变。")

    def _observe_backup(self, snapshot, version):
        """保留上次可读的完整路径，错误读取不能消除待核对状态。"""
        if self.backup_window is not None and self._good_revision != version:
            self._close_window(self.backup_window)
        self._good_revision = version
        if snapshot is None:
            return
        before, after = self._last_backup_config, snapshot["config"]
        if before and before != after:
            if self._pref_label(before) == self._pref_label(after):
                self._rollback_review = "paths"
            elif not self._rollback_review:
                self._rollback_review = "refresh"
        self._last_backup_config = after

    def preferences(self, *, refresh=True):
        """更新偏好提示并返回同一次读取的已保存路径，供写入冲突时核对。"""
        a = self.app
        m, base, adapter = [x.get().strip() for x in (a.model, a.special_base, a.special_adapter)]
        model = "普通复核关闭"
        if a.llm.get():
            model = ("普通复核拟用 " + _display_name(m)) if m else "普通复核尚未指定模型"
            if m and a.model_hint.cget("foreground") == "#ac3529":
                model = "普通模型路径需要检查，详见「模型与设置」"
            if "偏紧" in a.model_hint.cget("text"):
                model += "（内存偏紧）"
        scope = "仅主机，跳过本机虚拟机" if a.host_only.get() else "按任务配置使用本机虚拟机"
        self.plan.configure(text=f"{scope}   ·   {model}")
        if not (base and adapter):
            self.base_note.configure(text="专项复核需单独配置基座和适配器。")
        elif m and Path(m) == Path(base):
            self.base_note.configure(text="两种复核共用基座。专项复核另配适配器 " + _display_name(adapter))
        else:
            self.base_note.configure(text="专项复核有独立的基座设置。")
        config = (_display_name(base) + " + " + _display_name(adapter)
                  if base and adapter else "尚未配齐基座和适配器")
        a.special_hint.configure(
            text=f"{self.review_note}    ·    当前专项设置（本机） {config}")
        if hasattr(self, "pref_source"):
            ordinary = _display_name(m) if m else "尚未指定"
            special = (config if base and adapter else "尚未配齐基座和适配器")
            switch_note = ("本次普通复核开关：已勾选" if a.llm.get()
                           else "本次普通复核开关：未勾选（关闭）")
            current = {"model": m, "special_base": base,
                       "special_adapter": adapter}
            # 仅输入变化时复用上次读数。打开设置页、取消、保存、记录或回退均重读。
            if refresh or not hasattr(self, "_pref_readings"):
                prefs, self._disk_revision = _read_setting(prefstore.read_preferences, PREFS_FILE)
                backup, version = _read_setting(prefstore.read_known_good, KNOWN_GOOD_FILE)
                self._observe_backup(backup[0], version)
                self._pref_readings = prefs, backup
                # 刷新只更新提示。只有表单已与磁盘一致才可更新保存基准。
                if prefs[0] == current:
                    a._prefs_revision = self._disk_revision
                    a._saved_prefs = prefs[0]
            (saved, saved_state, saved_reason), (snapshot, _, reason) = self._pref_readings
            if saved_state == "missing":
                saved_note = "尚无已保存的简洁版偏好；当前输入来自原版配置或界面输入"
            elif self._disk_revision is None:
                saved_note = saved_reason
            elif saved is None:
                saved_note = f"已保存偏好无法读取（{saved_reason}），当前输入仅本次界面有效"
            elif saved == current:
                saved_note = "三项路径与已保存值一致"
            else:
                saved_note = "三项路径与已保存值不同（尚未保存，仅本次界面有效）"
            if (self._disk_revision is not None
                    and getattr(a, "_prefs_revision", self._disk_revision) != self._disk_revision):
                saved_note += "。偏好文件已变化，请先记下输入，再点「取消编辑」重读"
            self.pref_source.configure(
                text="数据来源：本机设置（当前输入与上次读取的偏好），不是历史记录；"
                     "历史记录请在「报告记录」展开当次模型详情。")
            self.pref_plan.configure(
                text=f"当前偏好：普通复核 {ordinary}；日志专项 {special}；"
                     f"{switch_note}；{saved_note}。")
            if snapshot is None:
                self.pref_verified.configure(
                    text=f"回退依据不可用：{reason}；不能回退。"
                         "保存成功、路径检查通过都不等于已验证可用。")
            else:
                basis = snapshot["basis"]
                kind = {"user-confirmed": "用户确认", "simulated": "模拟依据",
                        "actual-run": "实际运行"}.get(basis["kind"], basis["kind"])
                same = prefstore.clean_config(current) == snapshot["config"]
                target = self._pref_label(snapshot["config"])
                state = "当前界面与已验证配置相同" if same else "当前界面与已验证配置不同"
                self.pref_verified.configure(
                    text=f"回退依据：{target}（{kind}：{basis['text']}；记录于 {basis['recorded_at']}）；"
                         f"已有回退记录，回退时检查路径与任务；{state}。")
            self.pref_tasks.configure(
                text="适用任务：普通复核 → 普通复核模型；日志专项复核 → 专项基座 + R5 适配器；"
                     "归档选读候选 R9 不接日志专项复核。")

            return saved

    def show_backup_paths(self):
        """在独立只读窗口中显示完整路径，区分末级文件夹同名的记录。"""
        self.preferences()
        if self.backup_window is not None:
            self._close_window(self.backup_window)
        snapshot, _, reason = self._pref_readings[1]
        if snapshot is None:
            self.app.status.set(f"无法核对回退路径，{reason}。")
            return
        config = snapshot["config"]
        lines = ["下列路径来自本机上次记录的回退依据。查看不会保存或回退。",
                 "记录时间  " + snapshot["basis"]["recorded_at"]]
        for label, key in zip(("普通模型", "专项基座", "专项适配器"), prefstore.CONFIG_KEYS):
            lines.extend(("", label, config[key] or "未填写"))
        self.backup_window, self.backup_body = self._make_readonly(
            "核对回退路径（只读）", "\n".join(lines))
        self._finish_backup_review("请核对完整路径。如需回退，请再点「回退到已验证配置」。")

    def _finish_backup_review(self, message):
        self._rollback_review = None
        # 两处提示可能已分别被其他操作更新。
        if self.pref_error.cget("text") == prefstore.BASIS_CHANGED:
            self.clear_pref_error()
        if self.app.status.get() == prefstore.BASIS_CHANGED:
            self.app.status.set(message)

    def scope(self, kind):
        a = self.app
        if a.hint.cget("text"):
            a.hint.pack(before=a.cap, fill="x")
        else:
            a.hint.pack_forget()
        # 原始镜像的两个按钮原本走相同入口，只有目录需要区别。
        if kind == "dir":
            a.b_report.pack(side="left", padx=(10, 0))
        else:
            a.b_report.pack_forget()
        a.cap.configure(text={"image": "已选固件镜像。报告包含静态分析和组件信息，漏洞触发验证未接入此入口。",
                              "dir": "已选解包目录。「完整报告」提供逐条技术详情，动态检查选项在「模型与设置」。",
                              "none": "支持 .bin、.img 等镜像，也可以选择已解包的文件夹。"}.get(kind, ""))
        a.btn_hint.configure(text="上面的选项用于报告任务。「固件运行检查」单独使用虚拟机，不加载模型。")

    def target_changed(self, *_):
        a = self.app
        if self.running:
            return
        # 换输入时取消归档选择，杜绝新文件名下显示上一次的成功日志。
        a.last_outdir, a.last_run_id, a.last_mode = "", "", ""
        a.started_at, a.recover_context = 0.0, None
        a._log_clear()
        self.log_title.set("新任务尚未运行")
        self.tree.selection_remove(*self.tree.selection())
        a.status.set("已更换输入，历史报告仍可在「报告记录」查看。" if self._history_path else "新任务尚未运行")
        self._history_path = None
        a._validate()
        self.display_record()

    def show_record_error(self, folder, reason: str) -> None:
        """切到无法读取的记录：立即清空上一条摘要，不沿用任何按钮状态。"""
        self.current.set("当前记录    " + Path(folder).name + "    ·    无法读取")
        self.detail.set(reason)
        self.summary.set("")
        for name in ("b_open", "b_report_open", "b_recover", "b_special",
                     "b_special_list", "b_share", "b_attach", "b_pack"):
            button = getattr(self.app, name, None)
            if button is not None:
                button.configure(state="disabled")
        model_button = getattr(self, "b_model_detail", None)
        if model_button is not None:
            model_button.configure(state="disabled")

    def record_open_failed(self, folder, reason: str, status: str) -> None:
        """手动打开坏记录时，清掉旧记录、列表选择和日志标题。

        只清界面状态，不打开任何报告；取消选择目录不会走到这里，
        因此原选择和日志标题保持不变。
        """
        a = self.app
        a.last_outdir, a.last_run_id, a.last_mode = "", "", ""
        a.started_at, a.recover_context = 0.0, None
        a._log_clear()
        self.log_title.set("记录无法读取")
        self.tree.selection_remove(*self.tree.selection())
        self.refresh()
        self.show_record_error(folder, reason)
        a.status.set(status)

    def _close_window(self, top):
        try:
            top.destroy()
        except tk.TclError:
            pass
        if top is self.model_detail_window:
            self.model_detail_window = self.model_detail_body = None
            self.model_detail_for = ""
        if top is self.backup_window:
            self.backup_window = self.backup_body = None
        if top is self.ledger_window:
            self.ledger_window = self.ledger_body = None

    def _make_readonly(self, title, text, with_ledger=False):
        top = tk.Toplevel(self.app)
        top.title(title)
        top.transient(self.app)
        top.geometry("940x620")
        top.minsize(720, 460)
        top.configure(bg=LIGHT)
        head = self.row(top, bg=LIGHT, padx=14, pady=(12, 6))
        self.label(head, title, 12, "bold", INK).pack(side="left")
        footer = self.row(top, bg=LIGHT, padx=14, pady=10)
        if with_ledger:
            ttk.Button(footer, text="查看模型台账…", command=self.show_ledger).pack(side="left")
        ttk.Button(footer, text="关闭", command=lambda t=top: self._close_window(t)).pack(
            side="right")
        holder = tk.Frame(top, bg=LINE, padx=1, pady=1)
        holder.pack(fill="both", expand=True, padx=14, pady=(0, 6))
        body = tk.Text(holder, wrap="word", font=(self.ui, 10), bg=PAPER, fg=INK,
                       padx=14, pady=12, bd=0, relief="flat", state="normal")
        scroll = ttk.Scrollbar(holder, orient="vertical", command=body.yview)
        body.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        body.pack(side="left", fill="both", expand=True)
        body.insert("1.0", text)
        body.configure(state="disabled")
        top.protocol("WM_DELETE_WINDOW", lambda t=top: self._close_window(t))
        return top, body

    def show_model_detail(self):
        """展开当前记录的只读模型身份；不读取当前设置、不加载模型。"""
        a = self.app
        d = a.last_outdir
        if self.model_detail_window is not None:
            # 重新打开前先关旧窗；读取失败时不能继续显示旧正文。
            self._close_window(self.model_detail_window)
        if self.running or not d:
            return
        # 展开前按磁盘对齐当前记录：同目录内容可能已被替换或损坏。
        self.refresh()
        d = a.last_outdir
        if not d or not one_record(Path(d)):
            a.status.set("当前记录无法读取，未展开模型详情。")
            return
        try:
            text = modelidentity.detail_text(modelidentity.record_model_detail(Path(d)))
        except Exception as exc:                              # noqa: BLE001
            a.status.set(f"无法读取模型详情：{type(exc).__name__}: {exc}")
            return
        title = "当次模型身份（只读） · " + Path(d).name
        top, body = self._make_readonly(title, text, with_ledger=True)
        self.model_detail_window, self.model_detail_body = top, body
        self.model_detail_for = str(d)
        a.status.set("已展开当次模型详情（只读）")

    def show_ledger(self):
        """D4 只读台账：模型、任务、状态与摘要用途。"""
        if self.ledger_window is not None:
            self._close_window(self.ledger_window)
        top, body = self._make_readonly("模型台账（只读）", modelidentity.ledger_text())
        self.ledger_window, self.ledger_body = top, body

    def display_record(self):
        self.report_reader.cancel()
        self.selected_report = None
        self.app.b_report_open.configure(state="disabled", text="打开报告")
        a = self.app
        d = a.last_outdir
        if self.model_detail_window is not None:
            # 重新读取记录后旧详情不再可信；与刷新、切换和读取失败保持一致。
            self._close_window(self.model_detail_window)
        self.current.set("正在读取记录…")
        self.detail.set("")
        self.summary.set("")
        active = None
        error = ""
        if d and not self.running:
            try:
                active = one_record(Path(d))
            except Exception as exc:                          # noqa: BLE001
                error = f"读取记录失败：{type(exc).__name__}: {exc}"
        warning = ""
        if not self.running:
            if active:
                # 同路径内容可能已被替换：运行编号与恢复信息都按当前目录重新核对，
                # 不能只凭路径相同沿用上一条的编号或恢复入口。
                rid = record_run_id(Path(d))
                ctx, warning = checked_recover_context(Path(d))
                a.recover_context = ctx
                a.last_run_id = rid or (ctx.get("run_id") if ctx else "") or ""
            elif d:
                # 当前目录已不可读：失效编号、恢复上下文和列表选择一起撤下。
                a.last_run_id = ""
                a.recover_context = None
                self.tree.selection_remove(*self.tree.selection())
            self._record_signature = record_signature(Path(d)) if active else None
        if active:
            self.current.set(f"当前记录    {active['label']}    ·    {active['when']}    ·    {active['kind']}")
            self.detail.set(f"历史记录 · 普通模型加载    {active['model']}       离线文件    {active['exchange']}"
                            f"       目录    {Path(d).name}")
            try:
                lines = list(record_lines(Path(d)))
                if warning:
                    lines.insert(0, warning)
                self.summary.set("\n".join(lines))
            except Exception as exc:                          # noqa: BLE001
                self.summary.set(f"无法读取该记录的摘要：{type(exc).__name__}: {exc}")
        elif d:
            self.current.set(("任务目录    " if self.running else "当前目录    ") + Path(d).name)
            self.detail.set("任务进行中" if self.running else
                            (error or "此目录没有可读的运行摘要。"))
            self.summary.set("")
        else:
            self.current.set("未打开记录")
            self.detail.set(error or "可在「报告记录」选取历史任务，也可以手动打开归档文件夹。")
            self.summary.set("")
        if not self.running:
            a.b_open.configure(
                state="normal" if active and d and Path(d).is_dir() else "disabled")
            if active:
                # 独立核对报告，可选目录清单损坏时仍可查看有效报告。
                def selected(current):
                    if self.running or a.last_outdir != d:
                        return
                    if current and (not self._record_signature
                                    or dict(self._record_signature)["run.json"] == current.run_sha256):
                        self.selected_report = current
                    a.b_report_open.configure(state="normal" if self.selected_report else "disabled",
                                              text="打开报告")

                self.report_reader.read(Path(d), a._find_report(), selected)
                if self.report_reader.pending:
                    a.b_report_open.configure(text="核对报告中…")
            a.b_recover.configure(
                state="normal" if active and a.recover_context else "disabled")
            self.b_model_detail.configure(state="normal" if active else "disabled")
            a._sync_special_buttons()
            for button in (a.b_share, a.b_attach, a.b_pack):
                button.configure(state="normal" if active else "disabled")
            if active and active["kind"] == "参考板":
                a.b_pack.configure(state="disabled")
            if not active:
                self.review_note = "请选择一份有日志材料的报告"
            elif active["kind"] == "参考板":
                self.review_note = "参考板启动记录不含专项日志"
            elif not any((Path(d) / subdir).is_dir() for subdir in ("observations", "offline/evidence")):
                self.review_note = "当前记录缺少专项材料目录"
            else:
                self.review_note = "只读系统日志，复核时核对来源"
                self.preferences()
                return
            a.b_special.configure(state="disabled")
            a.b_special_list.configure(state="disabled")
            self.preferences()

    def refresh(self):
        if self.running:
            return
        if self.model_detail_window is not None:
            # 刷新时记录内容可能已在同路径变化，旧详情必须关闭。
            self._close_window(self.model_detail_window)
        items = recent_records(self.roots, limit=100)
        self.tree.delete(*self.tree.get_children())
        self.records.clear()
        selected = self.app.last_outdir
        for item in items:
            key = self.tree.insert("", "end", values=tuple(item[k] for k in self.columns))
            self.records[key] = item["path"]
            if selected and Path(selected) == Path(item["path"]):
                self.tree.selection_set(key)
                self.tree.focus(key)
                self.tree.see(key)
        self.row_count = len(items)
        for i, (_, name, detail, action) in enumerate(self.recent_rows):
            if i < len(items):
                item = items[i]
                name.configure(text=item["label"])
                model = f"{item['model']}     ·     " if item["model"] != "未记录" else ""
                detail.configure(text=f"{model}{item['kind']}     ·     {item['when']}     ·     {item['status']}")
                action.configure(text="查看记录", command=lambda d=item["path"]: self.app._use_archive(d))
            else:
                name.configure(text="还没有本地记录，其他位置的归档可以从这里打开。")
                detail.configure(text="")
                action.configure(text="浏览…", command=self.app._open_archive)
        self.fit_rows()
        self.display_record()

    def fit_rows(self, event=None):
        # Reserve one full visible row even when using a high DPI display.
        page = self.pages["new"]
        h = page.winfo_height() - page.winfo_reqheight() + self.recent_list.winfo_reqheight()
        unit = self.recent_rows[0][0].winfo_reqheight() + 4
        count = min(max(1, self.row_count), max(1, h // unit) if page.winfo_height() > 1 else 3)
        for i, (row, *_) in enumerate(self.recent_rows):
            if i < count:
                row.pack(fill="x", pady=(3, 1))
            else:
                row.pack_forget()

    def select_record(self, event=None):
        """选中一行并切换记录；目标已移走/不可读时停止本次操作。

        返回 True 仅表示当前记录确实已切到这一行。坏记录不能先刷新列表、
        再把上一份记录重新选中，否则双击会误打开上一份报告。
        """
        if self.running:
            return False
        selection = self.tree.selection()
        folder = self.records.get(selection[0]) if selection else None
        if not folder:
            return False
        if not one_record(Path(folder)):
            # 先断开当前记录，列表刷新时就不会重新选中上一份 A。
            self.record_open_failed(
                folder,
                "此记录已经移走或不可读；未打开其它记录，请重新选择。",
                "此记录已经移走或不可读，未打开其它记录。")
            return False
        same = bool(self.app.last_outdir
                    and Path(folder) == Path(self.app.last_outdir))
        if not same:
            self.app._use_archive(folder)
        elif record_signature(Path(folder)) != self._record_signature:
            # 同一行内容已变化：按磁盘重新对齐主面板、运行编号、恢复信息与列表。
            self.refresh()
            self.app.status.set("记录已变化，已刷新。请核对后再打开报告。")
            return False
        return bool(self.app.last_outdir
                    and Path(self.app.last_outdir) == Path(folder)
                    and one_record(Path(folder)))

    def double_click(self, event):
        if self.running:
            return "break"
        if event.keysym != "Return" and not self.tree.identify_row(event.y):
            return "break"
        if not self.select_record():
            return "break"
        selected = self.tree.selection()
        if selected and self.app.last_outdir and Path(self.records[selected[0]]) == Path(self.app.last_outdir):
            self.app._open_report()
        return "break"

    def archive_changed(self, folder):
        self._history_path = folder
        self.log_title.set("已打开记录    ·    " + Path(folder).name)
        if self.page != "history":
            self.show("history")
        elif self._update_selected_row(folder):
            self.display_record()
        else:
            self.refresh()

    def _update_selected_row(self, folder):
        """同一路径重新打开时原地更新该行，避免列表仍显示旧模型名。"""
        active = one_record(Path(folder))
        key = next((k for k, path in self.records.items()
                    if Path(path) == Path(folder)), None)
        if active is None or key is None:
            return False
        self.tree.item(key, values=tuple(active[col] for col in self.columns))
        self.tree.selection_set(key)
        self.tree.focus(key)
        self.tree.see(key)
        return True

    def busy(self, running):
        a = self.app
        # 其他入口也会进入忙态。立即撤销旧请求，不能等慢读数返回后再检查。
        if running and (a._m2_prechecking or a.m2.in_wait):
            a._m2_cancel_wait()
        self.running = running
        a._m2_changed()
        self.tree.configure(selectmode="none" if running else "browse")
        for _, _, _, action in self.recent_rows:
            action.configure(state="disabled" if running else "normal")
        for field in self.inputs:
            field.configure(state="disabled" if running else "normal")
        if running:
            a.chk_dyn.configure(state="disabled")
            mode = {"doctor": "检查环境", "vm": "固件运行检查", "report": "报告任务",
                    "auto": "一键分析", "special": "专项复核"}.get(a.last_mode, getattr(a, "offline_label", "任务"))
            self.log_title.set(mode + ("    ·    " + Path(a.last_outdir).name if a.last_outdir else ""))
            self.display_record()
            a.status.set(mode + "进行中")
            self.show("log")
        else:
            a._sync_capability()
            # 等原有完成处理（含错误清理、恢复到父记录）结束后再读归档。
            a.after_idle(self.refresh)
