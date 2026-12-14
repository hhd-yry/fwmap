"""fwmap 简洁版界面层：复用原版 fwmap.app 的业务回调，只负责展示。"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from tkinter import filedialog, messagebox

# 包内导入：从仓库根运行 `python -m desk.desktop`，直接执行脚本时也能定位。
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import prefstore
from desk.workspace_ui import Workspace, one_record  # noqa: E402
from fwmap import app  # noqa: E402

PREFS = Path(__file__).resolve().with_name("preferences.json")
KNOWN_GOOD = Path(__file__).resolve().with_name("preferences.known-good.json")
if not (ROOT / "fwmap" / "app.py").is_file():
    raise SystemExit(f"找不到原版 fwmap，请检查安装目录 {ROOT}")


class SimpleApp(app.App):
    """Keep backend callbacks in fwmap. Only present and remember UI state here."""

    def __init__(self):
        self._before_doctor = None
        super().__init__()
        self._saved_prefs = self._current_prefs()
        self.title("fwmap  ·  简洁版")
        scale = max(1., self.winfo_fpixels("1i") / 96)
        width = min(round(1100 * scale), self.winfo_screenwidth() - 36)
        height = min(round(880 * scale), self.winfo_screenheight() - 80)
        self.geometry(f"{width}x{height}")
        self.minsize(min(width, round(900 * scale)), min(height, round(620 * scale)))
        self.workspace.preferences()

    def _build(self):
        self.workspace = Workspace(self, (app.OUT_DIR, Path.home() / "fwmap-out"))

    def _tidy_out(self, hours=1):
        # Browsing should never delete even empty output folders.
        pass

    def _prefill_special(self):
        super()._prefill_special()
        try:
            values = json.loads(PREFS.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(values, dict):
            return
        for key in ("model", "special_base", "special_adapter"):
            if isinstance(values.get(key), str):
                getattr(self, key).set(values[key])

    def _current_prefs(self):
        return {key: getattr(self, key).get().strip()
                for key in prefstore.CONFIG_KEYS}

    def _save_cfg(self):
        values = self._current_prefs()
        result = prefstore.validate_config(values)
        if not result["ok"]:
            msg = ("保存被拒绝：" + prefstore.describe(result)
                   + "；原已保存配置未改变。")
            self.workspace.show_pref_error(msg)
            self.status.set(msg)
            return False
        ok, error = prefstore.save_preferences(PREFS, values)
        if not ok:
            msg = (f"保存失败：无法写入偏好文件（{error}）；"
                   "原已保存配置未改变。")
            self.workspace.show_pref_error(msg)
            self.status.set(msg)
            return False
        self._saved_prefs = values
        self.workspace.clear_pref_error()
        self.workspace.preferences()
        msg = "已保存简洁版的模型路径。原版设置保持不变。"
        warnings = prefstore.describe_warnings(result)
        if warnings:
            msg += "（提示：" + warnings + "）"
        self.status.set(msg)
        return True

    def _special_review(self):
        # 专项复核前先按同一套路径/任务校验；不合格或保存失败时不启动。
        if self.proc:
            super()._special_review()
            return
        result = prefstore.validate_config(self._current_prefs())
        if not result["ok"]:
            msg = ("专项复核未开始：" + prefstore.describe(result)
                   + "；设置未保存。")
            self.workspace.show_pref_error(msg)
            self.status.set(msg)
            return
        super()._special_review()

    def _validate_model(self, quiet=False):
        # Reading history and editing a path should not initialise torch or query the GPU.
        if quiet:
            path = self.model.get().strip()
            ok, reason = app.looks_like_model(path) if path else (True, "未填写普通模型路径")
            self.model_hint.configure(text=("目录可用    " if path and ok else "") + reason,
                                      foreground="#52687b" if ok else "#ac3529")
            self.workspace.preferences()
            return ok
        ok = super()._validate_model(quiet)
        text = self.model_hint.cget("text").split(" · 要用就勾上")[0]
        text = text.replace("可以：", "目录可用    ").replace(
            "内存偏紧，崩了就重试一次或先关掉别的程序", "内存偏紧，运行时可能无法加载")
        self.model_hint.configure(text=text)
        self.workspace.preferences()
        return ok

    def _sync_capability(self):
        super()._sync_capability()
        self.workspace.scope(self._target_kind())

    def _open_archive(self):
        if self.workspace.running or self.proc:
            return
        folder = filedialog.askdirectory(title="打开报告记录（含 run.json 的文件夹）")
        if folder:
            self._use_archive(folder)

    def _use_archive(self, folder):
        if self.workspace.running or self.proc:
            return
        row = one_record(Path(folder))
        if not row:
            self.workspace.record_open_failed(
                folder,
                "未找到可读的本地运行清单，未沿用上一条记录的内容。",
                "此记录无法读取，未打开其它记录。")
            return
        try:
            data = json.loads((Path(folder) / "run.json").read_text(encoding="utf-8-sig"))
            if not isinstance(data, dict):
                raise ValueError("run.json 不是对象")
            run_id = str(data.get("run_id") or "")
        except (OSError, ValueError, AttributeError, TypeError):
            self.workspace.record_open_failed(
                folder,
                "运行清单无法读取，未沿用上一条记录的内容。",
                "此记录无法读取，未打开其它记录。")
            return
        self.last_outdir, self.last_mode, self.last_run_id = str(folder), "archive", run_id
        self.started_at = 0.
        self._log_clear()
        self._log(f"已打开记录    {folder}\n", "dim")
        try:
            report = self._find_report()
        except Exception:                                     # noqa: BLE001
            report = ""
        self.status.set("记录已打开" if report else "已选择记录，这一份没有可打开的报告。")
        self._refresh_recover_state()
        self.workspace.archive_changed(str(folder))

    def _find_report(self):
        if self.last_mode == "special":
            return app.find_run_report(self.last_outdir)
        return super()._find_report()

    def _start(self, mode):
        if self.workspace.running or self.proc:
            return
        if mode in ("auto", "report", "vm", "doctor"):
            self.workspace.start_stages(mode)
        # Environment checks do not generate a report of their own.
        if mode == "doctor":
            self._before_doctor = (self.last_outdir, self.last_mode, self.last_run_id,
                                   self.started_at, self.recover_context)
        super()._start(mode)
        if mode == "doctor" and not self.workspace.running:
            self._before_doctor = None

    def _log(self, text, tag=""):
        super()._log(text, tag)
        workspace = getattr(self, "workspace", None)
        if workspace is not None:
            workspace.on_log(text, tag)

    def _finish(self, code):
        workspace = getattr(self, "workspace", None)
        if workspace is not None and workspace.stage_mode:
            summary = workspace.finish_stages(code)
            if summary and not self.status.get().startswith("专项复核"):
                self.status.set(f"{self.status.get()}｜进度：{summary}")
        if self.last_mode == "doctor" and self._before_doctor:
            self.proc = None
            secs = time.time() - self.started_at
            (self.last_outdir, self.last_mode, self.last_run_id,
             self.started_at, self.recover_context) = self._before_doctor
            self._before_doctor = None
            self._busy(False)
            result = {0: "环境检查完成", 1: "环境有缺项，请查看日志中的 MISS"}.get(
                code, f"环境检查未完成（退出码 {code}）")
            self.status.set(f"{result}，用时 {secs:.0f} 秒。未运行分析或加载模型。")
            self._log(f"\n{result}，用时 {secs:.0f} 秒\n", "ok" if code == 0 else "err")
            self.workspace.display_record()
            return
        super()._finish(code)
        if code == 2 and "unrecognized arguments:" in self.log.get("1.0", "end"):
            self.status.set("界面和后台参数不兼容，任务未启动。详情见「运行日志」。")

    def _busy(self, running):
        # Progress strip is now outside the log page; it stays visible on every tab.
        for b in (self.b_auto, self.b_report, self.b_doctor, self.b_vm,
                  self.b_pack, self.b_attach, self.b_share, self.b_pack_ref,
                  self.b_archive, self.b_recover, self.b_special, self.b_special_list):
            b.configure(state="disabled" if running else "normal")
        self.b_stop.configure(state="normal" if running else "disabled")
        if running:
            self.b_open.configure(state="disabled")
            self.b_report_open.configure(state="disabled")
            self.pb.pack(fill="x", before=self.workspace.foot)
            self.pb.start(12)
        else:
            self.pb.stop()
            self.pb.pack_forget()
            self.b_recover.configure(state="normal" if self.recover_context else "disabled")
            self._sync_special_buttons()
        self.workspace.busy(running)


if __name__ == "__main__":
    os.chdir(ROOT)
    if sys.argv[1:] == ["--check-ui"]:
        # No child process, model inference or VM when checking the launcher.
        window = SimpleApp()
        window.withdraw()
        window.update_idletasks()
        print("fwmap UI OK", list(window.workspace.tabs), len(window.workspace.records))
        window.destroy()
    else:
        SimpleApp().mainloop()
