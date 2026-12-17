"""fwmap 简洁版界面层：复用原版 fwmap.app 的业务回调，只负责展示。"""
from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox

# 包内导入：从仓库根运行 `python -m desk.desktop`，直接执行脚本时也能定位。
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import prefstore, resourcestate as rs
from desk.m2flow import M2FlowController, result_manifest
from desk.pathhint import PathHint
from desk.projectrecord import classify_import_text, readable_report
from desk.reportreader import ReportReader, small_snapshot
from desk.workspace_ui import Workspace, checked_recover_context, one_record, record_signature  # noqa: E402
from fwmap import app  # noqa: E402

PREFS = Path(__file__).resolve().with_name("preferences.json")
KNOWN_GOOD = Path(__file__).resolve().with_name("preferences.known-good.json")
if not (ROOT / "fwmap" / "app.py").is_file():
    raise SystemExit(f"找不到原版 fwmap，请检查安装目录 {ROOT}")


class SimpleApp(app.App):
    """Keep backend callbacks in fwmap. Only present and remember UI state here."""

    def __init__(self):
        self._before_doctor = None
        self._path_hint = None
        super().__init__()
        self._saved_prefs = self._current_prefs()
        self.title("fwmap  ·  简洁版")
        scale = max(1., self.winfo_fpixels("1i") / 96)
        width = min(round(1100 * scale), self.winfo_screenwidth() - 36)
        height = min(round(880 * scale), self.winfo_screenheight() - 80)
        self.geometry(f"{width}x{height}")
        self.minsize(min(width, round(900 * scale)), min(height, round(620 * scale)))
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.workspace.preferences()

    def _build(self):
        self.m2 = M2FlowController(
            on_update=self._m2_changed,
            can_start=self._m2_can_start)
        self.m2_enabled = tk.BooleanVar(self, False)
        self.m2_compact = tk.StringVar(
            self, "资源：未检查（实机只读；等待试用关闭）")
        self.m2_panel = None
        # 保存证据与用户点击查看分开，隐藏面板仅撤回尚未执行的打开请求。
        self._m2_result_reader = ReportReader(self)
        self._m2_view_reader = ReportReader(self)
        self._m2_timer = None
        self._m2_skip_preflight = False
        self._m2_track_next = False
        self._m2_track_started_at = 0.0
        self._m2_output_at_start = None
        self._m2_config_snapshot = {}
        self._m2_form_states = {}
        self._m2_probe = None
        self._m2_probe_report = None
        self._m2_read_kind = ""
        self._m2_poll_id = None
        self._m2_check_queue = None
        self._m2_check_request = None
        self._m2_check_thread = None
        self._m2_manual_async = False
        self._m2_block_reason = ""
        self._m2_closing = False
        self._stop_pending = False
        self._offline_log_mark = 0
        self.project_panel = None
        self.workspace = Workspace(self, (app.OUT_DIR, Path.home() / "fwmap-out"))

    def _tidy_out(self, hours=1):
        # Browsing should never delete even empty output folders.
        pass

    def _prefill_special(self):
        super()._prefill_special()
        (values, _, _), self._prefs_revision = prefstore.read_preferences(PREFS)
        if values is not None:
            for key, value in values.items():
                getattr(self, key).set(value)

    def _browse_setting(self, variable, title):
        # 与手动输入共用路径变更回调。选择目录不能提前覆盖可取消的已保存值。
        folder = filedialog.askdirectory(title=title, parent=self)
        if folder:
            variable.set(folder)
            self.status.set("已选择目录。可保存简洁版设置，或取消编辑恢复原值。")

    def _choose_model(self):
        self._browse_setting(self.model, "选择普通复核模型目录")

    def _choose_special_base(self):
        self._browse_setting(self.special_base, "选择专项基座目录")

    def _choose_special_adapter(self):
        self._browse_setting(self.special_adapter, "选择专项适配器目录")

    def _current_prefs(self):
        return {key: getattr(self, key).get().strip()
                for key in prefstore.CONFIG_KEYS}

    def _m2_busy(self):
        return bool(getattr(self, "proc", None)
                    or getattr(getattr(self, "workspace", None), "running", False))

    def _on_close(self):
        """关闭主窗口前撤销等待/定时器，避免销毁后还自动启动任务。"""
        if self._m2_busy() and not messagebox.askyesno(
                "只关闭窗口？",
                "当前任务尚未结束。关闭窗口后，任务可能继续在后台运行。\n"
                "若要停止任务，请选“否”，点「停止」并等待结束。\n\n仍要只关闭窗口吗？",
                default=messagebox.NO, parent=self):
            return
        self._m2_closing = True
        self._m2_discard_sample()
        self._m2_probe = None
        try:
            if self.m2.in_wait:
                self.m2.cancel_wait()
        except Exception:  # noqa: BLE001
            pass
        self._m2_stop_timer()
        self.destroy()

    def _m2_lock_form(self, locked):
        workspace = getattr(self, "workspace", None)
        if workspace is None:
            return
        if locked:
            if not self._m2_form_states:
                for field in workspace.inputs:
                    try:
                        self._m2_form_states[field] = str(field.cget("state"))
                    except Exception:  # noqa: BLE001
                        continue
            for field in workspace.inputs:
                try:
                    field.configure(state="disabled")
                except Exception:  # noqa: BLE001
                    pass
        else:
            # 忙态拥有输入框的控制权，不能用预检前的快照覆盖它。
            if workspace.running:
                self._m2_form_states.clear()
                return
            for field, state in self._m2_form_states.items():
                try:
                    field.configure(state=state)
                except Exception:  # noqa: BLE001
                    pass
            self._m2_form_states = {}

    def _m2_unlock_form(self):
        self._m2_lock_form(False)

    def _m2_snapshot_config(self, mode):
        # Spinbox 可以临时为空。直接读取原值，避免 IntVar 截断小数。
        port = str(self.getvar(str(self.port))).strip()
        if not (port.isascii() and port.isdecimal() and len(port) <= 5
                and 1 <= int(port) <= 65535):
            return None
        return {
            "mode": mode,
            "target": self.target.get().strip(),
            "model": self.model.get().strip(),
            "llm": bool(self.llm.get()),
            "host_only": bool(self.host_only.get()),
            "dyn": bool(self.dyn.get()),
            "binary": self.binary.get().strip(),
            "port": int(port),
        }

    def _m2_config_matches(self, snapshot):
        if not snapshot or snapshot.get("mode") != self.m2.task_mode:
            return False
        return snapshot == self._m2_snapshot_config(snapshot["mode"])

    def _m2_can_start(self):
        """控制器启动前最后一道检查：忙/配置变/目标模型失效都不启动。"""
        if self._m2_busy():
            self._m2_block_reason = "busy"
            return False
        snapshot = self._m2_config_snapshot
        if not snapshot or not self._m2_config_matches(snapshot):
            self._m2_block_reason = "config"
            return False
        if not self._m2_tracking_applicable(snapshot["mode"]):
            self._m2_block_reason = "invalid"
            return False
        self._m2_block_reason = ""
        return True

    def _check_settings(self, values):
        """以本次校验的目录结果更新提示，旧后台检查即便路径相同也应失效。"""
        result = prefstore.validate_config(values)
        hint = result.get("model_hint")
        if hint is not None and values["model"] == self.model.get().strip():
            if self._path_hint is not None:
                self._path_hint.cancel()
            self._display_path_hint(values["model"], *hint)
        return result

    def _save_cfg(self):
        values = self._current_prefs()
        result = self._check_settings(values)
        if not result["ok"]:
            msg = ("保存被拒绝：" + prefstore.describe(result)
                   + "；原已保存配置未改变。")
            self.workspace.show_pref_error(msg)
            self.status.set(msg)
            return False
        ok, error = prefstore.save_preferences(PREFS, values, expected=self._prefs_revision)
        if not ok:
            saved = self.workspace.preferences()
            if error == prefstore.PREF_CHANGED and saved == values:
                self.workspace.clear_pref_error()
                self.status.set("磁盘已保存相同的三项路径，未重复写入。")
                return True
            msg = (self.workspace.settings_conflict(error) if error == prefstore.PREF_CHANGED else
                   f"保存失败：无法写入偏好文件（{error}）；原已保存配置未改变。")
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
        result = self._check_settings(self._current_prefs())
        if not result["ok"]:
            msg = ("专项复核未开始：" + prefstore.describe(result)
                   + "；设置未保存。")
            self.workspace.show_pref_error(msg)
            self.status.set(msg)
            return
        super()._special_review()

    def _display_path_hint(self, path, ok, reason):
        if self.model.get().strip() != path:
            return
        self.model_hint.configure(text=("目录可用    " if path and ok else "") + reason,
                                  foreground="#ac3529" if ok is False else "#52687b")
        self.workspace.preferences(refresh=False)

    def _validate_model(self, quiet=False):
        if quiet:
            if self._path_hint is None:
                self._path_hint = PathHint(self, self._display_path_hint)
            self._path_hint.request(self.model.get().strip(), app.looks_like_model)
            return
        if self._path_hint is not None:
            self._path_hint.cancel()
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

    def _use_archive(self, folder) -> bool:
        if self.workspace.running or self.proc:
            return False
        row = one_record(Path(folder))
        if not row:
            self.workspace.record_open_failed(
                folder,
                "未找到可读的本地运行清单，未沿用上一条记录的内容。",
                "此记录无法读取，未打开其它记录。")
            return False
        try:
            data = json.loads((Path(folder) / "run.json").read_text(encoding="utf-8-sig"))
            if not isinstance(data, dict):
                raise ValueError("run.json 不是对象")
            run_id = str(data.get("run_id") or "")
        except (OSError, ValueError, AttributeError, TypeError, RecursionError):
            self.workspace.record_open_failed(
                folder,
                "运行清单无法读取，未沿用上一条记录的内容。",
                "此记录无法读取，未打开其它记录。")
            return False
        self.last_outdir, self.last_mode, self.last_run_id = str(folder), "archive", run_id
        self.started_at = 0.
        self._log_clear()
        self._log(f"已打开记录    {folder}\n", "dim")
        try:
            report = self._find_report()
        except Exception:                                     # noqa: BLE001
            report = ""
        self.status.set("记录已打开" if report else "已选择记录，这一份没有可打开的报告。")
        self.workspace.archive_changed(str(folder))
        return (self.last_outdir == str(folder) and self.last_run_id == run_id
                and one_record(Path(folder)) is not None)

    def _refresh_recover_state(self):
        """简洁版仅允许整份清单通过核对后显示目录选择入口。"""
        ctx, warning = (checked_recover_context(self.last_outdir)
                        if self.last_outdir else (None, ""))
        self.recover_context = ctx
        self.b_recover.configure(state="normal" if ctx and not self._m2_busy() else "disabled")
        if warning:
            self.status.set(warning)
        return ctx or {}

    def _recover(self):
        if self._m2_busy() or not self.last_outdir:
            return
        signature = record_signature(self.last_outdir)
        if not signature or signature != self.workspace._record_signature:
            self.recover_context = None
            self.b_recover.configure(state="disabled")
            self.status.set("目录清单已变化或无法读取，请刷新后重新选择记录。")
            return
        super()._recover()

    def _find_report(self):
        if self.last_mode == "archive" and self.last_outdir:
            folder = Path(self.last_outdir)
            return readable_report(folder) if one_record(folder) else ""
        if self.last_mode == "special":
            return app.find_run_report(self.last_outdir)
        return super()._find_report()

    def _open_report(self):
        """只打开选中时核对过的报告，不重新寻找替代文件。"""
        if self._m2_busy() or not self.last_outdir:
            return
        w = self.workspace
        if w.report_reader.pending:
            return
        folder = Path(self.last_outdir)
        original = w.selected_report

        def row_matches():
            selection = w.tree.selection()
            return not selection or Path(w.records.get(selection[0], "")) == folder

        def checked(current):
            if self._m2_busy() or w.selected_report is not original or not self.last_outdir:
                return
            self.b_report_open.configure(text="打开报告")
            if (original is None or current != original or Path(self.last_outdir) != folder
                    or not row_matches() or self._find_report() != original.path):
                w.selected_report = None
                self.b_report_open.configure(state="disabled")
                self.status.set("报告或记录已变化，未打开文件。请刷新「报告记录」后重新核对。")
                return
            self.b_report_open.configure(state="normal")
            self._open_path(original.path)

        # 点击按钮可能早于行选中回调。手动打开的外部目录可以不在最近列表中。
        if not row_matches():
            self.status.set("所选行已改变，请核对当前记录后再打开报告。")
            return
        if original is None:
            checked(None)
            return
        w.report_reader.read(folder, self._find_report(), checked)
        if w.report_reader.pending:
            self.b_report_open.configure(state="disabled", text="核对报告中…")

    def _start(self, mode):
        if self.workspace.running or self.proc:
            if self._m2_skip_preflight:
                self._m2_skip_preflight = False
                self._m2_track_next = False
            return
        if self._m2_prechecking:
            self.status.set("预检正在进行，重复点击不会再次开始。")
            return
        if self._m2_read_kind == "refresh" and not self.m2.in_wait:
            self._m2_discard_sample()
        if self._m2_skip_preflight:
            # 等待/直接开始路径已经获准：不再二次预检，只启动一次。
            self._m2_skip_preflight = False
            self._m2_stop_timer()
            self._m2_track_next = True
            self._m2_track_started_at = time.time()
        else:
            if self.m2.in_wait:
                self._m2_open_panel()
                if self.m2.task_mode is None:
                    self.status.set("正在演练等待；请先取消等待后再启动任务。")
                else:
                    self.status.set("正在等待资源；请先继续/取消等待，或点“直接开始任务”。")
                return
            self.m2.clear_finished_wait()
            self._m2_track_next = False
            if self._m2_should_gate(mode):
                self._m2_preflight(mode)
                return
        # 预检和等待都可取消，保留上次结果直到真正走到启动入口。
        self._m2_result_reader.cancel()
        self._m2_view_reader.cancel()
        self.m2.clear_results()
        if mode in ("auto", "report", "vm", "doctor"):
            self.workspace.start_stages(mode)
        # Environment checks do not generate a report of their own.
        if mode == "doctor":
            self._before_doctor = (self.last_outdir, self.last_mode, self.last_run_id,
                                   self.started_at, self.recover_context)
        super()._start(mode)
        self._m2_changed()
        if mode == "doctor" and not self.workspace.running:
            self._before_doctor = None

    def _log(self, text, tag=""):
        super()._log(text, tag)
        workspace = getattr(self, "workspace", None)
        if workspace is not None:
            workspace.on_log(text, tag)

    def _finish(self, code):
        track = bool(getattr(self, "_m2_track_next", False))
        track_pid = getattr(getattr(self, "proc", None), "pid", None)
        # 父窗口收尾时会从磁盘重读编号。先固定原任务目录与已知编号。
        bound = self._m2_output_at_start
        self._m2_output_at_start = None
        expected_dir = self.last_outdir
        # 普通任务直到收尾才从清单取得编号，启动前保存的编号属于旧记录。
        expected_id = self.last_run_id if bound is None else ""
        if track:
            self._m2_track_next = False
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
        if track:
            task_id = self.last_run_id
            if (self.last_outdir != expected_dir
                    or (expected_id and task_id != expected_id)
                    or (bound and (bound[0] != expected_dir or bound[1] == task_id))):
                task_id = ""
            self._m2_finish_task(code, track_pid, track, task_id=task_id)
        self._m2_changed()

    # ------------------------------------------------------------ 资源等待（M2）
    @property
    def _m2_prechecking(self):
        return self._m2_probe is not None

    def _m2_notice(self):
        if self._m2_prechecking:
            return "资源预检中，隐藏后仍会继续"
        ctrl = self.m2
        if not ctrl.in_wait:
            return ""
        if ctrl.session.action is rs.WaitAction.PAUSED:
            return "已暂停检查，隐藏不会恢复"
        if ctrl.session.action is rs.WaitAction.LIMIT:
            return "已到上限，自动检查已停止"
        if ctrl.task_mode is None:
            return "等待演练中，不会启动任务"
        return "资源等待中，隐藏后达标仍会自动开始"

    def _m2_changed(self):
        if not hasattr(self, "m2"):
            return
        self._m2_update_compact()
        if hasattr(self, "workspace"):
            self.workspace.wait_notice(self._m2_notice(), preflight=self._m2_prechecking)
        panel = getattr(self, "m2_panel", None)
        if panel is not None:
            try:
                if panel.winfo_exists():
                    panel.refresh()
            except tk.TclError:
                pass

    def _m2_update_compact(self):
        if not hasattr(self, "m2_compact") or not hasattr(self, "m2"):
            return
        c = self.m2
        if self._m2_prechecking:
            text = "正在预检资源，可取消"
        elif c.in_wait and c.session is not None:
            s = c.session
            text = (f"资源等待：{c.wait_stage_label} · 剩余 {s.checks_left} 次/"
                    f"{s.time_left:.0f} 秒")
        elif c.drill_done:
            text = "资源演练：条件已满足（未启动任务）"
        elif self._m2_track_next and (
                self.proc is not None or self.workspace.running):
            text = "本地模型任务运行中；释放证据待核对"
        elif c.release is not None:
            rel = c.release
            if rel.status is rs.ResourceStatus.RELEASED:
                text = "上次任务：资源已释放（证据齐全）"
            elif rel.status is rs.ResourceStatus.RECLAIM_UNVERIFIED:
                short = {"本次资源归属": "归属", "结果保存完成且可读": "保存",
                         "对应进程退出确认": "退出", "退出后资源回收确认": "回收"}
                missing = [short.get(item, item)
                           for item in rel.missing_evidence()]
                text = ("上次任务：回收未核实（缺："
                        + "、".join(missing) + "）")
            elif rel.status is rs.ResourceStatus.RELEASE_FAILED:
                text = "上次任务：释放失败（不自动重试）"
            else:
                text = f"上次任务：{rel.status.value}"
        elif c.last_eval is not None:
            ev = c.last_eval
            mode = "等待试用开启" if c.enabled else "等待试用关闭"
            if not ev.known:
                text = f"资源：读数未知（{mode}）"
            else:
                label = "满足试用门槛" if ev.sufficient else "未达试用门槛"
                text = f"资源：{label}（空闲 {ev.compact_vram()}，{mode}）"
        elif c.last_error:
            text = f"资源：读数失败（{c.last_error[:40]}）"
        else:
            text = "资源：未检查（实机只读；等待试用" + (
                "开启" if c.enabled else "关闭") + "）"
        self.m2_compact.set(text)

    def _m2_model_ready(self):
        model = self.model.get().strip()
        if not model:
            return False
        try:
            return bool(app.looks_like_model(model)[0])
        except Exception:  # noqa: BLE001
            return False

    def _m2_tracking_applicable(self, mode):
        return bool(
            self.m2.enabled and mode in ("auto", "report")
            and bool(self.llm.get())
            and bool(self.target.get().strip())
            and os.path.exists(self.target.get().strip())
            and self._m2_model_ready())

    def _m2_should_gate(self, mode):
        return bool(self.m2.enabled and self._m2_tracking_applicable(mode))

    def _m2_toggle(self):
        self.m2.enabled = bool(self.m2_enabled.get())
        if not self.m2.enabled and self._m2_prechecking:
            self._m2_abort_preflight("已关闭等待试用，预检已取消。")
            return
        if not self.m2.enabled and self.m2.in_wait:
            self._m2_discard_sample()
            self.m2.cancel_wait()
            self._m2_stop_timer()
            self._m2_unlock_form()
            self._m2_config_snapshot = {}
            self.status.set("已关闭等待试用；本次等待已取消，可随时手动开始。")
        self._m2_changed()

    def _m2_set_need(self, value):
        if self.m2.in_wait or self._m2_prechecking or self._m2_busy():
            return
        self.m2.set_need_override(value, model_path=self.model.get().strip())
        self._m2_changed()

    def _m2_recalc_need(self):
        if self.m2.in_wait or self._m2_prechecking or self._m2_busy():
            return
        self.m2.set_need_override(None, model_path=self.model.get().strip())
        self._m2_changed()
        self.status.set("已按当前模型重算试用显存门槛：" + self.m2.need_source)

    def _m2_refresh_sample(self):
        if self._m2_check_thread is not None or self._m2_prechecking:
            return
        if not self.m2.in_wait and not self._m2_busy():
            self.m2.estimate_need(self.model.get().strip())
        self._m2_begin_async_check(kind="refresh")

    def _m2_open_panel(self):
        if getattr(self, "m2_panel", None) is None:
            from desk.m2panel import M2Panel
            self.m2_panel = M2Panel(self)
        else:
            self.m2_panel.deiconify()
            self.m2_panel.lift()
        if self.m2.in_wait or self._m2_prechecking or self._m2_check_thread is not None:
            self.m2_panel.refresh()
        else:
            self.m2_panel.refresh_sample()
        self._m2_update_compact()

    def _m2_start_timer(self):
        if self._m2_timer is None and self.m2.needs_timer:
            self._m2_timer = self.after(200, self._m2_tick)

    def _m2_stop_timer(self):
        if getattr(self, "_m2_timer", None) is not None:
            try:
                self.after_cancel(self._m2_timer)
            except Exception:  # noqa: BLE001
                pass
            self._m2_timer = None

    def _m2_tick(self):
        self._m2_timer = None
        if not self.m2.needs_timer:
            self._m2_changed()
            return
        # 刷新仅供查看。达到检查时间时弃用旧刷新，避免手动刷新拖延计时。
        if self._m2_read_kind == "wait":
            self._m2_start_timer()
            return
        request = self.m2.poll_check()
        if request is None:
            self._m2_changed()
            if self.m2.needs_timer:
                self._m2_start_timer()
            return
        if self._m2_read_kind == "refresh":
            self._m2_discard_sample()
        self._m2_begin_async_check(request)

    def _m2_discard_sample(self):
        """只撤销 UI 接收端。后台只读操作可自行结束，旧结果不能写进新一轮队列。"""
        if self._m2_poll_id is not None:
            self.after_cancel(self._m2_poll_id)
            self._m2_poll_id = None
        self._m2_read_kind = ""
        self._m2_check_queue = None
        self._m2_check_thread = None
        self._m2_check_request = None
        self._m2_manual_async = False

    def _m2_begin_async_check(self, request=None, *, manual=False, kind="wait"):
        """每次读取使用独立队列。工作线程不访问窗口、配置或控制器。"""
        if self._m2_closing or self._m2_check_thread is not None:
            return
        events = queue.Queue()
        sampler = self.m2.sampler

        def work():
            try:
                events.put((sampler.sample(), ""))
            except Exception as exc:  # noqa: BLE001
                events.put((None, f"{type(exc).__name__}: {exc}"))

        self._m2_read_kind = kind
        self._m2_check_request = request
        self._m2_manual_async = bool(manual)
        self._m2_check_queue = events
        self._m2_deadline = time.monotonic() + self.m2.policy.check_timeout_seconds
        self._m2_check_thread = threading.Thread(target=work, daemon=True)
        try:
            self._m2_check_thread.start()
        except RuntimeError as exc:
            events.put((None, str(exc)))
        if kind != "refresh":
            self.status.set("正在预检资源，可取消。" if kind == "preflight" else "正在检查资源（只读）…")
        self._m2_poll_id = self.after(60, self._m2_poll_async_check)
        self._m2_changed()

    def _m2_poll_async_check(self):
        self._m2_poll_id = None
        if self._m2_closing or self._m2_check_queue is None:
            return
        if time.monotonic() >= self._m2_deadline:
            sample, error = None, "采样超时"
        else:
            try:
                sample, error = self._m2_check_queue.get_nowait()
            except queue.Empty:
                self._m2_poll_id = self.after(60, self._m2_poll_async_check)
                return
        request, manual = self._m2_check_request, self._m2_manual_async
        kind = self._m2_read_kind
        self._m2_discard_sample()
        if kind == "refresh":
            self.m2.set_reading(sample, error=error)
            return
        if kind == "preflight":
            self._m2_finish_preflight(sample, error)
            return
        result = self.m2.accept_sample(request, sample, error=error)
        if result == "blocked":
            reason = getattr(self, "_m2_block_reason", "")
            text = {
                "busy": "其他任务正在运行；资源等待已停止，未自动启动。",
                "config": "等待期间配置已变化；未自动启动，请重新发起任务。",
                "invalid": "等待期间目标或模型失效；未自动启动，请重新发起任务。",
            }.get(reason, "启动条件已变化；未自动启动。")
            self._m2_stop_timer()
            self._m2_unlock_form()
            self._m2_config_snapshot = {}
            self.status.set(text)
        elif result == "timeout":
            self.status.set("资源检查超时；结果已失效，未自动启动。可取消等待或直接开始。")
        elif result == "limit" and manual:
            self.status.set("手动检查未通过；自动检查已停止，可取消等待或直接开始。")
        self._m2_changed()
        if result not in ("started", "blocked") and self.m2.needs_timer:
            self._m2_start_timer()

    def _m2_preflight(self, mode):
        self._m2_probe = self._m2_snapshot_config(mode)
        if self._m2_probe is None:
            self.status.set("端口需填写 1 到 65535 的整数，请在「模型与设置」中修改。")
            return
        self._m2_view_reader.cancel()
        self._m2_probe_report = self.workspace.selected_report
        # 上一个任务的结果可能还没显示在记录页。也须在异步预检之前固定正文。
        if (self._m2_probe_report is None and self.last_outdir and self.last_run_id
                and self.last_mode != "archive" and not self.workspace._record_signature):
            self._m2_probe_report = small_snapshot(Path(self.last_outdir), self._find_report())
        self.m2.estimate_need(self.model.get().strip())
        self._m2_lock_form(True)
        self._m2_begin_async_check(kind="preflight")

    def _m2_abort_preflight(self, message):
        self._m2_discard_sample()
        self._m2_probe = None
        self._m2_unlock_form()
        self.status.set(message)
        self._m2_changed()

    def _m2_valid_probe(self, snapshot):
        if snapshot is None or snapshot is not self._m2_probe or self._m2_closing:
            return False
        mode = snapshot["mode"]
        if (self._m2_busy() or not self.m2_enabled.get()
                or snapshot != self._m2_snapshot_config(mode)
                or not self._m2_should_gate(mode)):
            self._m2_abort_preflight("配置或任务状态已变化，预检已取消。请重新发起。")
            return False
        return True

    def _m2_finish_preflight(self, sample, error):
        snapshot = self._m2_probe
        if not self._m2_valid_probe(snapshot):
            return
        self.m2.set_reading(sample, error=error)
        evaluation = self.m2.last_eval
        if evaluation is None or not evaluation.known:
            proceed = messagebox.askokcancel(
                "无法确认空闲显存",
                "未取得可靠读数，无法判断是否达到试用门槛。\n"
                "确定会跳过本次等待并手动开始，取消则保留当前设置。",
                parent=self, default=messagebox.CANCEL)
            # 模态窗口仍会处理其他窗口事件，返回后必须再次核对。
            if not self._m2_valid_probe(snapshot):
                return
            if not proceed:
                self._m2_abort_preflight("资源读数未知，已取消预检，未启动任务。")
                return
        mode = snapshot["mode"]
        self._m2_probe = None
        if evaluation is None or not evaluation.known or evaluation.sufficient:
            self._m2_unlock_form()
            self._m2_skip_preflight = True
            self._start(mode)
            return
        self._m2_prepare_result()
        label = Path(self.target.get().strip()).name or "当前任务"
        self._m2_config_snapshot = snapshot
        self._m2_block_reason = ""
        started = self.m2.begin_wait(
            task_mode=mode, label=label,
            reason=f"专用显存空闲未达到试用门槛：{evaluation.summary()}",
            existing_result_readable=self.m2.view_available,
            on_ready=self._m2_ready_to_start)
        if not started:
            self._m2_config_snapshot = {}
            self._m2_unlock_form()
            self._m2_changed()
            return
        self._m2_open_panel()
        self._m2_start_timer()
        self.status.set("资源未达试用门槛，已开始等待（试用）；可暂停、取消或直接开始。")
        self._log("[i] 资源未达试用门槛；已开始等待（试用，最多 12 次/60 秒），"
                  "可暂停、取消或直接开始。\n", "dim")

    def _m2_prepare_result(self):
        """等待不依赖报告读取。已有任务仍在核对保存结果时，优先保留该请求。"""
        if self._m2_result_reader.pending:
            return
        self._m2_view_reader.cancel()
        tracker = self.m2.release
        if tracker is not None and tracker.view_available:
            path = self.m2.view_path()

            def rechecked(current):
                if self.m2.release is tracker and self.m2.view_path() == path:
                    self.m2.recheck_view(prepared=current)
                self._m2_changed()

            self._m2_result_reader.read(Path(path).parent, path, rechecked)
        else:
            expected = self._m2_probe_report
            folder, run_id = self.last_outdir, self.last_run_id
            try:
                report = (self._find_report() or "") if expected else ""
            except (OSError, TypeError, ValueError):
                report = ""

            def bound(current):
                if self.m2.release is tracker:
                    self.m2.bind_existing_result(folder, run_id, report,
                                                 expected=expected, prepared=current)
                self._m2_changed()

            self._m2_result_reader.read(folder, report, bound)

    def _m2_ready_to_start(self, mode):
        if self.workspace.running or self.proc:
            self.status.set("任务已在运行；本次等待不会重复启动。")
            return
        snapshot = self._m2_config_snapshot
        if not snapshot or not self._m2_config_matches(snapshot):
            self.status.set("等待期间配置已变化；未自动启动，请重新发起任务。")
            self._m2_unlock_form()
            self._m2_config_snapshot = {}
            self._m2_changed()
            return
        self._m2_unlock_form()
        self._m2_config_snapshot = {}
        self._m2_block_reason = ""
        self._m2_skip_preflight = True
        self._m2_track_next = True
        self._m2_track_started_at = time.time()
        self._m2_stop_timer()
        self._start(mode)

    def _m2_drill(self):
        if self._m2_prechecking:
            return
        if self._m2_read_kind == "refresh":
            self._m2_discard_sample()
        if self.workspace.running or self.proc:
            self.status.set("任务运行中，不能开始等待演练。")
            return
        if self.m2.in_wait:
            self._m2_open_panel()
            self.status.set("已有等待在进行；请先继续/取消等待。")
            return
        self.m2.enabled = bool(self.m2_enabled.get())
        self.m2.estimate_need(self.model.get().strip())
        if not self.m2.drill_wait():
            self.status.set("当前不能开始等待演练。")
            return
        self._m2_open_panel()
        self._m2_start_timer()
        self.status.set("等待演练已开始（不启动任务；试用 5 秒/次，最多 12 次/60 秒）。")

    def _m2_pause(self):
        if self.m2.pause():
            # 会话已使在途检查失效，保留其接收端直至返回，避免恢复时重复采样。
            if self._m2_read_kind == "refresh":
                self._m2_discard_sample()
            self._m2_stop_timer()
            self.status.set("已暂停检查；剩余次数与时间冻结，在途检查失效。")
        self._m2_changed()

    def _m2_resume(self):
        if self.m2.resume():
            self.status.set("已继续检查；剩余次数与时间不重置。")
            self._m2_start_timer()
        self._m2_changed()

    def _m2_manual_check(self):
        if not self.m2.in_wait:
            return
        if self._m2_check_thread is not None:
            self.status.set("资源检查进行中，请稍候。")
            return
        request = self.m2.begin_manual_check()
        if request is None:
            self.status.set("当前不能手动检查（仅在自动检查到限后可用一次）。")
            self._m2_changed()
            return
        self._m2_begin_async_check(request, manual=True)
        self._m2_changed()

    def _m2_cancel_wait(self):
        self._m2_view_reader.cancel()
        if self._m2_prechecking:
            self._m2_abort_preflight("已取消预检，不会自动开始。")
            return
        if self.m2.cancel_wait():
            self._m2_discard_sample()
            self._m2_stop_timer()
            self._m2_unlock_form()
            self._m2_config_snapshot = {}
            self.status.set("已取消等待；不会自动开始，可随时手动开始。")
        self._m2_changed()

    def _m2_direct_start(self):
        if not self.m2.in_wait:
            return
        if self._m2_busy():
            self._m2_cancel_wait()
            self.status.set("其他任务正在运行，已停止旧等待。")
            return
        if self.m2.task_mode is None:
            self.status.set("当前是等待演练，不启动任务；请取消演练后点任务按钮。")
            return
        snapshot = self._m2_config_snapshot
        if not snapshot or not self._m2_config_matches(snapshot):
            self._m2_discard_sample()
            self.m2.cancel_wait()
            self._m2_stop_timer()
            self._m2_unlock_form()
            self._m2_config_snapshot = {}
            self.status.set("等待期间配置已变化；未启动，请重新发起任务。")
            self._m2_changed()
            return
        self._m2_stop_timer()
        self._m2_discard_sample()
        started = self.m2.direct_start()
        if started:
            self._log("[i] 用户在等待中选择了“直接开始任务”；取消等待，按手动路径启动一次。\n", "dim")
        self._m2_changed()

    def _m2_open_result(self):
        if self._m2_view_reader.pending or self._m2_result_reader.pending:
            return
        path, tracker = self.m2.view_path(), self.m2.release
        if not path:
            self.status.set("尚无可查看的已保存结果。")
            return

        def checked(current):
            self._m2_changed()
            if self.m2.release is not tracker or self.m2.view_path() != path:
                return
            if not self.m2.recheck_view(prepared=current) or not os.path.isfile(path):
                self.status.set("结果已变化或无法核对，未打开其它文件。")
                return
            self._open_path(path)

        self._m2_view_reader.read(Path(path).parent, path, checked)
        if self._m2_view_reader.pending:
            self._m2_changed()

    def _m2_finish_task(self, code, pid, track, *, task_id=None):
        if not track:
            return
        if task_id is None:
            task_id = self.last_run_id
        report = ""
        try:
            report = self._find_report() or ""
        except Exception:  # noqa: BLE001
            report = ""
        target = self.target.get().strip()
        label = Path(target).name if target else "当前任务"
        mode = self.last_mode or ""
        task_label = f"{label}（{mode}）" if mode else label
        started_text = ""
        if self._m2_track_started_at:
            started_text = time.strftime("%H:%M:%S",
                                         time.localtime(self._m2_track_started_at))
        exit_confirmed = bool(pid is not None and code is not None and code != -1)
        folder = self.last_outdir or ""
        self._m2_view_reader.cancel()

        def finished(current):
            try:
                tracker = self.m2.record_finished_task(
                    task_label=task_label, task_id=task_id or "",
                    pid=pid, exit_code=code, started_at=started_text,
                    outdir=folder, report=report, prepared=current,
                    exit_confirmed=exit_confirmed)
            except Exception as exc:  # noqa: BLE001
                self._log(f"[!] 释放证据核对失败：{type(exc).__name__}: {exc}\n", "err")
                self._m2_changed()
                return
            self._log(f"[i] 本次任务释放证据：{tracker.evidence_text()}；"
                      f"状态：{tracker.status.value}。\n", "dim")
            self._m2_changed()

        self._m2_result_reader.read(folder, report, finished)
        if self._m2_result_reader.pending:
            self._m2_changed()

    # ------------------------------------------------------- 项目记录（M3）
    def _show_projects(self):
        if self.workspace.running or self.proc:
            messagebox.showinfo("还在运行", "先等当前任务结束再查看项目记录。")
            return
        panel = getattr(self, "project_panel", None)
        if panel is None:
            from desk.projectpanel import ProjectPanel
            self.project_panel = ProjectPanel(self, self.workspace.roots)
        else:
            try:
                if panel.winfo_exists():
                    panel.deiconify()
                    panel.lift()
                    panel.refresh()
                else:
                    raise tk.TclError("destroyed")
            except tk.TclError:
                from desk.projectpanel import ProjectPanel
                self.project_panel = ProjectPanel(self, self.workspace.roots)

    def _finish_offline(self, code):
        label = str(getattr(self, "offline_label", "") or "")
        ctx = getattr(self, "pack_context", None) or {}
        # 恢复可能只写完子清单。保留子记录，但不能承诺有报告。
        if (code and self.last_mode != "special" and ctx.get("kind") == "resume"
                and ctx.get("new") and Path(ctx["new"], "run.json").is_file()
                and not readable_report(Path(ctx["new"]))):
            self.proc = None
            self.pack_context = None
            self._busy(False)
            self.b_report_open.configure(state="disabled")
            self._refresh_recover_state()
            message = "恢复未完成。子记录已保留，暂无可读报告。请查看运行日志。"
            self.status.set(message)
            self._log(f"\n[!] {message}（退出码 {code}）\n", "err")
            messagebox.showwarning("恢复未完成", message, parent=self)
            return
        super()._finish_offline(code)
        if label != "导入观察结果":
            return
        content = self.log.get("1.0", "end")
        mark = int(getattr(self, "_offline_log_mark", 0) or 0)
        if 0 < mark <= len(content):
            content = content[mark:]
        outcome = classify_import_text(content, code)
        if not outcome.get("text"):
            return
        self.status.set(outcome["text"])
        self._log(f"\n[i] {outcome['text']}\n", outcome.get("tag", "dim"))
        if outcome.get("kind") == "duplicate":
            messagebox.showinfo("重复导入", outcome["text"])
        panel = getattr(self, "project_panel", None)
        if panel is not None and panel.winfo_exists():
            self.after(80, lambda: panel.refresh() if panel.winfo_exists() else None)

    def _import_observation(self):
        """记住本次导入开始时的日志位置，只用本次输出分类，避免旧提示串味。"""
        try:
            self._offline_log_mark = len(self.log.get("1.0", "end-1c"))
        except Exception:  # noqa: BLE001
            self._offline_log_mark = 0
        return super()._import_observation()

    def _log_clear(self):
        super()._log_clear()
        # base `_run_offline` 会在导入前清空日志；清零后按本次完整输出分类。
        self._offline_log_mark = 0

    def _stop(self):
        # 启动线程创建进程和登记句柄之间，用户已能点击停止。
        if self.proc is None:
            if self.workspace.running:
                self._stop_pending = True
                self.status.set("已请求停止，正在等待当前任务启动完成。")
            return
        self._stop_pending = False
        if self.proc.poll() is None:
            super()._stop()

    def _poll(self):
        # 复用当前任务的轮询，避免另设定时器在下一轮误停其他进程。
        if self._stop_pending and self.proc is not None:
            self._stop()
        super()._poll()

    def _busy(self, running):
        self._stop_pending = False
        # Progress strip is now outside the log page; it stays visible on every tab.
        for b in (self.b_auto, self.b_report, self.b_doctor, self.b_vm,
                  self.b_pack, self.b_attach, self.b_share, self.b_pack_ref,
                  self.b_archive, self.b_recover, self.b_special, self.b_special_list):
            b.configure(state="disabled" if running else "normal")
        self.b_stop.configure(state="normal" if running else "disabled")
        if running:
            if self._m2_track_next:
                # 任务启动时尚无新编号，避免沿用先前打开的历史记录。
                prior = result_manifest(self.last_outdir).get("run_id")
                self._m2_output_at_start = (self.last_outdir, prior)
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
