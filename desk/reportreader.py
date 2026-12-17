"""在窗口线程提交读取，后台只处理文件，结果由原窗口定时领取。"""
from __future__ import annotations

import os
from pathlib import Path
import queue
import stat
import threading
import tkinter as tk

from desk.projectrecord import MAX_REPORT_BYTES, report_snapshot

ASYNC_BYTES = 1024 * 1024


if os.name == "nt":
    import ctypes
    import msvcrt

    # FILE_BASIC_INFO 的第四个 LARGE_INTEGER 是 ChangeTime。
    # Windows 的 st_ctime 表示创建时间，不能用来识别写回原 mtime 的修改。
    _basic_info = ctypes.WinDLL("kernel32").GetFileInformationByHandleEx
    _basic_info.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    _basic_info.restype = ctypes.c_int


def _change_time(path, info):
    if os.name != "nt":
        return info.st_ctime_ns
    data = (ctypes.c_int64 * 5)()
    with open(path, "rb", buffering=0) as handle:
        if not _basic_info(msvcrt.get_osfhandle(handle.fileno()), 0, data, ctypes.sizeof(data)):
            raise OSError("无法核对文件变更时间")
    return data[3]


def _stamp(path):
    try:
        info = Path(path).lstat()
        if (not stat.S_ISREG(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            return None
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                _change_time(path, info))
    except (OSError, TypeError, ValueError):
        return None


def small_snapshot(folder, report):
    """没有已选快照时，只允许立即核对小报告，大文件等待用户选中。"""
    if folder and report:
        try:
            if Path(report).lstat().st_size < ASYNC_BYTES:
                return report_snapshot(folder, report)
        except (OSError, ValueError, TypeError):
            pass
    return None


def _read(folder, report, stop, results):
    # 不向线程传递 Tk 对象、窗口方法或完成回调。
    try:
        value = report_snapshot(folder, report, cancelled=stop.is_set)
    except Exception:
        value = None
    results.put(value)


class ReportReader:
    """每个入口仅保留最新的请求。旧线程退出前不再创建新线程。"""

    def __init__(self, owner):
        self.owner = owner
        self._timer = self._worker = self._stop = None
        owner.bind("<Destroy>", self._destroyed, add="+")

    def _destroyed(self, event):
        if event.widget is self.owner:
            self.cancel()

    @property
    def pending(self):
        return self._stop is not None

    def cancel(self):
        if self._stop is not None:
            self._stop.set()
            self._stop = None
        if self._timer is not None:
            try:
                self.owner.after_cancel(self._timer)
            except tk.TclError:
                pass
            self._timer = None

    def read(self, folder, report, done, *, small=report_snapshot):
        """小文件马上返回结果。大文件只在同一次选择仍有效时回调。"""
        self.cancel()
        if not folder or not report:
            done(None)
            return
        folder = Path(folder)
        try:
            size = Path(report).lstat().st_size
        except (OSError, ValueError, TypeError):
            done(None)
            return
        if size < ASYNC_BYTES:
            done(small(folder, report))
            return
        from desk.workspace_ui import _safe_dir
        if (size > MAX_REPORT_BYTES or Path(report).absolute().parent != folder.absolute()
                or not _safe_dir(folder)):
            done(None)
            return
        stamp = _stamp(report)
        manifest = folder / "run.json"
        run_stamp = _stamp(manifest)
        if not stamp or not run_stamp:
            done(None)
            return
        stop = self._stop = threading.Event()
        results = queue.SimpleQueue()

        def poll():
            if self._stop is not stop:
                return
            self._timer = None
            try:
                result = results.get_nowait()
            except queue.Empty:
                self._timer = self.owner.after(10, poll)
                return
            self._stop = None
            if _stamp(report) != stamp or _stamp(manifest) != run_stamp:
                result = None
            done(result)

        def start():
            if self._stop is not stop:
                return
            if self._worker is not None and self._worker.is_alive():
                self._timer = self.owner.after(10, start)
                return
            self._worker = threading.Thread(target=_read, args=(folder, report, stop, results),
                                            daemon=True, name="report-reader")
            try:
                self._worker.start()
            except RuntimeError:
                results.put(None)
            self._timer = self.owner.after(10, poll)

        start()
