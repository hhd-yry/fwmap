"""编辑路径时的非阻塞提示。显式校验和保存不使用这里的提示结果。"""
from queue import Empty, SimpleQueue
from threading import Thread


def _probe(check, path, serial, results):
    # 工作线程不持有 Tk 窗口、变量或回调，只投递一次纯数据。
    try:
        ok, reason = check(path)
    except Exception:
        ok, reason = False, "暂时无法检查目录，请核对路径或稍后重试"
    results.put((serial, path, ok, reason))


class PathHint:
    """连续输入仅检查最后一次，允许新路径跳过一个仍在等待的慢目录。"""

    def __init__(self, owner, display):
        self._owner = owner
        self._display = display
        self._results = SimpleQueue()
        self._serial = self._active = 0
        self._delay = self._poll = self._pending = None
        owner.bind("<Destroy>", self._destroyed, add="+")

    def cancel(self):
        self._serial += 1
        self._pending = None
        if self._delay is not None:
            self._owner.after_cancel(self._delay)
            self._delay = None

    def request(self, path, check):
        self.cancel()
        if not path:
            self._display(path, True, "未填写普通模型路径")
            return
        self._display(path, None, "正在检查目录…")
        self._pending = (check, path, self._serial)
        self._delay = self._owner.after(80, self._start)

    def _start(self):
        self._delay = None
        if self._active >= 2:
            return  # 下一次收到结果时再启动，最多保留一个待查路径。
        check, path, serial = self._pending
        self._pending = None
        worker = Thread(target=_probe, args=(check, path, serial, self._results),
                        name="directory-hint", daemon=True)
        try:
            worker.start()
        except RuntimeError:
            self._display(path, False, "暂时无法检查目录，请稍后重试")
            return
        self._active += 1
        self._schedule_poll()

    def _schedule_poll(self):
        if self._active and self._poll is None:
            self._poll = self._owner.after(25, self._receive)

    def _receive(self):
        self._poll = None
        while True:
            try:
                serial, path, ok, reason = self._results.get_nowait()
            except Empty:
                break
            self._active -= 1
            if serial == self._serial:
                self._display(path, ok, reason)
        if self._pending and self._delay is None and self._active < 2:
            self._start()
        self._schedule_poll()

    def _destroyed(self, event):
        if event.widget is self._owner:
            self.cancel()
            if self._poll is not None:
                self._owner.after_cancel(self._poll)
                self._poll = None
