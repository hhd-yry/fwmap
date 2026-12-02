"""采集通道的来宾侧切片：偏移、控制记录、截断（不启动 VM）。"""
import os
import shutil
import sys
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import webcheck_guest as G  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_channel")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def write_log(root, data):
    path = Path(root) / "var" / "log" / "messages"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    root = Path(SCRATCH) / "root"
    root.mkdir(parents=True)
    cfg = {"binary": "usr/bin/logger"}
    pre = {"marker": "FWCHECK-CH-X-PRE"}
    post = {"marker": "FWCHECK-CH-X-POST"}

    data = (b"old line\n"
            b"FWCHECK-CH-X-PRE\n"
            b"app login\n"
            b"FWCHECK-CH-X-POST\n")
    write_log(root, data)
    start = len(b"old line\nFWCHECK-CH-X-PRE\n")
    full, window, meta = G._collect_file(
        root, "/var/log/messages", {"/var/log/messages": start},
        pre, post, cfg)
    ok &= check("window starts at the request offset",
                window == "app login\nFWCHECK-CH-X-POST\n", repr(window))
    ok &= check("window line is absolute",
                meta["window"]["line"] == 3, meta["window"])
    ok &= check("pre control record found",
                meta["selfcheck"]["pre"] and meta["selfcheck"]["pre_line"] == 2,
                meta["selfcheck"])
    ok &= check("post control record found",
                meta["selfcheck"]["post"] and meta["selfcheck"]["post_line"] == 4,
                meta["selfcheck"])
    ok &= check("channel passes only when both records exist",
                meta["selfcheck"]["ok"] is True, meta["selfcheck"])
    ok &= check("full read is marked full", meta["read_full"] is True, meta)

    # 读不全：只取末尾，窗口在末尾时仍完整；窗口起点在丢失部分时不完整。
    big = b"x" * (G.READ_LIMIT + 200) + b"\nTAIL\n"
    write_log(root, big)
    _, _, tail_meta = G._collect_file(
        root, "/var/log/messages",
        {"/var/log/messages": len(big) - 5}, pre, post, cfg)
    ok &= check("large log is marked truncated",
                tail_meta["truncated"] and tail_meta["read_full"] is False,
                tail_meta)
    ok &= check("tail window can still be complete",
                tail_meta["window"]["complete"] is True, tail_meta["window"])
    _, _, lost_meta = G._collect_file(
        root, "/var/log/messages", {"/var/log/messages": 0}, pre, post, cfg)
    ok &= check("window starting before retained bytes is incomplete",
                lost_meta["window"]["complete"] is False, lost_meta["window"])

    # 起点落在行中间：回退到行首，并标记 start_aligned=False
    write_log(root, b"first\nsecond line\nthird\n")
    _, window, mid_meta = G._collect_file(
        root, "/var/log/messages", {"/var/log/messages": len(b"first\nsec")},
        pre, post, cfg)
    ok &= check("mid-line start backs up to line start",
                window.startswith("second line")
                and mid_meta["window"]["start_aligned"] is False,
                mid_meta["window"])

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
