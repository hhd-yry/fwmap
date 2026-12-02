"""来宾侧脚本：在私有网络命名空间里起固件自带的网页服务，发一次正常请求，写回结果。

只用标准库，由 host 侧 webcheck.py 拷进 VM 执行。

两种运行模式：
- 普通模式：重新以 `unshare -rn` 启动自己（私有 netns 里才能绑 80 且不影响宿主）；
- 命名空间内模式（IN_NS=1）：解包 → 按档案准备环境 → 起服务 → 等端口 → 发请求 → 写结果。
"""
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
from pathlib import Path

MARKER_LIMIT = 16 * 1024
# 采集日志最多读这么多字节；超过时只保留末尾，并在结果里明确标出「不是完整读取」。
READ_LIMIT = 64 * 1024
# 来宾侧 rootfs 归档上限：先验成员，再解压。
MAX_TAR_MEMBERS = 30000
MAX_TAR_TOTAL = 2 * 1024 * 1024 * 1024
MAX_TAR_MEMBER = 512 * 1024 * 1024


def _subst(value, mapping):
    """把档案里的 {probe} / {token} 占位替换成本次运行的值。"""
    if isinstance(value, str):
        for key, replacement in mapping.items():
            value = value.replace("{" + key + "}", str(replacement))
        return value
    if isinstance(value, list):
        return [_subst(item, mapping) for item in value]
    if isinstance(value, dict):
        return {key: _subst(item, mapping) for key, item in value.items()}
    return value


def _classify(path):
    try:
        mode = Path(path).lstat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        # var 是普通文件时，var/etc/... 的父路径不是目录，应视为「不存在」而不是「读不了」
        return "missing"
    except OSError:
        return "unreadable"
    import stat
    for test, label in ((stat.S_ISLNK, "symlink"), (stat.S_ISDIR, "dir"),
                        (stat.S_ISCHR, "chardev"), (stat.S_ISREG, "file")):
        if test(mode):
            return label
    return "other"


def _layout(root):
    return {name: _classify(root / name)
            for name in ("var", "dev/null", "etc/nvram.default", "var/etc/nvram.conf")}


def _make_dir(path, root, changes, source):
    """逐级建目录；遇到同名的非目录（如 rootfs 里的 var 是 0 字节文件）先删掉。"""
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = path
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_dir():
            continue
        before = _classify(current)
        if current.exists() or current.is_symlink():
            current.unlink()
            note = "先删除同名的" + ("符号链接" if before == "symlink" else "文件")
        else:
            note = "新建"
        current.mkdir()
        changes.append({"path": "/" + str(current.relative_to(root)),
                        "from": before, "to": "dir",
                        "source": source, "note": note})


def _prepare(root, profile, changes):
    prep = profile.get("prep") or {}
    for rel in prep.get("dirs") or []:
        _make_dir(root / rel.lstrip("/"), root, changes, "profile.prep.dirs")
    for item in prep.get("copy") or []:
        src = root / (item["from"] or "").lstrip("/")
        dst = root / (item["to"] or "").lstrip("/")
        before = _classify(dst)
        if not src.is_file():
            changes.append({"path": item["to"], "from": before, "to": before,
                            "source": "profile.prep.copy", "note": "源文件不存在"})
            continue
        _make_dir(dst.parent, root, changes, "profile.prep.copy")
        shutil.copyfile(src, dst)
        os.chmod(dst, int(str(item.get("mode") or "0644"), 8))
        changes.append({"path": item["to"], "from": before,
                        "to": _classify(dst), "source": "profile.prep.copy"})
    for rel in prep.get("chmod") or []:
        path = root / rel.lstrip("/")
        if path.exists():
            if path.is_dir():
                for base, _dirs, files in os.walk(path):
                    for name in files:
                        os.chmod(os.path.join(base, name), 0o755)
            else:
                os.chmod(path, 0o755)
            changes.append({"path": rel, "from": "mode", "to": "0755",
                            "source": "profile.prep.chmod"})


def _wait_port(port, deadline):
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.3):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _request(port, check, budget, limit=MARKER_LIMIT):
    result = {"connected": False, "sent": False, "status": None, "bytes": 0,
              "head": "", "markers": [], "stage": "connect", "error": None,
              "truncated": False, "content_length": None, "sha256": ""}
    started = time.time()
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=budget["connect"])
        conn.connect()
        result["connected"] = True
        result["stage"] = "send"
        method = check.get("method", "GET")
        body = check.get("body")
        headers = {"User-Agent": "fwmap-webcheck"}
        if body is not None:
            headers["Content-Type"] = (check.get("content_type")
                                        or "application/x-www-form-urlencoded")
            conn.request(method, check.get("path", "/"), body=body, headers=headers)
        else:
            conn.request(method, check.get("path", "/"), headers=headers)
        result["sent"] = True
        result["stage"] = "read"
        conn.sock.settimeout(budget["read"])
        resp = conn.getresponse()
        declared = resp.getheader("Content-Length")
        body = resp.read(limit)
        result.update(status=resp.status, bytes=len(body),
                      head=body[:200].decode("latin-1", "replace"),
                      content_length=int(declared) if str(declared or "").isdigit() else None,
                      sha256=hashlib.sha256(body).hexdigest(),
                      headers=[f"{k}: {v}" for k, v in resp.getheaders()
                               if k.lower() in ("server", "content-type")])
        # 读满上限，或比声明的长度短：都不能当成完整内容
        result["truncated"] = bool(
            (result["content_length"] and len(body) < result["content_length"])
            or len(body) >= limit)
        result["stage"] = "classify"
        text = body.decode("latin-1", "replace").upper()
        accept = [int(x) for x in (check.get("accept_status") or [])
                  if str(x).isdigit()]
        if any(m.upper() in text for m in check.get("login_markers") or []):
            result["page"] = "login_page"
        elif any(m.upper() in text for m in check.get("markers") or []):
            result["page"] = "page_ok"
        elif accept and result.get("status") in accept:
            # 有些服务根路径不给首页（404 是它的正常应答），按档案声明接受
            result["page"] = "page_ok"
        else:
            result["page"] = "other_page"
        result["markers"] = [m for m in (check.get("markers") or [])
                             if m.upper() in text][:5]
    except socket.timeout:
        result.update(stage="read", error="timeout")
    except http.client.RemoteDisconnected:
        # 请求发出后对端直接断开：与「一开始就连不上」是两件事
        result.update(stage="read", error="disconnected")
    except (ConnectionRefusedError, ConnectionResetError):
        result.update(stage="connect", error="refused")
    except OSError as exc:
        result.update(error=f"{type(exc).__name__}: {exc}"[:160])
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:                                       # noqa: BLE001
            pass
    result["elapsed_ms"] = int((time.time() - started) * 1000)
    return result


def _login(port, auth, budget):
    """按档案声明的登录方式做一次登录，返回可核对的结果。

    只支持「表单 + base64 字段」这一种（DIR-615 的形态）；不猜、不爆破：
    用户名/密码来自档案，缺省就是固件自带的默认值。
    """
    import base64
    import re
    import urllib.parse

    landing = auth.get("landing") or "/"
    info = {"requested": True, "ok": False, "stage": "landing",
            "username": auth.get("username") or "",
            "started": time.time(), "finished": None}
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=budget["connect"])
        conn.request("GET", landing)
        page = conn.getresponse().read(MARKER_LIMIT)
        conn.close()
        pattern = auth.get("graph_id_regex") or r'name="graph_id" value="([^"]*)"'
        found = re.search(pattern.encode(), page)
        graph_id = found.group(1).decode("latin-1") if found else ""
        info["graph_id"] = bool(graph_id)

        form = {
            "html_response_page": auth.get("response_page") or "login.asp",
            "login_name": base64.b64encode(info["username"].encode()).decode(),
            "login_pass": base64.b64encode(str(auth.get("password") or "").encode()).decode(),
            "graph_id": graph_id,
            "graph_code": "",
        }
        form.update(auth.get("extra_fields") or {})
        info["stage"] = "post"
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=budget["connect"])
        conn.request("POST", auth.get("path") or "/login.cgi",
                     body=urllib.parse.urlencode(form),
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        body = resp.read(MARKER_LIMIT).decode("latin-1", "replace")
        info.update(status=resp.status, bytes=len(body),
                    cookie=any(k.lower() == "set-cookie" for k, _v in resp.getheaders()))
        conn.close()
        info["stage"] = "verify"
        marker = auth.get("success_marker") or "index.asp"
        info["ok"] = marker in body
        info["error"] = None if info["ok"] else f"响应里没有 {marker}"
    except socket.timeout:
        info.update(stage="post", error="timeout")
    except (ConnectionRefusedError, ConnectionResetError):
        info.update(stage="connect", error="refused")
    except OSError as exc:
        info.update(error=f"{type(exc).__name__}: {exc}"[:160])
    info["finished"] = time.time()
    return info


def _size(root, rel):
    try:
        return (root / str(rel).lstrip("/")).stat().st_size
    except OSError:
        return 0


def _run_selfcheck(root, cfg, token, phase, qemu):
    """在来宾里通过档案声明的通道写一条无敏感控制记录。

    这条记录走的是和固件日志相同的 syslog 通道（logger → /dev/log → syslogd），
    不是直接往文件里写；因此它能回答「请求期间这个通道是否真的能落盘」。
    """
    if not cfg or not cfg.get("binary"):
        return {"configured": False, "phase": phase,
                "error": "档案没有声明采集通道自检"}
    marker = f"{token}-{phase.upper()}"
    args = [str(a).replace("{token}", marker)
            for a in (cfg.get("args") or [])]
    command = ["/usr/sbin/chroot", str(root), "/qemu-static",
               "/" + str(cfg["binary"]).lstrip("/"), *args]
    info = {"configured": True, "phase": phase, "marker": marker,
            "cmd": " ".join([str(cfg["binary"])] + args),
            "exit": None, "error": None}
    try:
        completed = subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=float(cfg.get("timeout") or 8))
        info["exit"] = completed.returncode
        info["out"] = (completed.stdout + completed.stderr).decode(
            "latin-1", "replace")[-400:]
        if completed.returncode:
            info["error"] = f"自检命令退出码 {completed.returncode}"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"[:160]
    time.sleep(float(cfg.get("wait") or 0.5))
    return info


def _line_number(data, offset):
    return data[:max(0, offset)].count(b"\n") + 1


def _marker_at(data, base, marker):
    if not marker:
        return {"found": False, "line": 0, "offset": 0}
    index = data.find(marker.encode("latin-1", "replace"))
    if index < 0:
        return {"found": False, "line": 0, "offset": 0}
    return {"found": True, "line": _line_number(data, index),
            "offset": base + index}


def _slice_window(data, base, start, end):
    """把「请求前偏移 → 读取时偏移」之间的字节切成完整行。

    起点落在行中间时回退到该行行首，避免把一条日志切掉一半；
    这时 start_aligned=False，报告会写「窗口起点不是行首」。
    """
    if end <= start:
        return "", 1, 0, True
    rel_start = max(0, int(start) - base)
    rel_end = min(len(data), max(0, int(end) - base))
    line_start = data.rfind(b"\n", 0, rel_start) + 1
    aligned = rel_start == 0 or data[rel_start - 1:rel_start] == b"\n"
    chunk = data[line_start:rel_end]
    return (chunk.decode("latin-1", "replace"),
            _line_number(data, line_start), len(chunk), aligned)


def _collect_file(root, rel, pre_offsets, pre_check, post_check, cfg):
    """读取一个采集文件，返回 (完整文本, 操作窗口文本, 元数据)。

    完整文本用于材料页核对；窗口文本只含请求前偏移之后的新增行，
    避免把文件里原有的旧日志混进「本次操作」。
    """
    path = root / str(rel).lstrip("/")
    meta = {"path": rel, "exists": False, "size": 0, "read_bytes": 0,
            "read_error": None, "truncated": False, "read_full": False,
            "window": {"start": 0, "end": 0, "base": 0, "line": 1,
                       "lines": 0, "bytes": 0, "complete": False,
                       "start_aligned": True},
            "selfcheck": {"configured": bool(cfg), "ok": False,
                          "pre": False, "post": False, "reason": ""}}
    try:
        meta["exists"] = path.is_file()
    except OSError:
        meta["exists"] = False
    if not meta["exists"]:
        meta["selfcheck"]["reason"] = "日志源未生成"
        return "", "", meta
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            if size > READ_LIMIT:
                stream.seek(size - READ_LIMIT)
                data = stream.read()
                base = size - len(data)
                truncated = True
            else:
                data = stream.read()
                base = 0
                truncated = False
    except OSError as exc:
        meta["read_error"] = type(exc).__name__
        try:
            meta["size"] = path.stat().st_size
        except OSError:
            pass
        meta["selfcheck"]["reason"] = f"读取失败（{type(exc).__name__}）"
        return "", "", meta

    start = int(pre_offsets.get(rel, size))
    end = size
    window_text, window_line, window_bytes, aligned = _slice_window(
        data, base, start, end)
    meta.update(size=size, read_bytes=len(data), truncated=truncated,
                read_full=bool(not truncated and len(data) >= size))
    meta["window"] = {
        "start": start, "end": end, "base": base,
        "line": window_line, "lines": len(window_text.splitlines()),
        "bytes": window_bytes, "start_aligned": aligned,
        "complete": bool(start >= base and end <= base + len(data)
                         and end >= start),
    }
    checks = meta["selfcheck"]
    if cfg:
        before = _marker_at(data, base, (pre_check or {}).get("marker"))
        after = _marker_at(data, base, (post_check or {}).get("marker"))
        checks.update({
            "pre": bool(before["found"]), "post": bool(after["found"]),
            "pre_line": before["line"], "post_line": after["line"],
            "pre_marker_offset": before["offset"],
            "post_marker_offset": after["offset"],
            "pre_marker": (pre_check or {}).get("marker") or "",
            "post_marker": (post_check or {}).get("marker") or "",
        })
        if not checks["pre"]:
            checks["reason"] = "请求前的控制记录没有落到日志"
        elif not checks["post"]:
            checks["reason"] = "请求后的控制记录没有落到日志"
        else:
            checks["reason"] = ""
            checks["ok"] = True
    else:
        checks["reason"] = "档案没有声明采集通道自检"
    return (data.decode("latin-1", "replace"), window_text, meta)


def _process_state(service: dict) -> str:
    """进程存活观测的四种状态：仍在运行 / 正常退出 / 信号退出 / 未知。"""
    if service.get("alive_after") is True:
        return "process_alive"
    signal_no = service.get("signal")
    if signal_no:
        return "process_signaled"
    code = service.get("exit")
    if code == 0:
        return "process_exit"
    if code is not None:
        return "process_exit"          # 非零退出也算「退出」，具体码另存
    return "process_unknown"


RESOURCE_OUTCOMES = ("resource_ok", "resource_mismatch", "resource_partial",
                     "resource_missing")
PAGE_OUTCOMES = ("page_ok", "login_page", "other_page")


def _expect(root, check):
    """读取档案声明的期望文件，返回字节数与摘要（不把文件内容带回主机）。"""
    rel = str(check.get("expect_file") or "").lstrip("/")
    if not rel:
        return None
    path = root / rel
    try:
        data = path.read_bytes()
    except OSError:
        return {"expect_file": rel, "missing": True}
    return {"expect_file": rel, "expect_bytes": len(data),
            "expect_sha256": hashlib.sha256(data).hexdigest()}


def _resource_outcome(request, expect):
    if expect.get("missing"):
        return "resource_missing"
    if request.get("truncated"):
        return "resource_partial"
    same_bytes = request.get("bytes") == expect.get("expect_bytes")
    same_sha = request.get("sha256") == expect.get("expect_sha256")
    return "resource_ok" if (same_bytes and same_sha) else "resource_mismatch"


def _work(workdir, rootfs_tgz, profile_path, session, result_path):
    started_at = time.time()
    profile = json.loads(Path(profile_path).read_text(encoding="utf-8"))
    root = Path(workdir) / "root"
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    with tarfile.open(rootfs_tgz, "r:gz") as archive:
        members = archive.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise ValueError("rootfs 归档成员过多")
        total = 0
        for member in members:
            name = member.name.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"rootfs 归档里有不安全路径：{member.name}")
            if member.size > MAX_TAR_MEMBER:
                raise ValueError(f"rootfs 归档里有超大文件：{member.name}")
            total += max(0, member.size)
            if total > MAX_TAR_TOTAL:
                raise ValueError("rootfs 归档展开总量过大")
        try:
            archive.extractall(root, filter="data")          # Python 3.12+
        except TypeError:
            archive.extractall(root)

    before = _layout(root)
    changes = []
    _prepare(root, profile, changes)
    after = _layout(root)

    service = profile["service"]
    arch = profile.get("arch") or "mips"
    qemu = profile.get("qemu") or f"/usr/bin/qemu-{arch}-static"
    target = root / "qemu-static"
    shutil.copyfile(qemu, target)
    os.chmod(target, 0o755)

    checks = [c for c in (profile.get("checks") or []) if isinstance(c, dict)] or [{}]
    collect_cfg = profile.get("collect") or {}
    collect_files = [str(x) for x in (collect_cfg.get("files") or [])]
    for rel in collect_files:
        (root / rel.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
    # 采集器不一定会主动建日志文件；先建空文件，才能区分「有效但 0 行」与「源未就绪」。
    # 同时截断旧内容：否则固件里原有的日志会被混进「本次操作窗口」。
    created = []
    for rel in collect_cfg.get("create") or []:
        path = root / str(rel).lstrip("/")
        try:
            before_bytes = path.stat().st_size if path.is_file() else 0
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"")
            created.append({"path": str(rel), "from_bytes": before_bytes})
        except OSError:
            pass
    # 7z 会把设备节点/套接字变成普通文件；syslogd 要给 /dev/log 重新 bind，
    # 留着同名文件会直接失败，所以按档案声明先删掉。
    for rel in collect_cfg.get("remove") or []:
        path = root / str(rel).lstrip("/")
        try:
            if path.is_file() or path.is_symlink():
                path.unlink()
        except OSError:
            pass
    budget = {"connect": 3, "read": 5, "total": 15}
    budget.update(profile.get("budget") or {})
    budget.update(checks[0].get("budget") or {})

    # 每次运行一个独立标记：请求和日志观察共用，避免跨次运行把旧日志当成这次事件。
    probe_token = "FWCHECK-" + session[:12].upper()
    channel_base = "FWCHECK-CH-" + session[:12].upper()
    selfcheck_cfg = collect_cfg.get("selfcheck") or {}

    extras = []
    extra_info = []
    for item in collect_cfg.get("start") or []:
        binary = "/" + str(item.get("binary") or "").lstrip("/")
        if binary == "/":
            continue
        out = Path(workdir) / (Path(binary).name + ".extra.log")
        try:
            extra = subprocess.Popen(
                ["/usr/sbin/chroot", str(root), "/qemu-static", binary,
                 *[str(a) for a in item.get("args") or []]],
                stdin=subprocess.DEVNULL, stdout=out.open("wb"),
                stderr=subprocess.STDOUT, start_new_session=True)
            extras.append(extra)
            extra_info.append({"cmd": f"{binary} {' '.join(map(str, item.get('args') or []))}",
                               "pid": extra.pid, "log": str(out)})
            time.sleep(float(item.get("wait") or 0.5))
        except (OSError, ValueError) as exc:
            extra_info.append({"cmd": binary, "error": str(exc)[:120]})

    # 请求前先在同一 syslog 通道写一条无敏感控制记录：证明采集器已就绪。
    pre_check = (_run_selfcheck(root, selfcheck_cfg, channel_base, "pre", qemu)
                 if selfcheck_cfg else
                 {"configured": False, "phase": "pre",
                  "error": "档案没有声明采集通道自检"})
    pre_offsets = {}
    post_check = {}

    log_path = Path(workdir) / "httpd.log"
    proc = subprocess.Popen(
        ["/usr/sbin/chroot", str(root), "/qemu-static",
         "/" + service["binary"].lstrip("/"), *service.get("args", [])],
        stdin=subprocess.DEVNULL, stdout=log_path.open("wb"),
        stderr=subprocess.STDOUT, start_new_session=True)
    result = {"session": session, "ok": False, "layout_before": before,
              "layout_after": after, "changes": changes,
              "probe": probe_token, "created": created,
              "window": {"started": started_at, "requested_at": None,
                         "finished": None},
              "service": {"pid": proc.pid, "alive_after": None,
                          "exit": None, "signal": None}}
    try:
        port = int(service.get("port") or 80)
        ready = _wait_port(port, time.time() + budget["total"])
        auth_profile = profile.get("auth")
        if auth_profile and ready:
            # 请求前记下各日志的字节偏移：操作窗口只取这之后的新增行。
            for rel in collect_files:
                pre_offsets[rel] = _size(root, rel)
            auth_cfg = _subst(auth_profile, {"probe": probe_token})
            result["auth"] = _login(port, auth_cfg, budget)
        rows = []
        for index, check in enumerate(checks):
            row = {"id": str(check.get("id") or f"check{index + 1}"),
                   "path": str(check.get("path") or "/")}
            if not ready:
                row.update(outcome="not_listening", connected=False, sent=False,
                           bytes=0, error="端口未监听")
                rows.append(row)
                continue
            expect = _expect(root, check)
            limit = MARKER_LIMIT
            if expect and not expect.get("missing"):
                limit = max(MARKER_LIMIT, int(expect.get("expect_bytes") or 0) + 1)
            request = _request(port, check, budget, limit=limit)
            row.update(request)
            if expect:
                row.update({k: v for k, v in expect.items() if k != "missing"})
                if expect.get("missing"):
                    row["expect_file"] = expect["expect_file"]
                row["outcome"] = _resource_outcome(request, expect)
            else:
                row["outcome"] = {
                    "login_page": "login_page", "page_ok": "page_ok",
                    "other_page": "other_page",
                }.get(request.get("page"), "failed")
                if request.get("error"):
                    row["outcome"] = {"refused": "refused", "timeout": "timeout",
                                      "disconnected": "disconnected"} \
                        .get(request["error"], "failed")
                if auth_profile:
                    if not (result.get("auth") or {}).get("ok"):
                        row["outcome"] = "auth_failed"
                    elif row["outcome"] == "page_ok":
                        row["outcome"] = "auth_page_ok"
                    elif row["outcome"] == "login_page":
                        row["outcome"] = "auth_page_login"
            # 进程存活观测：只回答「这条请求之后进程处于什么状态」，不判定可利用性。
            if check.get("expect") == "service_exit":
                proc.poll()
                state = {"alive_after": proc.poll() is None,
                         "exit": proc.returncode if proc.returncode is not None else None,
                         "signal": (-proc.returncode
                                    if proc.returncode is not None and proc.returncode < 0
                                    else None)}
                row["diagnostic"] = True
                row["outcome"] = _process_state(state)
            rows.append(row)

        proc.poll()
        auth_info = result.get("auth") or {}
        result["window"]["requested_at"] = auth_info.get("started") or time.time()
        result["window"]["finished"] = auth_info.get("finished") or time.time()
        result["service"]["alive_after"] = proc.poll() is None
        if proc.returncode is not None:
            result["service"]["exit"] = proc.returncode
            if proc.returncode < 0:
                result["service"]["signal"] = -proc.returncode
        result["checks"] = rows
        first = rows[0] if rows else {}
        result["outcome"] = first.get("outcome") or "failed"
        for key in ("status", "bytes", "head", "markers", "connected", "sent",
                    "stage", "error", "headers", "page", "elapsed_ms",
                    "truncated", "content_length", "sha256", "expect_file",
                    "expect_bytes", "expect_sha256"):
            if key in first:
                result[key] = first[key]
        # 进程被信号杀死时，整体口径沿用 service_exit（老归档一致）
        if result["service"].get("signal"):
            diag = [r for r in rows if r.get("diagnostic")]
            if diag or result["outcome"] == "failed":
                result["outcome"] = (_process_state(result["service"])
                                     if diag else "service_exit")
                result["diagnostic"] = True
        # 请求后在同一通道再写一条控制记录：证明请求窗口内通道仍能落盘。
        if pre_offsets and selfcheck_cfg:
            post_check = _run_selfcheck(root, selfcheck_cfg, channel_base,
                                        "post", qemu)
    finally:
        if not post_check and pre_offsets and selfcheck_cfg:
            post_check = _run_selfcheck(root, selfcheck_cfg, channel_base,
                                        "post", qemu)
        # 读取要放在杀进程之前：syslogd 被信号杀死时，缓冲区里的最后几行可能还没落盘。
        collected = {}
        window_text = {}
        meta = {}
        for rel in collect_files:
            full, chunk, info = _collect_file(
                root, rel, pre_offsets, pre_check, post_check, selfcheck_cfg)
            collected[rel] = full
            window_text[rel] = chunk
            meta[rel] = info
        result["collected"] = collected
        result["collected_window"] = window_text
        result["collected_meta"] = meta
        result["selfcheck"] = {
            "configured": bool(selfcheck_cfg),
            "pre": pre_check, "post": post_check,
            "ok": bool(selfcheck_cfg
                       and pre_check.get("exit") == 0
                       and post_check.get("exit") == 0),
        }
        probe = collect_cfg.get("probe") or {}
        if probe.get("binary"):
            try:
                subprocess.run(
                    ["/usr/sbin/chroot", str(root), "/qemu-static",
                     "/" + str(probe["binary"]).lstrip("/"),
                     *[str(a) for a in probe.get("args") or []]],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                time.sleep(float(probe.get("wait") or 0.3))
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        for extra in extras:
            try:
                os.killpg(os.getpgid(extra.pid), signal.SIGKILL)
            except OSError:
                pass
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        for info, extra in zip(extra_info, extras):
            try:
                info["alive"] = extra.poll() is None
                info["exit"] = extra.returncode
                info["out"] = Path(info["log"]).read_bytes()[-1024:].decode(
                    "latin-1", "replace")
            except (KeyError, OSError):
                info["out"] = ""
        result["extras"] = extra_info
        try:
            tail = log_path.read_bytes()[-2048:].decode("latin-1", "replace")
        except OSError:
            tail = ""
        result["log_tail"] = tail
        result["ok"] = all(
            r.get("outcome") in ("page_ok", "login_page", "other_page",
                                 "auth_page_ok", "resource_ok",
                                 "crash_observed", "no_crash")
            for r in (result.get("checks") or [{}]))
        Path(result_path).write_text(json.dumps(result, ensure_ascii=False),
                                     encoding="utf-8")


def main(argv):
    if os.environ.get("IN_NS") != "1":
        env = dict(os.environ, IN_NS="1")
        completed = subprocess.run(["unshare", "-rn", "python3", *argv],
                                   env=env)
        return completed.returncode
    subprocess.run(["ip", "link", "set", "lo", "up"], capture_output=True)
    _work(*argv[1:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
