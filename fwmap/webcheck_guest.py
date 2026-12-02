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
            "username": auth.get("username") or ""}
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
    return info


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
    for rel in collect_cfg.get("create") or []:
        path = root / str(rel).lstrip("/")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch(exist_ok=True)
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

    log_path = Path(workdir) / "httpd.log"
    proc = subprocess.Popen(
        ["/usr/sbin/chroot", str(root), "/qemu-static",
         "/" + service["binary"].lstrip("/"), *service.get("args", [])],
        stdin=subprocess.DEVNULL, stdout=log_path.open("wb"),
        stderr=subprocess.STDOUT, start_new_session=True)
    result = {"session": session, "ok": False, "layout_before": before,
              "layout_after": after, "changes": changes,
              "window": {"started": started_at, "requested_at": None,
                         "finished": None},
              "service": {"pid": proc.pid, "alive_after": None,
                          "exit": None, "signal": None}}
    try:
        port = int(service.get("port") or 80)
        ready = _wait_port(port, time.time() + budget["total"])
        auth = profile.get("auth")
        if auth and ready:
            result["auth"] = _login(port, auth, budget)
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
                if auth:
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
        result["window"]["requested_at"] = time.time()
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
    finally:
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
        collected = {}
        meta = {}
        for rel in collect_files:
            path = root / rel.lstrip("/")
            try:
                data = path.read_bytes()[-8192:]
                collected[rel] = data.decode("latin-1", "replace")
                meta[rel] = {"exists": True, "size": path.stat().st_size}
            except OSError as exc:
                collected[rel] = ""
                meta[rel] = {"exists": path.exists(),
                             "error": type(exc).__name__}
        result["collected"] = collected
        result["collected_meta"] = meta
        result["window"]["finished"] = time.time()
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
