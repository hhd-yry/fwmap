"""来宾侧脚本：在私有网络命名空间里起固件自带的网页服务，发一次正常请求，写回结果。

只用标准库，由 host 侧 webcheck.py 拷进 VM 执行。

两种运行模式：
- 普通模式：重新以 `unshare -rn` 启动自己（私有 netns 里才能绑 80 且不影响宿主）；
- 命名空间内模式（IN_NS=1）：解包 → 按档案准备环境 → 起服务 → 等端口 → 发请求 → 写结果。
"""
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


def _request(port, check, budget):
    result = {"connected": False, "sent": False, "status": None, "bytes": 0,
              "head": "", "markers": [], "stage": "connect", "error": None}
    started = time.time()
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
        body = resp.read(MARKER_LIMIT)
        result.update(status=resp.status, bytes=len(body),
                      head=body[:200].decode("latin-1", "replace"),
                      headers=[f"{k}: {v}" for k, v in resp.getheaders()
                               if k.lower() in ("server", "content-type")])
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


def _work(workdir, rootfs_tgz, profile_path, session, result_path):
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

    log_path = Path(workdir) / "httpd.log"
    budget = {"connect": 3, "read": 5, "total": 15}
    budget.update((profile.get("checks") or [{}])[0].get("budget") or {})
    proc = subprocess.Popen(
        ["/usr/sbin/chroot", str(root), "/qemu-static",
         "/" + service["binary"].lstrip("/"), *service.get("args", [])],
        stdin=subprocess.DEVNULL, stdout=log_path.open("wb"),
        stderr=subprocess.STDOUT, start_new_session=True)
    result = {"session": session, "ok": False, "layout_before": before,
              "layout_after": after, "changes": changes,
              "service": {"pid": proc.pid, "alive_after": None,
                          "exit": None, "signal": None}}
    try:
        check = (profile.get("checks") or [{}])[0]
        port = int(service.get("port") or 80)
        if not _wait_port(port, time.time() + budget["total"]):
            result.update(outcome="not_listening", error="端口未监听",
                          stage="listen")
        else:
            auth = profile.get("auth")
            if auth:
                result["auth"] = _login(port, auth, budget)
            request = _request(port, check, budget)
            result.update(request)
            result["outcome"] = {
                "login_page": "login_page", "page_ok": "page_ok",
                "other_page": "other_page",
            }.get(request.get("page"), "failed")
            if request.get("error"):
                result["outcome"] = {"refused": "refused", "timeout": "timeout",
                                     "disconnected": "disconnected"} \
                    .get(request["error"], "failed")
            if auth:
                if not (result.get("auth") or {}).get("ok"):
                    result["outcome"] = "auth_failed"
                elif result["outcome"] == "page_ok":
                    result["outcome"] = "auth_page_ok"
                elif result["outcome"] == "login_page":
                    result["outcome"] = "auth_page_login"
        proc.poll()
        result["service"]["alive_after"] = proc.poll() is None
        if proc.returncode is not None:
            result["service"]["exit"] = proc.returncode
            if proc.returncode < 0:
                result["service"]["signal"] = -proc.returncode
        # 进程存活观测：只回答「这条请求之后进程处于什么状态」，不判定可利用性。
        if check.get("expect") == "service_exit":
            result["diagnostic"] = True
            result["outcome"] = _process_state(result["service"])
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            tail = log_path.read_bytes()[-2048:].decode("latin-1", "replace")
        except OSError:
            tail = ""
        result["log_tail"] = tail
        result["ok"] = result.get("outcome") in ("page_ok", "login_page", "other_page")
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
