"""运行观察：操作 → 指定日志 → 一条可交付的结果（不启动 VM）。

这一轮重点验证两件事：
- 采集通道自检：只有请求前后控制记录都落盘、窗口完整，才允许说「未观察到」；
- 事件归属：先看本次独立标记，再看字段完整值；没有标记的行不能算本次事件。
"""
import hashlib
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import health, logobserve, redact, webcheck  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_logobserve")
PROBE = "FWCHECK-RUN2A1B2C3D"
SOURCE = "/var/log/messages"


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def make_root():
    root = os.path.join(SCRATCH, "root")
    os.makedirs(os.path.join(root, "sbin"), exist_ok=True)
    with open(os.path.join(root, "sbin", "httpd"), "wb") as fh:
        fh.write(b"\x7fELFdemo")
    sha = hashlib.sha256(open(os.path.join(root, "sbin", "httpd"), "rb").read()).hexdigest()
    return root, sha


def obs_def(sha):
    return {
        "id": "obs-test",
        "title": "管理员登录请求与系统日志",
        "binary": "sbin/httpd",
        "sha256": sha,
        "profile": "p",
        "operation": {"kind": "login", "path": "/login.cgi", "probe": "{probe}"},
        "log": {"source": SOURCE, "collector_markers": ["syslogd started"],
                "fields": ["login_pass", "password"]},
        "coverage": "只覆盖本次登录和本次日志。",
    }


def default_channel(ok=True, reason=""):
    return {
        "configured": True, "ok": ok, "pre": ok, "post": ok,
        "pre_line": 1, "post_line": 3,
        "pre_marker": "FWCHECK-CH-TEST-PRE",
        "post_marker": "FWCHECK-CH-TEST-POST",
        "reason": reason,
    }


def default_window(text, complete=True):
    return {"start": 0, "end": len(text), "base": 0, "line": 1,
            "lines": len(text.splitlines()), "bytes": len(text),
            "complete": complete, "start_aligned": True}


def runner_with(text, auth=None, exists=True, extras=True, meta=None,
                window_text=None, probe=PROBE, channel=None, window=None,
                read_error=None):
    if channel is None:
        channel = default_channel()
    if window is None:
        window = default_window(text)
    if meta is None:
        meta = {}

    def runner(_cfg, _root, _profile, session):
        data = {
            "session": session, "ok": True, "outcome": "login_page",
            "probe": probe,
            "auth": auth or {"requested": True, "ok": False, "stage": "verify",
                             "status": 200, "bytes": 131,
                             "started": 1000.0, "finished": 1001.0,
                             "error": "响应里没有 index.asp"},
            "collected": {SOURCE: text},
            "collected_window": {SOURCE: text if window_text is None else window_text},
            "collected_meta": {SOURCE: {
                "exists": exists, "size": len(text),
                "read_bytes": len(text), "read_full": True,
                "truncated": False, "read_error": read_error,
                "window": window, "selfcheck": channel,
            }},
            "window": {"started": 999.0, "requested_at": 1000.0,
                       "finished": 1001.0},
            "checks": [{"id": "web.login", "outcome": "login_page",
                        "status": 200, "bytes": 6131, "sent": True}],
        }
        data["collected_meta"][SOURCE].update(meta)
        if extras:
            data["extras"] = [{"cmd": "/sbin/syslogd", "exit": 0,
                               "alive": False, "out": ""}]
        return data
    return runner


def collect(obs, text, name, **kwargs):
    out = os.path.join(SCRATCH, name)
    rec = logobserve.collect(
        os.path.join(SCRATCH, "root"), out, "RUN-" + name, cfg={},
        observations=[obs], runner=runner_with(text, **kwargs),
        log=lambda _m: None)[0]
    return rec, out


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    root, sha = make_root()
    obs = obs_def(sha)
    profile = {
        "name": "p", "arch": "mips",
        "firmware": {"binary": "sbin/httpd", "elf_sha256": sha},
        "service": {"binary": "sbin/httpd", "port": 80},
        "checks": [{"id": "web.login", "path": "/"}],
    }
    real_profiles = webcheck.load_profiles
    real_available = webcheck.vm.available
    webcheck.load_profiles = lambda folder=None: {"p": profile}
    webcheck.vm.available = lambda _cfg=None: (True, "")
    try:
        # 1) 通道自检通过，窗口里只有采集器启动行和控制记录 → 有效 no_event
        text = ("Dec  2 02:00:00 host syslog.info syslogd started: BusyBox v1.01\n"
                "Dec  2 02:00:01 host user.info fwmap: FWCHECK-CH-TEST-PRE\n"
                "Dec  2 02:00:02 host user.info fwmap: FWCHECK-CH-TEST-POST\n")
        rec, out = collect(obs, text, "noevent", window_text="")
        ok &= check("channel ok + no app -> no_event",
                    rec["result"]["kind"] == "no_event", rec["result"])
        ok &= check("no_event wording names the log",
                    SOURCE in rec["result"]["text"]
                    and "未观察到" in rec["result"]["text"], rec["result"]["text"])
        ok &= check("no_event is marked usable",
                    rec["observation_ok"] is True, rec)
        ok &= check("no_event does not add related events",
                    rec["related_events"] == 0, rec)
        ok &= check("log page exists", os.path.isfile(os.path.join(
            out, "observations", "obs-test", "log.html")))
        ok &= check("log page has line anchors", 'id="L1"' in open(
            os.path.join(out, "observations", "obs-test", "log.html"),
            encoding="utf-8").read())

        # 2) 通道自检没通过 + 空日志 → 不能输出「未观察到」
        rec2, _ = collect(obs, "", "channel-fail",
                          channel=default_channel(False, "请求后的控制记录没有落到日志"))
        ok &= check("channel failed -> channel_unverified",
                    rec2["result"]["kind"] == "channel_unverified", rec2["result"])
        ok &= check("channel failed says cannot tell no-record from no-capture",
                    "采集通道有效性未核实" in rec2["result"]["text"]
                    and "无法判断" in rec2["result"]["text"],
                    rec2["result"]["text"])
        ok &= check("channel failed is not marked usable",
                    rec2["observation_ok"] is False, rec2)

        # 3) 读取失败 → 观察未完成，不能当成 0 行
        rec3, _ = collect(obs, "", "read-error", read_error="PermissionError")
        ok &= check("read error -> incomplete",
                    rec3["result"]["kind"] == "incomplete"
                    and "读取失败" in rec3["result"]["text"], rec3["result"])

        # 4) 窗口不完整 → 不输出「未观察到」
        rec4, _ = collect(obs, "", "window-partial",
                          window=default_window("", complete=False))
        ok &= check("partial window -> window_partial",
                    rec4["result"]["kind"] == "window_partial", rec4["result"])
        ok &= check("partial window says cannot confirm",
                    "无法确认" in rec4["result"]["text"], rec4["result"]["text"])

        # 5) 通用 httpd/login 行没有本次标记 → 无法归属，不算事件
        rec5, _ = collect(
            obs, "Dec  2 02:00:00 host daemon.info httpd: login failed for admin\n",
            "unattributed")
        ok &= check("generic line -> unattributed",
                    rec5["result"]["kind"] == "unattributed", rec5["result"])
        ok &= check("generic line is not counted as related",
                    rec5["related_events"] == 0 and rec5["unattributed_events"] == 1,
                    rec5)
        ok &= check("unattributed says why",
                    "没有本次独立标记" in rec5["result"]["text"],
                    rec5["result"]["text"])

        # 6) 标记原样出现在字段值 → 明文；计数真正累加
        rec6, out6 = collect(
            obs,
            f"Dec  2 02:00:00 host daemon.info httpd: login_pass={PROBE}\n"
            f"Dec  2 02:00:01 host daemon.info httpd: login_pass={PROBE}\n",
            "plain")
        ok &= check("exact probe -> plaintext",
                    rec6["result"]["kind"] == "plaintext", rec6["result"])
        ok &= check("multiple events -> related_events 2",
                    rec6["related_events"] == 2 and len(rec6["events"]) == 2, rec6)
        ok &= check("plaintext has evidence line",
                    rec6["result"]["line"] == 1, rec6)
        ok &= check("plaintext says the write point is not located",
                    (rec6.get("location") or {}).get("function") == "未定位写入点",
                    rec6.get("location"))
        html = open(os.path.join(out6, "observations", "obs-test", "log.html"),
                    encoding="utf-8").read()
        ok &= check("material page hides the probe value", PROBE not in html, html[:300])

        # 7) 字段值只是包含标记，不是完整值 → 不能判明文
        rec7, _ = collect(
            obs, f"Dec  2 02:00:00 host daemon.info httpd: login_pass=prefix{PROBE}\n",
            "prefix")
        ok &= check("probe only as substring -> unverified",
                    rec7["result"]["kind"] == "unverified", rec7["result"])

        # 8) 字段被遮盖
        rec8, _ = collect(
            obs, f"Dec  2 02:00:00 host daemon.info httpd: request {PROBE} "
                 "login_pass=***\n",
            "masked")
        ok &= check("masked value -> masked", rec8["result"]["kind"] == "masked",
                    rec8["result"])

        # 9) 字段出现但值无法核对
        rec9, out9 = collect(
            obs, f"Dec  2 02:00:00 host daemon.info httpd: user {PROBE} "
                 "login_pass=hunter2\n",
            "unverified")
        ok &= check("unknown value -> unverified",
                    rec9["result"]["kind"] == "unverified", rec9["result"])
        html9 = open(os.path.join(out9, "observations", "obs-test", "log.html"),
                     encoding="utf-8").read()
        ok &= check("material page hides unknown secret",
                    "hunter2" not in html9, html9[:300])

        # 10) 有本次标记，但事件里没有字段
        rec10, _ = collect(
            obs, f"Dec  2 02:00:00 host daemon.info httpd: request {PROBE}\n",
            "field-missing")
        ok &= check("attributed without field -> field_missing",
                    rec10["result"]["kind"] == "field_missing", rec10["result"])

        # 11) 日志没生成 → 观察未完成
        rec11, _ = collect(obs, "", "missing", exists=False)
        ok &= check("missing log -> incomplete",
                    rec11["result"]["kind"] == "incomplete", rec11["result"])
        ok &= check("incomplete names the missing source",
                    SOURCE in rec11["result"]["text"], rec11["result"]["text"])

        # 12) 操作未完成 → 观察未完成
        rec12, _ = collect(
            obs, "syslogd started\n", "op",
            auth={"requested": True, "ok": False, "stage": "post", "status": None})
        ok &= check("operation incomplete -> incomplete",
                    rec12["result"]["kind"] == "incomplete", rec12["result"])

        # 13) 采集器没启动 → 观察未完成
        rec13, _ = collect(obs, "", "collector", extras=False)
        ok &= check("no collector -> incomplete",
                    rec13["result"]["kind"] == "incomplete"
                    and "采集器" in rec13["result"]["text"], rec13["result"])

        # 14) 首页：拆开请求/认证，写出通道自检和真实事件数
        with open(os.path.join(out6, "report.json"), "w", encoding="utf-8") as fh:
            json.dump({"rootfs": root, "binaries": [],
                       "stats": {"chains": 0, "kept": 0, "known": 0,
                                 "confirmed": 0, "elapsed": 1.0}}, fh)
        state = {"status": "completed", "started_at": "RUN-plain",
                 "input_kind": "dir", "observation": rec6}
        health.write(out6, state=state)
        home = open(os.path.join(out6, "体检报告.md"), encoding="utf-8").read()
        ok &= check("homepage has the log observation",
                    "系统日志观察" in home and "本次观察" in home, home[:1500])
        ok &= check("homepage splits request from auth",
                    "请求：已收到响应" in home and "认证结果：未确认" in home,
                    home[:1500])
        ok &= check("homepage writes channel selfcheck",
                    "采集通道自检：通过" in home, home[:1500])
        ok &= check("homepage shows real related count",
                    "关联事件：2 条" in home, home[:1500])
        ok &= check("homepage links the redacted log",
                    "observations/obs-test/log.html#L1" in home, home[:1500])
        ok &= check("homepage says it does not change verdicts",
                    "不增加「已排除」计数" in home, home[:1500])
        ok &= check("homepage does not say 操作完成：是",
                    "操作完成：是" not in home, home[:1500])

        # 15) 旧归档没有通道字段 → 精确写明「通道有效性未核实」
        old_out = os.path.join(SCRATCH, "old")
        os.makedirs(old_out, exist_ok=True)
        with open(os.path.join(old_out, "report.json"), "w", encoding="utf-8") as fh:
            json.dump({"rootfs": root, "binaries": [],
                       "stats": {"chains": 0, "kept": 0, "known": 0,
                                 "confirmed": 0, "elapsed": 1.0}}, fh)
        old_obs = {
            "schema": 1, "id": "obs-old", "title": "管理员登录请求与系统日志",
            "binary": "sbin/httpd",
            "operation": {"kind": "login", "path": "/login.cgi", "confirmed": True,
                          "basis": "收到 HTTP 200（131 字节）"},
            "log": {"source": SOURCE, "collected": True, "bytes": 0, "lines": 0,
                    "window_text": "11:59:12–11:59:13",
                    "collector": {"cmd": "/sbin/syslogd -O /var/log/messages",
                                  "exit": 0}},
            "result": {"kind": "no_event",
                       "text": "本次在 /var/log/messages 未观察到该操作的记录"},
            "related_events": 0, "coverage": "只覆盖本次登录和本次日志。",
            "evidence": {"path": "observations/obs-old/log.html", "line": 0},
        }
        health.write(old_out, state={"status": "completed",
                                     "observation": old_obs})
        old_home = open(os.path.join(old_out, "体检报告.md"),
                        encoding="utf-8").read()
        sentence = ("登录请求收到响应，认证结果未确认；本次读取日志 0 字节，"
                    "采集通道有效性未核实。")
        ok &= check("old archive uses the exact sentence", sentence in old_home,
                    old_home[:1200])
        ok &= check("old archive does not pretend no-event is verified",
                    "不能区分「确实没有记录」与「没有采到」" in old_home,
                    old_home[:1200])

        # 16) 静态分析失败时仍显示已完成的观察
        fail_out = os.path.join(SCRATCH, "failed-obs")
        os.makedirs(fail_out, exist_ok=True)
        with open(os.path.join(fail_out, "run.json"), "w", encoding="utf-8") as fh:
            json.dump({"status": "failed",
                       "stages": [{"name": "log_obs", "ok": True}],
                       "observation": rec6}, fh, ensure_ascii=False)
        failed = health.build(fail_out)
        ok &= check("static failure still shows observation",
                    "静态分析没有产出结果" in failed and "系统日志观察" in failed
                    and "本次观察" in failed, failed[:1200])

        # 17) 共享脱敏：带引号的 JSON 字段名也要遮
        redacted = redact.line('{"password":"example","login_pass":"hunter2"}')
        ok &= check("redact quoted json field names",
                    "example" not in redacted and "hunter2" not in redacted,
                    redacted)
        keep = redact.line('{"password":"[redacted]"}')
        ok &= check("redact keeps explicit mask", "[redacted]" in keep, keep)
    finally:
        webcheck.load_profiles = real_profiles
        webcheck.vm.available = real_available

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
