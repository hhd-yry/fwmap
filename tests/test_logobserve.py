"""运行观察：操作 → 指定日志 → 一条可交付的结果（不启动 VM）。"""
import hashlib
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import health, logobserve, webcheck  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_logobserve")
PROBE = "FWCHECK-PASS-7c1d9a"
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
        "operation": {"kind": "login", "path": "/login.cgi", "probe": PROBE},
        "log": {"source": SOURCE, "collector_markers": ["syslogd started"],
                "fields": ["login_pass", "password"]},
        "coverage": "只覆盖本次登录和本次日志。",
    }


def runner_with(text, auth=None, exists=True, extras=True):
    def runner(_cfg, _root, _profile, session):
        data = {
            "session": session, "ok": True, "outcome": "login_page",
            "auth": auth or {"requested": True, "ok": False, "stage": "verify",
                             "status": 200, "bytes": 131,
                             "error": "响应里没有 index.asp"},
            "collected": {SOURCE: text},
            "collected_meta": {SOURCE: {"exists": exists, "size": len(text)}},
            "window": {"started": 1000.0, "requested_at": 1001.0,
                       "finished": 1002.0},
            "checks": [{"id": "web.login", "outcome": "login_page",
                        "status": 200, "bytes": 6131, "sent": True}],
        }
        if extras:
            data["extras"] = [{"cmd": "/sbin/syslogd", "exit": 0,
                               "alive": False, "out": ""}]
        return data
    return runner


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
        # 1) 只有采集器启动行 → 有效采集，但没有该操作的事件
        out = os.path.join(SCRATCH, "noevent")
        rec = logobserve.collect(root, out, "RUN-1", cfg={}, observations=[obs],
                                 runner=runner_with(
                                     "Dec  2 02:00:00 host syslog.info syslogd started: BusyBox v1.01\n"),
                                 log=lambda _m: None)[0]
        ok &= check("no app event -> no_event",
                    rec["result"]["kind"] == "no_event", rec["result"])
        ok &= check("no_event wording names the log",
                    SOURCE in rec["result"]["text"]
                    and "未观察到" in rec["result"]["text"], rec["result"]["text"])
        ok &= check("no_event does not add related events",
                    rec["related_events"] == 0, rec)
        ok &= check("log page exists", os.path.isfile(os.path.join(
            out, "observations", "obs-test", "log.html")))
        ok &= check("log page has line anchors", 'id="L1"' in open(
            os.path.join(out, "observations", "obs-test", "log.html"),
            encoding="utf-8").read())

        # 2) 标记值原样出现 → 明文
        out2 = os.path.join(SCRATCH, "plain")
        rec2 = logobserve.collect(root, out2, "RUN-2", cfg={}, observations=[obs],
                                  runner=runner_with(
                                      f"Dec  2 02:00:00 host daemon.info httpd: login_pass={PROBE}\n"),
                                  log=lambda _m: None)[0]
        ok &= check("probe in log -> plaintext",
                    rec2["result"]["kind"] == "plaintext", rec2["result"])
        ok &= check("plaintext has evidence line",
                    rec2["result"]["line"] == 1 and rec2["related_events"] == 1, rec2)
        ok &= check("plaintext says the write point is not located",
                    (rec2.get("location") or {}).get("function") == "未定位写入点",
                    rec2.get("location"))
        html = open(os.path.join(out2, "observations", "obs-test", "log.html"),
                    encoding="utf-8").read()
        ok &= check("material page hides the probe value", PROBE not in html, html[:300])

        # 3) 字段被遮盖
        out3 = os.path.join(SCRATCH, "masked")
        rec3 = logobserve.collect(root, out3, "RUN-3", cfg={}, observations=[obs],
                                  runner=runner_with(
                                      "Dec  2 02:00:00 host daemon.info httpd: login_pass=***\n"),
                                  log=lambda _m: None)[0]
        ok &= check("masked value -> masked", rec3["result"]["kind"] == "masked",
                    rec3["result"])

        # 4) 字段出现但值无法核对
        out4 = os.path.join(SCRATCH, "unverified")
        rec4 = logobserve.collect(root, out4, "RUN-4", cfg={}, observations=[obs],
                                  runner=runner_with(
                                      "Dec  2 02:00:00 host daemon.info httpd: login_pass=hunter2\n"),
                                  log=lambda _m: None)[0]
        ok &= check("unknown value -> unverified",
                    rec4["result"]["kind"] == "unverified", rec4["result"])
        html4 = open(os.path.join(out4, "observations", "obs-test", "log.html"),
                     encoding="utf-8").read()
        ok &= check("material page hides unknown secret",
                    "hunter2" not in html4, html4[:300])

        # 5) 日志没生成 → 观察未完成
        out5 = os.path.join(SCRATCH, "missing")
        rec5 = logobserve.collect(root, out5, "RUN-5", cfg={}, observations=[obs],
                                  runner=runner_with("", exists=False),
                                  log=lambda _m: None)[0]
        ok &= check("missing log -> incomplete",
                    rec5["result"]["kind"] == "incomplete", rec5["result"])
        ok &= check("incomplete names the missing source",
                    SOURCE in rec5["result"]["text"], rec5["result"]["text"])

        # 6) 操作未完成 → 观察未完成
        out6 = os.path.join(SCRATCH, "op")
        rec6 = logobserve.collect(root, out6, "RUN-6", cfg={}, observations=[obs],
                                  runner=runner_with(
                                      "syslogd started\n",
                                      auth={"requested": True, "ok": False,
                                            "stage": "post", "status": None}),
                                  log=lambda _m: None)[0]
        ok &= check("operation incomplete -> incomplete",
                    rec6["result"]["kind"] == "incomplete", rec6["result"])

        # 6b) 采集器没启动 → 观察未完成
        out6b = os.path.join(SCRATCH, "collector")
        rec6b = logobserve.collect(root, out6b, "RUN-6b", cfg={}, observations=[obs],
                                   runner=runner_with("", extras=False),
                                   log=lambda _m: None)[0]
        ok &= check("no collector -> incomplete",
                    rec6b["result"]["kind"] == "incomplete"
                    and "采集器" in rec6b["result"]["text"], rec6b["result"])

        # 7) 首页能独立展示这条观察
        with open(os.path.join(out2, "report.json"), "w", encoding="utf-8") as fh:
            json.dump({"rootfs": root, "binaries": [],
                       "stats": {"chains": 0, "kept": 0, "known": 0,
                                 "confirmed": 0, "elapsed": 1.0}}, fh)
        state = {"status": "completed", "started_at": "RUN-2",
                 "input_kind": "dir", "observation": rec2}
        health.write(out2, state=state)
        home = open(os.path.join(out2, "体检报告.md"), encoding="utf-8").read()
        ok &= check("homepage has the log observation",
                    "系统日志观察" in home and "本次观察" in home, home[:1500])
        ok &= check("homepage links the redacted log",
                    "observations/obs-test/log.html#L1" in home, home[:1500])
        ok &= check("homepage says it does not change verdicts",
                    "不增加「已排除」计数" in home, home[:1500])
    finally:
        webcheck.load_profiles = real_profiles
        webcheck.vm.available = real_available

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
