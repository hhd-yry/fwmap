"""第二类观察：静态资源一致性（不启动 VM）。"""
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import health, logobserve, resourceobserve, webcheck  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_resource_observe")
CSS = b"#logo{color:red}\n"


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def guest(css_sha=None):
    return {
        "outcome": "page_ok", "complete": True,
        "checks": [
            {"id": "web.root", "outcome": "page_ok", "status": 404,
             "bytes": 124},
            {"id": "web.css", "outcome": "resource_ok", "status": 200,
             "bytes": len(CSS), "sha256": css_sha or hashlib.sha256(CSS).hexdigest(),
             "expect_file": "webs/www/css/login.css",
             "expect_bytes": len(CSS),
             "expect_sha256": hashlib.sha256(CSS).hexdigest()},
        ],
    }


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    root = os.path.join(SCRATCH, "root")
    os.makedirs(os.path.join(root, "webs", "www", "css"))
    with open(os.path.join(root, "webs", "www", "css", "login.css"), "wb") as fh:
        fh.write(CSS)
    obs = {"id": "obs-res", "title": "静态资源", "binary": "usr/sbin/httpd",
           "kind": "resource", "checks": ["web.root", "web.css"],
           "coverage": "只覆盖根路径和 CSS。"}
    binary = Path(root, obs["binary"])
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"fixture")
    with patch.object(webcheck, "check", return_value=guest()):
        rec, = logobserve.collect(root, SCRATCH, "run-1", observations=[obs],
                                  log=lambda _m: None)
    ok &= check("resource_ok -> consistent",
                rec["result"]["kind"] == "resource_consistent"
                and rec["observation_ok"] is True, rec)
    ok &= check("resource evidence exists",
                os.path.isfile(os.path.join(SCRATCH, "observations", "obs-res",
                                            "resource.html")))
    bad = guest(css_sha="0" * 64)
    rec2 = resourceobserve.record_from_result(
        root, SCRATCH, "run-2", obs, bad, sha="a" * 64,
        evidence_prefix="observations2", log=lambda _m: None)
    ok &= check("sha mismatch -> resource_mismatch",
                rec2["result"]["kind"] == "resource_mismatch"
                and rec2["observation_ok"] is False, rec2)
    partial = guest()
    partial["checks"][1]["outcome"] = "resource_partial"
    rec3 = resourceobserve.record_from_result(
        root, SCRATCH, "run-3", obs, partial, sha="a" * 64,
        evidence_prefix="observations3", log=lambda _m: None)
    ok &= check("partial -> resource_partial",
                rec3["result"]["kind"] == "resource_partial", rec3)
    rec4 = resourceobserve.record_from_result(
        root, SCRATCH, "run-4", obs, guest(), sha="a" * 64,
        evidence_prefix="observations4", execution_id="exec-4",
        log=lambda _m: None)
    detail = Path(SCRATCH, "observations4", "obs-res", "resource.txt").read_text(
        encoding="utf-8")
    ok &= check("offline resource evidence labels both ids",
                rec4.get("execution") == "exec-4"
                and "主机归档号：run-4" in detail
                and "离线执行号：exec-4" in detail, detail)

    out = os.path.join(SCRATCH, "report")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as fh:
        json.dump({"rootfs": root, "binaries": [], "dyn_requested": False,
                   "stats": {"chains": 0, "kept": 0, "known": 0,
                             "confirmed": 0, "elapsed": 1.0}}, fh)
    with open(os.path.join(out, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"run_id": "run-1", "started_at": "2026-12-02 16:00:00",
                   "status": "completed", "input_kind": "dir", "input": root,
                   "observations": [rec]}, fh)
    log_rec = {
        "id": "obs-log", "title": "日志观察", "kind": "log",
        "binary": "sbin/httpd", "observation_ok": True,
        "operation": {"kind": "login", "path": "/login.cgi",
                      "request": {"responded": True, "status": 200,
                                  "bytes": 131, "authenticated": False,
                                  "auth_basis": "收到 HTTP 200，认证结果未确认"}},
        "log": {"source": "/var/log/messages", "bytes": 0, "lines": 0,
                "app_lines": 0, "channel": {"ok": True}, "collector": {}},
        "result": {"kind": "no_event", "text": "本次未观察到记录"},
        "related_events": 0, "coverage": "只覆盖本次日志。",
        "evidence": {},
    }
    with open(os.path.join(out, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"run_id": "run-1", "started_at": "2026-12-02 16:00:00",
                   "status": "completed", "input_kind": "dir", "input": root,
                   "observations": [log_rec, rec]}, fh)
    home = health.build(out)
    ok &= check("homepage shows resource observation",
                "静态资源一致性" in home and "与固件文件一致" in home
                and "resource.html" in home, home[:1400])
    ok &= check("homepage renders both observation types",
                "系统日志观察" in home and "静态资源一致性" in home,
                home[:1800])
    ok &= check("homepage does not add excluded count",
                "不增加「已排除」计数" in home, home[:1400])

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
