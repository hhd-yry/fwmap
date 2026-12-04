"""离线动态观察：pack → VM 结果 → attach（不启动 VM）。"""
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
from pathlib import Path
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import health, logobserve, observation, offline_runner, webcheck  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_observation_offline")
SOURCE = "/var/log/messages"
PROBE = "FWCHECK-RUN2A1B2C3"


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)


def guest_result():
    pre = "FWCHECK-CH-TEST-PRE"
    post = "FWCHECK-CH-TEST-POST"
    text = (f"Dec  2 02:00:00 host user.info fwmap: {pre}\n"
            f"Dec  2 02:00:02 host user.info fwmap: {post}\n")
    meta = {
        "exists": True, "size": len(text), "read_bytes": len(text),
        "read_full": True, "truncated": False, "read_error": None,
        "window": {"start": len(f"Dec  2 02:00:00 host user.info fwmap: {pre}\n"),
                   "end": len(text), "base": 0, "line": 2, "lines": 1,
                   "bytes": len(text), "complete": True, "start_aligned": True},
        "selfcheck": {"configured": True, "ok": True, "pre": True, "post": True,
                      "pre_line": 1, "post_line": 2, "reason": "",
                      "pre_marker": pre, "post_marker": post},
    }
    return {
        "session": "session-test",
        "probe": PROBE,
        "outcome": "auth_failed",
        "auth": {"requested": True, "ok": False, "stage": "verify",
                 "status": 200, "bytes": 131,
                 "started": 1000.0, "finished": 1001.0},
        "collected": {SOURCE: text},
        "collected_window": {SOURCE: ""},
        "collected_meta": {SOURCE: meta},
        "extras": [{"cmd": "/sbin/syslogd -O /var/log/messages", "exit": 0,
                    "alive": False, "out": ""}],
        "window": {"started": 999.0, "requested_at": 1000.0,
                   "finished": 1001.0},
        "created": [{"path": SOURCE, "from_bytes": 0}],
        "log_tail": "TAIL_SECRET",
        "head": "HEAD_SECRET",
        "headers": ["Set-Cookie: COOKIE_SECRET"],
    }


def make_result(bundle_manifest, guest, execution_id="exec-test-0001",
                bundle_id=None, profile_sha=None):
    profile = bundle_manifest["profiles"][0]
    return {
        "schema": 1,
        "kind": "observation-result",
        "bundle_id": bundle_id or bundle_manifest["bundle_id"],
        "manifest_sha256": bundle_manifest["manifest_sha256"],
        "run_id": bundle_manifest["run_id"],
        "execution_id": execution_id,
        "runner_version": "1",
        "started_at": "2026-12-02T15:00:00+0800",
        "finished_at": "2026-12-02T15:00:10+0800",
        "status": "completed",
        "environment": {"python": "3.10.12", "qemu": "qemu-mips 6.2.0"},
        "target": {"binary": bundle_manifest["target"]["binary"],
                   "binary_sha256": bundle_manifest["target"]["binary_sha256"]},
        "profiles": [{
            "name": profile["name"], "version": profile["version"],
            "sha256": profile_sha or profile["sha256"],
            "digest": profile["digest"],
            "guest_session": "session-test",
            "result": guest,
        }],
    }


def write_result(path, result):
    data = json.dumps(result, ensure_ascii=False, indent=1).encode("utf-8")
    with tarfile.open(path, "w:gz") as archive:
        info = tarfile.TarInfo("result.json")
        info.size = len(data)
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(data))


def read_tar_json(path, suffix):
    with tarfile.open(path, "r:*") as archive:
        member = next(m for m in archive.getmembers()
                      if m.name.endswith("/" + suffix) or m.name == suffix)
        stream = archive.extractfile(member)
        return json.loads(stream.read().decode("utf-8"))


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    rootfs = os.path.join(SCRATCH, "rootfs")
    os.makedirs(os.path.join(rootfs, "sbin"), exist_ok=True)
    binary = os.path.join(rootfs, "sbin", "httpd")
    with open(binary, "wb") as fh:
        fh.write(b"\x7fELF-offline-demo")
    binary_sha = sha(binary)

    outdir = os.path.join(SCRATCH, "out")
    os.makedirs(outdir, exist_ok=True)
    write_json(os.path.join(outdir, "report.json"), {
        "rootfs": rootfs, "binaries": [], "dyn_requested": False,
        "stats": {"chains": 0, "kept": 0, "known": 0, "confirmed": 0,
                  "elapsed": 1.0},
    })
    write_json(os.path.join(outdir, "run.json"), {
        "input": rootfs, "input_kind": "dir", "status": "completed",
        "started_at": "2026-12-02 14:00:00", "host_only": True,
        "unpack": {"rootfs": rootfs},
        "stages": [{"name": "host_only", "ok": True, "detail": "仅主机报告"}],
    })
    obs = {
        "schema": 2, "id": "obs-test", "title": "测试登录观察",
        "binary": "sbin/httpd", "sha256": binary_sha, "profile": "p",
        "operation": {"kind": "login", "path": "/login.cgi",
                      "probe": "{probe}"},
        "log": {"source": SOURCE, "collector_markers": ["syslogd started"],
                "fields": ["login_pass", "password"]},
        "coverage": "只覆盖本次登录和本次日志。",
    }
    profile = {
        "name": "p", "version": 2, "arch": "mips",
        "firmware": {"binary": "sbin/httpd", "elf_sha256": binary_sha},
        "service": {"binary": "sbin/httpd", "port": 80},
    }
    obs_path = os.path.join(SCRATCH, "obs.json")
    profile_path = os.path.join(SCRATCH, "profile.json")
    write_json(obs_path, obs)
    write_json(profile_path, profile)
    obs["_path"] = obs_path
    profile["_path"] = profile_path

    real_load = logobserve.load
    real_profiles = webcheck.load_profiles
    logobserve.load = lambda folder=None: [obs]
    webcheck.load_profiles = lambda folder=None: {"p": profile}
    try:
        export = observation.pack(outdir)
        bundle = os.path.join(outdir, export["bundle"])
        ok &= check("pack writes a bundle", os.path.isfile(bundle), bundle)
        names = set()
        run_member = None
        with tarfile.open(bundle, "r:*") as archive:
            for member in archive.getmembers():
                if member.name.endswith("/run.sh"):
                    run_member = member
                if "/" in member.name:
                    names.add(member.name.split("/", 1)[1])
        for want in ("manifest.json", "run.sh", "checksums.sha256",
                     "input/rootfs.tar.gz", "input/profiles/p.json",
                     "input/observations/obs-test.json",
                     "runner/run_observation.py", "runner/webcheck_guest.py"):
            ok &= check(f"bundle has {want}", want in names, sorted(names))
        ok &= check("run.sh is executable in the bundle",
                    run_member is not None and bool(run_member.mode & 0o111),
                    run_member and oct(run_member.mode))
        with tarfile.open(bundle, "r:*") as archive:
            run_data = archive.extractfile(run_member).read()
        ok &= check("run.sh uses LF for the VM",
                    b"\r\n" not in run_data and run_data.startswith(b"#!/bin/sh"),
                    run_data[:80])
        manifest = read_tar_json(bundle, "manifest.json")
        ok &= check("manifest records target sha",
                    manifest["target"]["binary_sha256"] == binary_sha, manifest)
        ok &= check("export snapshot keeps profile/observation definitions",
                    os.path.isfile(os.path.join(outdir, "offline", "snapshot",
                                                "manifest.json"))
                    and os.path.isfile(os.path.join(outdir, "offline", "snapshot",
                                                    "profiles", "p.json"))
                    and os.path.isfile(os.path.join(outdir, "offline", "snapshot",
                                                    "observations", "obs-test.json")))
        ok &= check("manifest does not leak host absolute path",
                    "C:\\" not in json.dumps(manifest, ensure_ascii=False),
                    manifest.get("input"))
        ok &= check("manifest digest is stable",
                    manifest["manifest_sha256"] == observation.manifest_digest(manifest),
                    manifest["manifest_sha256"])
        packed_run = json.load(open(os.path.join(outdir, "run.json"),
                                    encoding="utf-8"))
        ok &= check("old report gets an independent run_id on export",
                    packed_run.get("run_id")
                    and packed_run.get("run_id") != packed_run.get("started_at")
                    and packed_run.get("legacy_run_id"), packed_run.get("run_id"))
        bundle_text = open(bundle, "rb").read()
        ok &= check("bundle is non-empty", len(bundle_text) > 1000, len(bundle_text))

        # VM 侧先验包：完整包通过，篡改后被拒绝
        unpack = os.path.join(SCRATCH, "unpack")
        os.makedirs(unpack, exist_ok=True)
        with tarfile.open(bundle, "r:*") as archive:
            archive.extractall(unpack)
        bundle_dir = os.path.join(unpack, manifest["bundle_id"])
        try:
            offline_runner._verify_checksums(__import__("pathlib").Path(bundle_dir))
            verified = True
        except ValueError:
            verified = False
        ok &= check("runner verifies the intact package", verified)
        with open(os.path.join(bundle_dir, "run.sh"), "a", encoding="utf-8") as fh:
            fh.write("\n# tampered\n")
        try:
            offline_runner._verify_checksums(__import__("pathlib").Path(bundle_dir))
            tamper_rejected = False
        except ValueError:
            tamper_rejected = True
        ok &= check("runner rejects a tampered file", tamper_rejected)

        # 正常回传
        result = make_result(manifest, guest_result())
        result_path = os.path.join(outdir, "result.tar.gz")
        write_result(result_path, result)

        # 同秒启动、不同 run_id 的两份报告不能串包
        out2 = os.path.join(SCRATCH, "same-second")
        os.makedirs(os.path.join(out2, "offline"), exist_ok=True)
        shutil.copyfile(os.path.join(outdir, "report.json"),
                        os.path.join(out2, "report.json"))
        run2_data = json.load(open(os.path.join(outdir, "run.json"),
                                   encoding="utf-8"))
        run2_data["run_id"] = "different-run-id"
        write_json(os.path.join(out2, "run.json"), run2_data)
        shutil.copyfile(os.path.join(outdir, "offline", "export.json"),
                        os.path.join(out2, "offline", "export.json"))
        try:
            observation.attach(out2, result_path, log=lambda _m: None)
            same_second_rejected = False
        except ValueError:
            same_second_rejected = True
        ok &= check("same-second reports do not share results",
                    same_second_rejected)

        # 复用输出目录后，旧导出清单不能挂到新报告
        run_path = os.path.join(outdir, "run.json")
        original_run = open(run_path, "rb").read()
        changed = json.loads(original_run.decode("utf-8"))
        changed["run_id"] = "another-report-id"
        changed["started_at"] = "2026-12-02 15:59:59"
        write_json(run_path, changed)
        try:
            observation.attach(outdir, result_path, log=lambda _m: None)
            stale_rejected = False
        except ValueError:
            stale_rejected = True
        with open(run_path, "wb") as fh:
            fh.write(original_run)
        ok &= check("old export cannot attach to a new report", stale_rejected)

        imported = observation.attach(outdir, result_path, log=lambda _m: None)
        ok &= check("attach imports an execution",
                    imported["status"] == "imported"
                    and imported["execution_id"] == "exec-test-0001", imported)
        run = json.load(open(os.path.join(outdir, "run.json"), encoding="utf-8"))
        rec = run.get("observation") or {}
        ok &= check("attach produces a no_event record",
                    rec.get("result", {}).get("kind") == "no_event"
                    and rec.get("observation_ok") is True, rec.get("result"))
        ok &= check("offline evidence path is per execution",
                    rec.get("evidence", {}).get("path", "").startswith(
                        "offline/evidence/exec-test-0001/"), rec.get("evidence"))
        ok &= check("evidence page exists",
                    os.path.isfile(os.path.join(
                        outdir, "offline", "evidence", "exec-test-0001",
                        "obs-test", "log.html")))
        saved = json.load(open(os.path.join(outdir, "offline", "result.json"),
                               encoding="utf-8"))
        saved_guest = saved.get("profiles", [{}])[0].get("result", {})
        saved_text = json.dumps(saved, ensure_ascii=False)
        ok &= check("shareable result drops raw collected fields",
                    "collected" not in saved_guest
                    and "collected_window" not in saved_guest,
                    saved_guest.keys())
        ok &= check("shareable result drops tail/head/cookie",
                    "TAIL_SECRET" not in saved_text
                    and "HEAD_SECRET" not in saved_text
                    and "COOKIE_SECRET" not in saved_text,
                    saved_guest.keys())
        home = open(os.path.join(outdir, "体检报告.md"), encoding="utf-8").read()
        ok &= check("homepage shows offline observation",
                    "系统日志观察" in home and "动态观察（离线）" in home
                    and "已回传" in home, home[:1600])

        # 重复导入：只显示一次
        before = json.load(open(os.path.join(outdir, "run.json"), encoding="utf-8"))
        again = observation.attach(outdir, result_path, log=lambda _m: None)
        after = json.load(open(os.path.join(outdir, "run.json"), encoding="utf-8"))
        ok &= check("duplicate import is idempotent",
                    again.get("status") == "duplicate"
                    and before == after, again)
        executions = os.listdir(os.path.join(outdir, "offline", "executions"))
        ok &= check("duplicate import does not add an execution",
                    len([x for x in executions if x.endswith(".json")]) == 1,
                    executions)

        # 第二次执行：证据不覆盖第一次
        second = make_result(manifest, guest_result(), execution_id="exec-test-0002")
        second_path = os.path.join(outdir, "result2.tar.gz")
        write_result(second_path, second)
        observation.attach(outdir, second_path, log=lambda _m: None)
        run2 = json.load(open(os.path.join(outdir, "run.json"), encoding="utf-8"))
        ok &= check("second execution gets its own evidence",
                    "exec-test-0002" in
                    run2["observation"]["evidence"]["path"], run2["observation"])
        ok &= check("first execution evidence is still there",
                    os.path.isfile(os.path.join(
                        outdir, "offline", "evidence", "exec-test-0001",
                        "obs-test", "log.html")))

        # 错包：拒绝，且不改原报告
        bad = make_result(manifest, guest_result(), execution_id="exec-bad-0002",
                          bundle_id="obs-wrong")
        bad_path = os.path.join(outdir, "bad.tar.gz")
        write_result(bad_path, bad)
        before = json.load(open(os.path.join(outdir, "run.json"), encoding="utf-8"))
        try:
            observation.attach(outdir, bad_path, log=lambda _m: None)
            rejected = False
        except ValueError:
            rejected = True
        after = json.load(open(os.path.join(outdir, "run.json"), encoding="utf-8"))
        ok &= check("wrong bundle is rejected", rejected)
        ok &= check("wrong bundle does not change run.json", before == after)
        ok &= check("wrong bundle does not add evidence",
                    not os.path.isdir(os.path.join(outdir, "offline", "evidence",
                                                   "obs-bad")))

        # 结果包路径穿越/成员过多：拒绝
        evil_path = os.path.join(outdir, "evil.tar.gz")
        with tarfile.open(evil_path, "w:gz") as archive:
            info = tarfile.TarInfo("../evil")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
            data = json.dumps(result, ensure_ascii=False).encode()
            info = tarfile.TarInfo("result.json")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        try:
            observation._read_result_tar(evil_path)
            evil_rejected = False
        except ValueError:
            evil_rejected = True
        ok &= check("result tar path traversal is rejected", evil_rejected)

        many_path = os.path.join(outdir, "many.tar.gz")
        with tarfile.open(many_path, "w:gz") as archive:
            data = json.dumps(result, ensure_ascii=False).encode()
            info = tarfile.TarInfo("result.json")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
            for i in range(observation.RESULT_MEMBER_LIMIT):
                info = tarfile.TarInfo(f"junk/{i}")
                info.size = 0
                archive.addfile(info, io.BytesIO(b""))
        try:
            observation._read_result_tar(many_path)
            many_rejected = False
        except ValueError:
            many_rejected = True
        ok &= check("too many result members are rejected", many_rejected)

        with observation._attach_lock(outdir):
            try:
                observation.attach(outdir, result_path, log=lambda _m: None)
                lock_rejected = False
            except ValueError:
                lock_rejected = True
        ok &= check("concurrent attach is rejected", lock_rejected)

        # 进程被杀后留下的空锁文件不应阻塞下一次导入
        lock_path = os.path.join(outdir, "offline", ".attach.lock")
        with open(lock_path, "w", encoding="utf-8") as fh:
            fh.write("")
        stale_result = observation.attach(outdir, result_path,
                                          log=lambda _m: None)
        ok &= check("stale lock file does not block retry",
                    stale_result.get("status") == "duplicate", stale_result)

        # 合法但超时：导入为「观察未完成」
        timeout_guest = {"session": "session-test", "outcome": "not_run",
                         "complete": False, "reason": "VM 执行超时"}
        timeout = make_result(manifest, timeout_guest,
                              execution_id="exec-timeout-0003")
        timeout_path = os.path.join(outdir, "timeout.tar.gz")
        write_result(timeout_path, timeout)
        observation.attach(outdir, timeout_path, log=lambda _m: None)
        timeout_run = json.load(open(os.path.join(outdir, "run.json"),
                                     encoding="utf-8"))
        trec = timeout_run.get("observation") or {}
        ok &= check("valid timeout becomes incomplete",
                    trec.get("result", {}).get("kind") == "incomplete"
                    and "观察未完成" in trec.get("result", {}).get("text", ""),
                    trec.get("result"))
        timeout_home = open(os.path.join(outdir, "体检报告.md"),
                            encoding="utf-8").read()
        ok &= check("timeout homepage says observation incomplete",
                    "系统日志观察未完成" in timeout_home, timeout_home[:1200])

        # 首页发布临时失败：第一次不宣布成功，重试同一包可续传
        retry = make_result(manifest, guest_result(),
                            execution_id="exec-retry-0004")
        retry_path = os.path.join(outdir, "retry.tar.gz")
        write_result(retry_path, retry)
        real_write = health.write

        def boom(*_a, **_k):
            raise OSError("临时 I/O 错误")

        health.write = boom
        try:
            try:
                observation.attach(outdir, retry_path, log=lambda _m: None)
                failed_as_expected = False
            except ValueError:
                failed_as_expected = True
        finally:
            health.write = real_write
        ok &= check("publish failure is not reported as imported", failed_as_expected)
        retry_receipt = os.path.join(outdir, "offline", "executions",
                                     "exec-retry-0004.json")
        receipt = json.load(open(retry_receipt, encoding="utf-8"))
        ok &= check("failed publish leaves a resumable receipt",
                    receipt.get("published") is False
                    and bool(receipt.get("records")), receipt)
        repaired = observation.attach(outdir, retry_path, log=lambda _m: None)
        ok &= check("retry repairs the missing homepage",
                    repaired.get("status") == "repaired"
                    and os.path.isfile(os.path.join(outdir, "体检报告.html")),
                    repaired)
        receipt = json.load(open(retry_receipt, encoding="utf-8"))
        ok &= check("repaired receipt is marked published",
                    receipt.get("published") is True, receipt)

        # 分享件：只含脱敏观察和证据，链接都在包内
        with open(os.path.join(outdir, "offline", "raw-secret.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("SECRET_SAMPLE should not be shared\n")
        share_path = os.path.join(outdir, "share.zip")
        observation.share(outdir, share_path, log=lambda _m: None)
        import zipfile
        with zipfile.ZipFile(share_path) as zf:
            names = set(zf.namelist())
            text = "\n".join(zf.read(n).decode("utf-8", "replace")
                             for n in names
                             if n.endswith((".html", ".json", ".md", ".txt")))
            index = zf.read("index.html").decode("utf-8")
        ok &= check("share has index and manifest",
                    "index.html" in names and "manifest.json" in names, names)
        ok &= check("share contains no sample secret or host path",
                    "SECRET_SAMPLE" not in text and "C:\\" not in text)
        ok &= check("share has redacted evidence",
                    any(n.endswith("log.html") for n in names)
                    and "脱敏" in index, index[:500])

        # 分享目录不能删除用户已有目录
        user_dir = os.path.join(outdir, "user-dir")
        os.makedirs(user_dir, exist_ok=True)
        keep = os.path.join(user_dir, "keep.txt")
        with open(keep, "w", encoding="utf-8") as fh:
            fh.write("keep me")
        try:
            observation.share(outdir, user_dir, log=lambda _m: None)
            overwrite_rejected = False
        except ValueError:
            overwrite_rejected = True
        ok &= check("share refuses an existing directory",
                    overwrite_rejected and open(keep, encoding="utf-8").read()
                    == "keep me")
        try:
            observation.share(outdir, outdir, log=lambda _m: None)
            ancestor_rejected = False
        except ValueError:
            ancestor_rejected = True
        ok &= check("share refuses the report directory itself",
                    ancestor_rejected)

        # 打包中断不能改变上一份有效包
        bundle_path = os.path.join(outdir, export["bundle"])
        before_sha = sha(bundle_path)
        real_write_tar = observation._write_tar

        def broken_write(*args, **kwargs):
            target = args[1]
            with open(target, "wb") as fh:
                fh.write(b"partial")
            raise RuntimeError("模拟取消")

        observation._write_tar = broken_write
        try:
            observation.pack(outdir, bundle_path, log=lambda _m: None)
            pack_failed = False
        except RuntimeError:
            pack_failed = True
        finally:
            observation._write_tar = real_write_tar
        ok &= check("cancelled pack keeps the previous bundle",
                    pack_failed and sha(bundle_path) == before_sha)
        import re
        links = [x.split("#", 1)[0] for x in re.findall(
            r'href="([^"]+)"', index) if x and not x.startswith(("#", "http"))]
        ok &= check("all share links point inside the package",
                    all((link in names) or
                        (os.path.join("evidence", link) in names)
                        for link in links), links[:20])

        run_path = Path(outdir, "run.json")
        before_share = run_path.read_bytes()
        try:
            state = json.loads(before_share)
            original = state["offline_observations"][0]
            missing = dict(original)
            missing["evidence"] = {}
            missing["events"] = [{"line": 1}]
            state["offline_observations"] = [missing]
            write_json(run_path, state)
            observation.share(outdir, share_path, log=lambda _m: None)
            with zipfile.ZipFile(share_path) as zf:
                checks = json.loads(zf.read("manifest.json"))["checks"]
                page = zf.read("index.html").decode()
            ok &= check("missing evidence produces no broken page or event links",
                        all(c["evidence"] is None for c in checks)
                        and 'href="evidence/' not in page and "#L1</td>" in page)
        finally:
            run_path.write_bytes(before_share)

        result_file = Path(SCRATCH, "vm-result.tar.gz")
        offline_runner._package({"sequence": 1}, [], result_file)
        previous_result = result_file.read_bytes()
        with patch.object(tarfile.TarFile, "addfile", side_effect=InterruptedError):
            try:
                offline_runner._package({"sequence": 2}, [], result_file)
            except InterruptedError:
                pass
            else:
                raise AssertionError("interrupted VM export reported success")
        ok &= check("interrupted VM export preserves the previous complete archive",
                    result_file.read_bytes() == previous_result)
        offline_runner._package({"sequence": 2}, [], result_file)
        with tarfile.open(result_file) as archive:
            ok &= check("VM export retry publishes the new archive",
                        json.load(archive.extractfile("result.json")) == {"sequence": 2}
                        and result_file.name.encode() in archive.extractfile("README.txt").read())

        # 主机报告页在没有回传时也要能说清「待运行」
        host = os.path.join(SCRATCH, "host")
        os.makedirs(host, exist_ok=True)
        write_json(os.path.join(host, "report.json"), {
            "rootfs": rootfs, "binaries": [], "dyn_requested": False,
            "stats": {"chains": 0, "kept": 0, "known": 0, "confirmed": 0,
                      "elapsed": 1.0}})
        write_json(os.path.join(host, "run.json"), {
            "input": rootfs, "input_kind": "dir", "status": "completed",
            "started_at": "2026-12-02 14:00:00", "host_only": True,
            "stages": [{"name": "host_only", "ok": True}],
        })
        h = health.build(host)
        ok &= check("host-only page says VM was skipped",
                    "仅生成主机报告" in h and "未在主机运行" in h, h[:1200])
        ok &= check("host-only page does not fake a web check",
                    "网页服务　当时未记录" not in h, h[:1200])
        ok &= check("host-only page points to pack",
                    "observation pack" in h, h[:1200])
    finally:
        logobserve.load = real_load
        webcheck.load_profiles = real_profiles

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
