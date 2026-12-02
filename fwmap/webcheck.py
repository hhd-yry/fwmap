"""网页服务健康检查：服务档案 + 解包目录 + 用户 VM → 一条可归属的观察记录。

设计要点（与 docs/规划-动态检测下一阶段-2026-11-30.md 一致）：
- 先核对身份：档案里的二进制摘要必须与本次解包副本一致，否则不进入检查；
- 四段事实分开记：连接 / 发送 / 响应 / 页面识别；
- 环境有变更就逐项记录，原始布局另存，便于两次运行对照；
- 永不因「服务可访问」产生「已排除」结论。

来宾侧由 webcheck_guest.py 执行；它用 `unshare -rn` 建私有网络命名空间，
在不需要 root 的前提下 chroot + qemu 起服务并完成请求。
"""
from __future__ import annotations

import glob
import gzip
import json
import os
import tarfile
import tempfile
import uuid
from pathlib import Path

from . import vm

PROFILE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "data", "service-profiles")

OUTCOME_TEXT = {
    "page_ok": "管理首页已响应",
    "login_page": "已到达登录页，登录后功能未测",
    "other_page": "收到响应，页面用途待核对",
    "refused": "连接未建立",
    "timeout": "等待响应超时（不等于安全）",
    "not_listening": "端口未监听",
    "service_exit": "服务已退出",
    "not_run": "HTTP 检查未完成",
    "auth_page_ok": "登录后管理页已响应",
    "auth_failed": "登录未成功（没拿到会话）",
    "auth_page_login": "登录后仍返回登录页",
    "crash_observed": "服务在该请求后退出（环境诊断，不是漏洞验证）",
    "no_crash": "请求之后服务仍在运行（环境诊断）",
    "process_alive": "观察时服务仍在运行",
    "process_exit": "服务在请求后退出",
    "process_signaled": "服务在请求后收到信号退出",
    "process_unknown": "进程状态未知",
    "disconnected": "请求发出后连接被断开",
    "resource_ok": "固件自带资源与应答一致",
    "resource_mismatch": "应答内容与固件文件不一致",
    "resource_partial": "应答被截断，只取得部分内容",
    "resource_missing": "固件里没有找到要比对的资源文件",
}

OK_OUTCOMES = ("page_ok", "login_page", "other_page", "auth_page_ok",
               "crash_observed", "no_crash", "process_alive", "process_exit",
               "process_signaled", "resource_ok")


def load_profiles(folder: str | None = None) -> dict[str, dict]:
    profiles = {}
    for path in sorted(glob.glob(os.path.join(folder or PROFILE_DIR, "*.json"))):
        try:
            with open(path, encoding="utf-8-sig") as stream:
                profile = json.load(stream)
        except (OSError, ValueError):
            continue
        name = str(profile.get("name") or Path(path).stem)
        profile["_path"] = path
        profiles[name] = profile
    return profiles


def _binary_sha256(root: Path, profile: dict) -> str:
    rel = ((profile.get("firmware") or {}).get("binary")
           or (profile.get("service") or {}).get("binary") or "sbin/httpd")
    path = root / rel
    if not path.is_file():
        return ""
    return vm._digest(str(path))


def match_profile(root: Path, name: str | None = None,
                  profiles: dict | None = None) -> tuple[dict | None, str]:
    """按档案名或二进制摘要匹配；匹配不到返回 (None, 原因)。"""
    profiles = profiles if profiles is not None else load_profiles()
    if name:
        profile = profiles.get(name)
        if not profile:
            return None, f"没有名为 {name} 的服务档案"
        expected = (profile.get("firmware") or {}).get("elf_sha256")
        if expected:
            actual = _binary_sha256(root, profile)
            if actual != expected:
                return None, "程序摘要与档案不符（可能不是同一构建）"
        return profile, ""
    for profile in profiles.values():
        if profile.get("variant"):
            continue                    # 变体档案只按名字显式使用，不参与自动匹配
        expected = (profile.get("firmware") or {}).get("elf_sha256")
        if expected and _binary_sha256(root, profile) == expected:
            return profile, ""
    return None, "未登记构建：没有匹配的服务档案，只做程序运行检查"


def _bundle(root: Path, dest: Path) -> str:
    with dest.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb",
                                               mtime=0) as compressed, \
            tarfile.open(fileobj=compressed, mode="w|") as archive:
        for base, dirs, files in os.walk(root):
            dirs.sort()
            for name in sorted(files):
                path = Path(base) / name
                try:
                    target = path.resolve()
                except OSError:
                    continue
                if not target.is_relative_to(root) or not target.is_file():
                    continue
                member = tarfile.TarInfo(path.relative_to(root).as_posix())
                with target.open("rb") as stream:
                    member.size = os.fstat(stream.fileno()).st_size
                    archive.addfile(member, stream)
    return vm._digest(str(dest))


def _run_remote(cfg: dict, root: Path, profile: dict, session: str,
                local: Path) -> dict:
    """把材料送进 VM、执行来宾脚本、取回结果（真实实现）。"""
    guest = "/tmp/fwmap-web-" + session
    bundle = local / "rootfs.tgz"
    digest = _bundle(root, bundle)
    script = Path(__file__).with_name("webcheck_guest.py")
    profile_path = local / "profile.json"
    profile_path.write_text(json.dumps(profile, ensure_ascii=False), encoding="utf-8")

    def call(action, *args):
        completed = vm._vmrun(cfg, [action, cfg["vmx"], *map(str, args)])
        if completed.returncode:
            raise ValueError(f"VMware {action} 失败（{completed.returncode}）")

    call("createDirectoryInGuest", guest)
    try:
        for source, name in ((bundle, "rootfs.tgz"),
                             (script, "webcheck_guest.py"),
                             (profile_path, "profile.json")):
            call("copyFileFromHostToGuest", source, f"{guest}/{name}")
        call("runProgramInGuest", "/usr/bin/python3",
             f"{guest}/webcheck_guest.py", f"{guest}/work", f"{guest}/rootfs.tgz",
             f"{guest}/profile.json", session, f"{guest}/result.json")
        output = local / "result.json"
        call("copyFileFromGuestToHost", f"{guest}/result.json", output)
        # 采集窗口与完整日志一起带回；上限放宽到 512 KiB，仍然拒绝异常大包。
        raw = output.read_bytes()[:524289]
        if len(raw) > 524288:
            raise ValueError("来宾返回的记录过大")
        result = json.loads(raw)
        if not isinstance(result, dict) or result.get("session") != session:
            raise ValueError("来宾返回的运行编号不匹配")
        result["input_sha256"] = digest
        return result
    finally:
        try:
            call("deleteDirectoryInGuest", guest)
        except (ValueError, OSError):
            pass


def profile_digest(profile: dict) -> str:
    """档案内容的摘要：用来判断两次运行是不是同一版准备。"""
    import hashlib
    clean = {k: v for k, v in profile.items() if not k.startswith("_")}
    raw = json.dumps(clean, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def check(rootfs: str, profile_name: str | None = None, cfg: dict | None = None,
          runner=None) -> dict:
    """返回一条观察记录；失败也返回记录，不抛异常。"""
    root = Path(rootfs).resolve()
    session = uuid.uuid4().hex
    observation = {"id": "H1", "check_id": "web.home", "kind": "http",
                   "session": session, "ok": False, "outcome": "not_run",
                   "outcome_text": OUTCOME_TEXT["not_run"]}
    profile, why = match_profile(root, profile_name)
    if not profile:
        observation["reason"] = why
        return observation
    observation["profile"] = {"name": profile.get("name"),
                              "version": profile.get("version", 1),
                              "digest": profile_digest(profile)}
    actual = _binary_sha256(root, profile)
    expected = (profile.get("firmware") or {}).get("elf_sha256")
    observation["program_sha256"] = actual
    observation["build_verified"] = bool(expected) and expected == actual
    if not expected:
        observation["build_note"] = "档案没有登记程序摘要：构建未核实"
    observation["diagnostic"] = bool(
        profile.get("diagnostic")
        or any(c.get("expect") for c in (profile.get("checks") or [])))
    observation["arch"] = profile.get("arch") or "mips"
    observation["program"] = ((profile.get("service") or {}).get("binary")
                              or (profile.get("firmware") or {}).get("binary")
                              or "")
    checks = [c for c in (profile.get("checks") or []) if isinstance(c, dict)] or [{}]
    observation["check_count"] = len(checks)
    cfg = vm.load_config() if cfg is None else cfg
    ready, why = vm.available(cfg)
    if not ready:
        observation["reason"] = why
        return observation
    try:
        if runner is None:
            with tempfile.TemporaryDirectory(prefix="fwmap-web-") as local:
                result = _run_remote(cfg, root, profile, session, Path(local))
        else:
            result = runner(cfg, root, profile, session)
    except (OSError, ValueError, RuntimeError) as exc:
        observation["reason"] = str(exc)[:240]
        return observation
    except Exception as exc:                                    # noqa: BLE001
        observation["reason"] = f"检查未完成（{type(exc).__name__}）"
        return observation

    outcome = str(result.get("outcome") or "failed")
    if outcome == "failed" and result.get("service", {}).get("signal"):
        outcome = "service_exit"
    observation.update(result)
    observation["outcome"] = outcome
    observation["complete"] = outcome != "not_run"

    # 逐项结果：老的单检查档案只有一层字段，这里合成一条，保持兼容
    raw_checks = result.get("checks")
    if not isinstance(raw_checks, list) or not raw_checks:
        raw_checks = [dict(result)]
    merged = []
    for idx, item in enumerate(raw_checks):
        check = checks[idx] if idx < len(checks) else {}
        one = dict(item)
        one["id"] = str(one.get("id") or check.get("id") or f"check{idx + 1}")
        one["outcome"] = str(one.get("outcome") or outcome)
        if one["outcome"] == "failed" and (result.get("service") or {}).get("signal"):
            one["outcome"] = "service_exit"
        ok_text = check.get("ok_text") if one["outcome"] in ("page_ok", "resource_ok") else None
        one["outcome_text"] = ok_text or OUTCOME_TEXT.get(one["outcome"], "检查未完成")
        one["ok"] = one["outcome"] in OK_OUTCOMES
        merged.append(one)
    observation["checks"] = merged
    observation["ok"] = all(c["ok"] for c in merged)

    first = merged[0]
    for key in ("status", "bytes", "head", "markers", "connected", "sent",
                "stage", "error", "headers", "page", "elapsed_ms",
                "truncated", "content_length", "sha256", "expect_file",
                "expect_bytes", "expect_sha256"):
        if key not in observation and key in first:
            observation[key] = first[key]
    observation["outcome"] = first["outcome"]
    observation["outcome_text"] = first["outcome_text"]
    if outcome == "failed" and result.get("service", {}).get("signal"):
        # 请求失败但进程被信号杀死：整体仍归为 service_exit（老归档口径）
        observation["outcome"] = "service_exit"
        observation["outcome_text"] = OUTCOME_TEXT["service_exit"]
    return observation
