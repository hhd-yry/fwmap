"""网页服务健康检查的单元测试（不碰 VM：用假 runner）。"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import webcheck  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_webcheck")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def make_root():
    os.makedirs(os.path.join(SCRATCH, "root", "sbin"), exist_ok=True)
    binary = os.path.join(SCRATCH, "root", "sbin", "httpd")
    with open(binary, "wb") as stream:
        stream.write(b"\x7fELF" + b"\x00" * 60)
    with open(os.path.join(SCRATCH, "root", "etc.nvram.default"), "w", encoding="utf-8") as stream:
        stream.write("admin_username=admin\n")
    return os.path.join(SCRATCH, "root")


def runner_factory(payload):
    def runner(_cfg, _root, _profile, session):
        data = {"session": session, "ok": True, "elapsed_ms": 12}
        data.update(payload)
        return data
    return runner


def main() -> int:
    ok = True
    profiles = webcheck.load_profiles()
    ok &= check("档案目录里有 dir615c2", "dir615c2" in profiles, list(profiles))

    root = make_root()

    # 让测试用的假 ELF 与档案摘要一致（否则身份核对会按设计拒绝）
    import hashlib
    import pathlib
    fake = pathlib.Path(root) / "sbin" / "httpd"
    digest = hashlib.sha256(fake.read_bytes()).hexdigest()
    profile = dict(profiles["dir615c2"])
    profile["firmware"] = dict(profile["firmware"], elf_sha256=digest)
    profiles["dir615c2"] = profile
    webcheck.load_profiles = lambda folder=None: profiles

    found, why = webcheck.match_profile(pathlib.Path(root), "dir615c2")
    ok &= check("按名字匹配档案", found is not None and not why, why)

    _, why = webcheck.match_profile(pathlib.Path(root), "nope")
    ok &= check("未知档案名给原因", why.startswith("没有名为"), why)

    # 变体档案不参与自动匹配（否则实验配置会悄悄变成默认）
    variant = dict(profiles["dir615c2"])
    variant["variant"] = True
    variant["name"] = "dir615c2-variant"
    auto_profiles = {"dir615c2-variant": variant, "dir615c2": profiles["dir615c2"]}
    webcheck.load_profiles = lambda folder=None: auto_profiles
    picked, _ = webcheck.match_profile(pathlib.Path(root))
    ok &= check("自动匹配跳过变体档案", picked is not None
                and picked.get("name") == "dir615c2", picked and picked.get("name"))
    webcheck.load_profiles = lambda folder=None: profiles

    # 摘要不符时按设计拒绝
    other = dict(profiles["dir615c2"])
    other["firmware"] = dict(other["firmware"], elf_sha256="0" * 64)
    webcheck.load_profiles = lambda folder=None: {"dir615c2": other}
    _, why = webcheck.match_profile(pathlib.Path(root), "dir615c2")
    ok &= check("摘要不符 → 拒绝", "摘要" in why, why)
    webcheck.load_profiles = lambda folder=None: profiles

    # 未登记构建：不进入检查
    obs = webcheck.check(root, "nope", cfg={"vmx": "x"},
                         runner=runner_factory({}))
    ok &= check("未登记 → not_run", obs["outcome"] == "not_run" and not obs["ok"], obs)
    ok &= check("未登记给出原因", "没有名为" in obs.get("reason", ""), obs)

    cases = {
        "page_ok": {"outcome": "page_ok", "status": 200, "bytes": 1818},
        "login_page": {"outcome": "login_page", "status": 200, "bytes": 6129},
        "other_page": {"outcome": "other_page", "status": 200, "bytes": 100},
        "refused": {"outcome": "refused", "connected": False, "sent": False},
        "timeout": {"outcome": "timeout", "connected": True, "sent": True},
        "not_listening": {"outcome": "not_listening"},
    }
    cfg = {"vmx": "x"}
    real_available = webcheck.vm.available
    webcheck.vm.available = lambda _cfg=None: (True, "")
    for expected, payload in cases.items():
        obs = webcheck.check(root, "dir615c2", cfg=cfg,
                             runner=runner_factory(payload))
        ok &= check(f"{expected} 正确归类", obs["outcome"] == expected, obs)
        ok &= check(f"{expected} 有中文文案", bool(obs["outcome_text"]), obs)
    ok &= check("登录页也算健康", webcheck.check(
        root, "dir615c2", cfg=cfg,
        runner=runner_factory(cases["login_page"]))["ok"])
    ok &= check("超时不算健康", not webcheck.check(
        root, "dir615c2", cfg=cfg,
        runner=runner_factory(cases["timeout"]))["ok"])

    # 请求失败但进程被信号杀死 → service_exit
    obs = webcheck.check(root, "dir615c2", cfg=cfg, runner=runner_factory(
        {"outcome": "failed", "service": {"signal": 11, "alive_after": False}}))
    ok &= check("信号退出 → service_exit", obs["outcome"] == "service_exit", obs)

    # 编号不匹配：runner 返回别的 session 应被视作异常
    def bad_runner(_cfg, _root, _profile, _session):
        raise ValueError("来宾返回的运行编号不匹配")
    obs = webcheck.check(root, "dir615c2", cfg=cfg, runner=bad_runner)
    ok &= check("编号不匹配 → not_run", obs["outcome"] == "not_run"
                and "编号" in obs.get("reason", ""), obs)

    # VM 不可用
    real_available = webcheck.vm.available
    webcheck.vm.available = lambda _cfg=None: (False, "没有配置 VM")
    try:
        obs = webcheck.check(root, "dir615c2", cfg=cfg, runner=runner_factory({}))
        ok &= check("VM 不可用 → not_run + 原因", obs["outcome"] == "not_run"
                    and "VM" in obs.get("reason", ""), obs)
    finally:
        webcheck.vm.available = real_available

    for diag in ("process_alive", "process_exit", "process_signaled"):
        obs = webcheck.check(root, "dir615c2", cfg=cfg,
                             runner=runner_factory({"outcome": diag,
                                                    "diagnostic": True}))
        ok &= check(f"环境诊断 {diag} 正确归类", obs["outcome"] == diag, obs)
        ok &= check(f"环境诊断 {diag} 视为已完成", obs["ok"] is True, obs)
    # 档案可以自定义「页面已响应」的文案（第二份固件：根路径 404 也算正常）
    import copy
    typed = copy.deepcopy(profiles)
    typed["dir615c2"]["checks"][0]["ok_text"] = "自定义响应文案"
    webcheck.load_profiles = lambda folder=None: typed
    obs = webcheck.check(root, "dir615c2", cfg=cfg,
                         runner=runner_factory({"outcome": "page_ok"}))
    ok &= check("ok_text 覆盖默认文案", obs["outcome_text"] == "自定义响应文案", obs)
    webcheck.load_profiles = lambda folder=None: profiles
    sample = webcheck.check(root, "dir615c2", cfg=cfg,
                             runner=runner_factory(cases["page_ok"]))
    ok &= check("观察记录带档案摘要",
                len(str((sample.get("profile") or {}).get("digest") or "")) == 64,
                sample.get("profile"))

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
