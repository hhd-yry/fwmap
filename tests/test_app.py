"""界面测试 —— 只测「命令拼得对不对」和「路径判断对不对」。

GUI 里能点的东西没法断言，但**命令拼错**一定会出事（参数名打错、路径没引号、
- o 少个横线），所以这两块单独抽成纯函数来测。
窗口本身只在有图形环境时才建，没有就跳过。
"""

import json
import os
import sys
import tempfile
import time
import types
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import app  # noqa: E402


def check(name, cond, detail=""):
    cond = bool(cond)
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return cond


def main() -> int:
    ok = True
    tmp = tempfile.mkdtemp(prefix="fwmap-app-")

    # 1) 三种模式拼出来的命令
    auto = app.build_cmd("auto", r"C:\fw\root", r"C:\out\x", port=9090)
    ok &= check("一键分析：目录也走 auto（与镜像同一条流程）",
                "auto" in auto and "autopilot" not in auto and r"C:\fw\root" in auto, auto)
    ok &= check("一键分析：输出目录直接给 auto",
                r"C:\out\x" in auto and not any("survey.json" in str(x) for x in auto), auto)
    ok &= check("没勾模型就不加 --llm", "--llm" not in auto, auto)
    auto2 = app.build_cmd("auto", "r", "o", llm=True)
    ok &= check("勾了模型才加 --llm", "--llm" in auto2, auto2)
    ok &= check("一键分析不再拼 autopilot 的参数",
                "--port" not in auto2 and "--limit" not in auto2, auto2)
    auto3 = app.build_cmd("auto", "r", "o", host_only=True)
    ok &= check("仅主机报告加 --host-only", "--host-only" in auto3, auto3)
    ok &= check("默认不加 --host-only", "--host-only" not in auto, auto)

    rep = app.build_cmd("report", r"C:\fw\root", r"C:\out\y")
    ok &= check("完整报告 = triage", "triage" in rep and r"C:\out\y" in rep, rep)
    ok &= check("报告模式默认不带 --agent", "--agent" not in rep, rep)
    ok &= check("报告模式勾模型加 --agent", "--agent" in app.build_cmd("report", "r", "o", llm=True))

    doc = app.build_cmd("doctor", "", "")
    ok &= check("检查环境 = doctor", "doctor" in doc, doc)

    try:
        app.build_cmd("nope", "r", "o")
        ok &= check("未知模式要报错", False, "没报错")
    except ValueError as e:
        ok &= check("未知模式要报错", "未知模式" in str(e), e)

    # 2) 路径判断：别让人对着一个压缩包点半天
    rootfs = os.path.join(tmp, "root")
    os.makedirs(os.path.join(rootfs, "bin"))
    os.makedirs(os.path.join(rootfs, "etc"))
    ok &= check("有 bin/etc 的目录 = rootfs", app.looks_like_rootfs(rootfs)[0] is True)

    empty = os.path.join(tmp, "empty")
    os.makedirs(empty)
    got, why = app.looks_like_rootfs(empty)
    ok &= check("空目录不算 rootfs", got is False and "bin/" in why, why)

    z = os.path.join(tmp, "fw.zip")
    open(z, "wb").write(b"PK\x03\x04")
    got, why = app.looks_like_rootfs(z)
    ok &= check("固件镜像可以直接选（会自动解包）", got is True, why)

    txt = os.path.join(tmp, "note.txt")
    open(txt, "w", encoding="utf-8").write("hi")
    got, why = app.looks_like_rootfs(txt)
    ok &= check("非固件文件要拦下来", got is False and "固件镜像" in why, why)

    cmd = app.build_cmd("report", z, os.path.join(tmp, "o"))
    ok &= check("选镜像时命令走 auto（解包+分析+报告一条龙）",
                "auto" in cmd and "triage" not in cmd, cmd)
    form = Mock(proc=None)
    form.target.get.return_value = z
    form.model.get.return_value = form.binary.get.return_value = ""
    form.llm.get.return_value = form.dyn.get.return_value = False
    form.host_only.get.return_value = True
    form.port.get.return_value = 80
    with patch.object(app, "OUT_DIR", Path(tmp)), patch.object(app.threading, "Thread"), \
            patch.object(app, "build_cmd", wraps=app.build_cmd) as command:
        app.App._start(form, "report")
        args, kwargs = command.call_args
        ok &= check("镜像的完整报告按钮传递仅主机选项",
                    "--host-only" in app.build_cmd(*args, **kwargs))

    assets = os.path.join(tmp, "diskimage.tar.gz")
    open(assets, "wb").write(b"x")
    parent = os.path.join(tmp, "rv64-parent")
    os.makedirs(parent)
    pack_form = Mock(proc=None, last_outdir="old")
    with patch.object(app.filedialog, "askopenfilename", return_value=assets), \
            patch.object(app.filedialog, "askdirectory", return_value=parent):
        app.App._pack_reference(pack_form)
    args, _kwargs = pack_form._run_offline.call_args
    cmd = args[0]
    new_dir = pack_form.last_outdir
    ok &= check("RV64 建包按钮走 pack-reference",
                "pack-reference" in cmd and assets in cmd and new_dir in cmd, cmd)
    ok &= check("RV64 建包目录尚不存在且记住父目录",
                not os.path.exists(new_dir) and os.path.dirname(new_dir) == parent,
                (new_dir, parent))
    ok &= check("RV64 建包记录等待回传上下文",
                pack_form.pack_context.get("new") == new_dir, pack_form.pack_context)
    finish_form = Mock(proc=None, last_outdir=new_dir,
                       pack_context={"old": "old", "new": new_dir},
                       started_at=time.time(),
                       offline_label="创建 RV64 参考板包")
    finish_form._find_report.return_value = ""
    with patch.object(app.messagebox, "showerror"):
        app.App._finish_offline(finish_form, 1)
    ok &= check("RV64 建包失败恢复上次归档",
                finish_form.last_outdir == "old" and finish_form.pack_context is None,
                finish_form.last_outdir)

    ok &= check("路径不存在要报出来", app.looks_like_rootfs(os.path.join(tmp, "nope"))[0] is False)

    # 2.5) 开跑前的能力提示：原始镜像入口不接动态检查
    ok &= check("文件 → image", app.target_kind(z) == "image", app.target_kind(z))
    ok &= check("目录 → dir", app.target_kind(rootfs) == "dir")
    ok &= check("非固件文件 → bad_file", app.target_kind(txt) == "bad_file")
    ok &= check("不存在 → missing",
                app.target_kind(os.path.join(tmp, "nope")) == "missing")
    ok &= check("没选 → none", app.target_kind("") == "none")

    cap_img = app.capability("image")
    ok &= check("镜像：说明动态检查未接入", "未接入此入口" in cap_img["cap"], cap_img)
    ok &= check("镜像：动态选项禁用", cap_img["dyn"] == "disabled", cap_img)
    ok &= check("镜像：两个按钮同一入口", "同一条入口" in cap_img["buttons"], cap_img)
    cap_dir = app.capability("dir")
    ok &= check("目录：说明完整报告可带动态检查", "动态检查" in cap_dir["cap"], cap_dir)
    ok &= check("目录：动态选项可用", cap_dir["dyn"] == "normal", cap_dir)
    ok &= check("目录：两个按钮分别说明", "一键分析" in cap_dir["buttons"]
                and "完整报告" in cap_dir["buttons"], cap_dir)
    cap_none = app.capability("none")
    ok &= check("没选目标：先说会显示检查范围", "检查范围" in cap_none["cap"], cap_none)
    ok &= check("没选目标：动态选项禁用", cap_none["dyn"] == "disabled", cap_none)
    ok &= check("坏路径：不承诺任何检查", "不能直接分析" in app.capability("bad_file")["cap"],
                app.capability("bad_file"))

    # 镜像入口即使传了 dyn，命令里也不能出现 —— 界面禁用之外的第二道闸
    cmd_img = app.build_cmd("report", z, os.path.join(tmp, "o2"), dyn=True)
    ok &= check("镜像入口的命令不带 --dyn", "--dyn" not in cmd_img, cmd_img)

    # 3) 子进程环境：不带 UTF-8 就会出乱码（这个坑踩过）
    env = app.child_env()
    ok &= check("子进程带 PYTHONUTF8", env.get("PYTHONUTF8") == "1")
    ok &= check("子进程带 PYTHONIOENCODING", env.get("PYTHONIOENCODING") == "utf-8")
    ok &= check("PYTHONPATH 指向包目录", str(ROOT) in env.get("PYTHONPATH", ""))

    # 3.5) 模型目录：选对了才让勾模型
    mdl = os.path.join(tmp, "model")
    os.makedirs(mdl)
    ok &= check("空目录不算模型", app.looks_like_model(mdl)[0] is False)
    with open(os.path.join(mdl, "config.json"), "w", encoding="utf-8") as fh:
        fh.write("{}")
    ok &= check("有 config.json 但没权重 → 不算", app.looks_like_model(mdl)[0] is False)
    with open(os.path.join(mdl, "model-00001.safetensors"), "wb") as fh:
        fh.write(b"\0" * (300 * 1024))
    ok &= check("权重太小 → 提示没下完", "没下完" in app.looks_like_model(mdl)[1],
                app.looks_like_model(mdl))
    with open(os.path.join(mdl, "model-00001.safetensors"), "wb") as fh:
        fh.truncate(300 * 1024 * 1024)          # 稀疏文件，不占磁盘
    got, msg = app.looks_like_model(mdl)
    ok &= check("完整模型目录能认出来", got is True and "GB" in msg, msg)

    env2 = app.child_env(mdl)
    ok &= check("选了模型就传给子进程", env2.get("FWMAP_LLM_MODEL") == mdl)
    ok &= check("没选模型就不设这个变量", "FWMAP_LLM_MODEL" not in app.child_env())
    auto3 = app.build_cmd("auto", "r", "o", llm=True, model=mdl)
    ok &= check("勾了模型就带 --llm-model", "--llm-model" in auto3 and mdl in auto3, auto3)
    ok &= check("没勾模型就不带", "--llm-model" not in app.build_cmd("auto", "r", "o"),
                app.build_cmd("auto", "r", "o"))
    rep_dyn = app.build_cmd("report", "r", "o", dyn=True)
    ok &= check("勾了动态验证就带 --dyn", "--dyn" in rep_dyn, rep_dyn)
    ok &= check("动态验证默认带证据文件", "--dyn-check" in rep_dyn, rep_dyn)
    ok &= check("没勾就不带 --dyn", "--dyn" not in app.build_cmd("report", "r", "o"))

    # 3.6) 内存预判：大模型装不下时要能提前发现，并给出同目录的小模型。
    #      这里把「权重大小 / 可用内存」换成假的数字 —— 不然测试要造一个 12 GB 的
    #      文件，跑一次能把磁盘塞满（踩过，删了 25 GB 临时文件）。
    from fwmap.agent import llm as LLM

    ok &= check("能算出模型大小", LLM.model_size_gb(mdl) > 0.2, LLM.model_size_gb(mdl))
    ok &= check("能读可用内存", LLM.free_ram_gb() > 0, LLM.free_ram_gb())

    real_size, real_free = LLM.model_size_gb, LLM.free_ram_gb
    big = os.path.join(tmp, "big-model")
    os.makedirs(big)
    with open(os.path.join(big, "config.json"), "w", encoding="utf-8") as fh:
        fh.write("{}")
    try:
        LLM.free_ram_gb = lambda: 5.0
        LLM.model_size_gb = lambda p: {
            os.path.normpath(big): 80.0, os.path.normpath(mdl): 1.2,
        }.get(os.path.normpath(p), 0.0)

        fits, why, alt = LLM.fit_model(mdl)
        ok &= check("小模型装得下", fits is True and alt == "", (fits, why, alt))
        fits2, why2, alt2 = LLM.fit_model(big)
        ok &= check("装不下时判定为装不下", fits2 is False, (fits2, why2))
        ok &= check("给出的是同目录里能装下的那个", alt2 == mdl, alt2)
        ok &= check("说明里带 GB 数字", "GB" in why2, why2)
        ok &= check("不存在的目录不崩", LLM.fit_model(os.path.join(tmp, "nope"))[0] is False)

        # 14 GB 的 7B：8 GB 显卡是够的（实测峰值 5.6 GB），只该提示"内存偏紧"，不该拦
        LLM.model_size_gb = lambda p: 14.2 if os.path.normpath(p) == os.path.normpath(mdl) else 0
        fits3, why3, _ = LLM.fit_model(mdl)
        ok &= check("7B 在 8 GB 卡上不该被拦", fits3 is True, (fits3, why3))
        ok &= check("内存紧张时要给出提示", "偏紧" in why3 or "显存" in why3, why3)
    finally:
        LLM.model_size_gb, LLM.free_ram_gb = real_size, real_free
    cfg_path = os.path.join(tmp, "config.json")
    old = app.CFG_FILE
    app.CFG_FILE = __import__("pathlib").Path(cfg_path)
    try:
        app.save_config({"model": mdl})
        ok &= check("选过的模型记下来了", app.load_config().get("model") == mdl)
        app.CFG_FILE = __import__("pathlib").Path(os.path.join(tmp, "broken.json"))
        with open(app.CFG_FILE, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        ok &= check("配置坏了也不崩", app.load_config() == {})
    finally:
        app.CFG_FILE = old

    # 4) 找报告：只认本次运行在**顶层**写出的首页 —— 固件自带网页在子目录里
    fake = types.SimpleNamespace(last_outdir=tmp)
    ok &= check("没有 html 就返回空", app.App._find_report(fake) == "")
    deep = os.path.join(tmp, "sub")
    os.makedirs(deep)
    html = os.path.join(deep, "report.html")
    open(html, "w", encoding="utf-8").write("<html></html>")
    ok &= check("子目录里的 html 不算报告（可能是固件自带网页）",
                app.App._find_report(fake) == "", app.App._find_report(fake))

    top = os.path.join(tmp, "report.html")
    open(top, "w", encoding="utf-8").write("<html></html>")
    ok &= check("顶层 report.html 才算", app.App._find_report(fake) == top,
                app.App._find_report(fake))

    # 6) 空目录清理：失败/秒退的 run 不该在 out 下留空壳
    import shutil
    import time as _time

    fake_log = types.SimpleNamespace(log=[], _log=lambda self, t, tag="": self.log.append(t))
    run_dir = os.path.join(tmp, "out", "root-auto-20261115-173507")
    os.makedirs(run_dir)
    sh = types.SimpleNamespace(last_outdir=run_dir, _log=fake_log.__getattribute__("_log"))
    sh._log = lambda text, tag="": None
    app.App._cleanup_empty_run(sh)
    ok &= check("空目录被删掉", not os.path.exists(run_dir), run_dir)

    keep = os.path.join(tmp, "out", "root-report-1")
    os.makedirs(keep)
    open(os.path.join(keep, "report.html"), "w").write("x")
    sh2 = types.SimpleNamespace(last_outdir=keep, _log=lambda *a, **k: None)
    app.App._cleanup_empty_run(sh2)
    ok &= check("有产出的目录不动", os.path.exists(keep))

    # 只删「老的」空目录：正在跑的 run 目录看起来也是空的，不能碰
    old = os.path.join(tmp, "out", "old-empty")
    new = os.path.join(tmp, "out", "running-now")
    os.makedirs(old)
    os.makedirs(new)
    past = _time.time() - 3 * 3600
    os.utime(old, (past, past))
    real_out = app.OUT_DIR
    app.OUT_DIR = __import__("pathlib").Path(os.path.join(tmp, "out"))
    try:
        stub3 = types.SimpleNamespace(_log=lambda *a, **k: None)
        app.App._tidy_out(stub3)
        ok &= check("老的空目录被清掉", not os.path.exists(old))
        ok &= check("正在跑的（新的空目录）不动", os.path.exists(new))
        ok &= check("有文件的目录不动", os.path.exists(keep))
    finally:
        app.OUT_DIR = real_out
    auto_dir = os.path.join(tmp, "auto")
    os.makedirs(auto_dir)
    with open(os.path.join(auto_dir, "survey.json"), "w", encoding="utf-8") as fh:
        json.dump({"lines": ["用时 612s，共 6 步", "端点 45 个 · 链 26 条"],
                   "history": []}, fh, ensure_ascii=False)
    stub = types.SimpleNamespace(last_outdir=auto_dir)
    text = app.App._summary_text(stub)
    ok &= check("能读出结论", "端点 45 个" in text, text)
    ok &= check("结论里提醒去看报告", "打开报告" in text or "完整报告" in text, text)
    ok &= check("没有 survey.json 时返回空",
                app.App._summary_text(types.SimpleNamespace(last_outdir=tmp)) == "")

    # 3.7) 跑完弹什么：完成与部分完成分开说，不写死首页节号
    done_dir = os.path.join(tmp, "run-done")
    os.makedirs(done_dir)
    with open(os.path.join(done_dir, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "completed",
                   "stages": [{"name": "unpack", "ok": True}]}, fh)
    title, text = app.App._completion_text(types.SimpleNamespace(last_outdir=done_dir))
    ok &= check("完成提示：标题", title == "分析完成", title)
    ok &= check("完成提示：告诉用户点哪里", "打开报告" in text, text)
    ok &= check("完成提示：不再写死节号", "第" not in text and "节" not in text, text)

    part_dir = os.path.join(tmp, "run-part")
    os.makedirs(part_dir)
    with open(os.path.join(part_dir, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "partial",
                   "stages": [{"name": "unpack", "ok": True},
                              {"name": "triage", "ok": False}]}, fh)
    title, text = app.App._completion_text(types.SimpleNamespace(last_outdir=part_dir))
    ok &= check("部分完成：标题", title == "部分完成", title)
    ok &= check("部分完成：列出已产出", "解包" in text, text)
    ok &= check("部分完成：列出未完成", "静态分析" in text and "未完成" in text, text)

    # 3.8) 解包失败后的恢复：命令拼接、诊断读取、子归档目录不能落在父归档里
    resume_parent = os.path.join(tmp, "resume-parent")
    cand = os.path.join(resume_parent, "rootfs", "unpack-attempts", "002-7z")
    os.makedirs(os.path.join(cand, "www"))
    open(os.path.join(cand, "www", "index.html"), "w", encoding="utf-8").write("x")
    with open(os.path.join(resume_parent, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"run_id": "r" * 32, "input": "sample.zip",
                   "input_kind": "image", "status": "partial"}, fh)
    with open(os.path.join(resume_parent, "unpack.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "awaiting_selection",
                   "image": "sample.zip",
                   "image_sha256": "a" * 64,
                   "candidates": [{"id": 1, "relpath":
                                   "rootfs/unpack-attempts/002-7z",
                                   "tool": "7z", "file_count": 1}],
                   "attempts": []}, fh)
    cmd = app.build_resume_cmd(resume_parent, 1, os.path.join(tmp, "child"))
    ok &= check("恢复命令走 resume-unpack",
                "resume-unpack" in cmd and "--candidate" in cmd
                and resume_parent in cmd, cmd)
    diag = app.read_recovery(resume_parent)
    ok &= check("GUI 读到的候选与 unpack.json 一致",
                diag.get("candidates") and diag["candidates"][0]["id"] == 1, diag)
    ctx = {"parent": resume_parent, "run_id": "r" * 32,
           "candidates": diag["candidates"], "diag": diag}
    form = Mock(proc=None, last_outdir=resume_parent, last_run_id="r" * 32)
    form.status = Mock()
    form._busy = Mock()
    form._run_offline = Mock()
    with patch.object(app, "OUT_DIR", Path(os.path.join(tmp, "out"))):
        app.App._start_recovery(form, ctx, 1)
    args, kwargs = form._run_offline.call_args
    cmd2 = args[0]
    new_dir = form.last_outdir
    ok &= check("恢复命令使用父归档和候选号",
                "resume-unpack" in cmd2 and resume_parent in cmd2
                and "1" in cmd2 and new_dir in cmd2, cmd2)
    ok &= check("子归档目录不是父归档的子目录",
                os.path.commonpath([os.path.abspath(new_dir),
                                    os.path.abspath(resume_parent)])
                != os.path.abspath(resume_parent), (new_dir, resume_parent))
    ok &= check("恢复任务记录回退上下文",
                form.pack_context.get("kind") == "resume"
                and form.pack_context.get("old") == resume_parent,
                form.pack_context)

    # 这个测试会造一个 300 MB 的假权重，跑完必须删干净 —— 忘了删会堆出几十 GB。
    import shutil

    shutil.rmtree(tmp, ignore_errors=True)

    print()
    # 4) 报告定位：只认本次运行在**顶层**写出的首页，不能递归进固件自带网页
    import time as _t

    out = os.path.join(tmp, "out")
    os.makedirs(os.path.join(out, "rootfs", "www"), exist_ok=True)
    fwpage = os.path.join(out, "rootfs", "www", "index.html")
    open(fwpage, "w", encoding="utf-8").write("<html>firmware page</html>")
    ok &= check("只有固件自带网页时，不返回任何报告",
                app.find_run_report(out, 0.0) == "", app.find_run_report(out, 0.0))

    home = os.path.join(out, "体检报告.html")
    open(home, "w", encoding="utf-8").write("<html>home</html>")
    ok &= check("顶层首页能被找到", app.find_run_report(out, 0.0) == home)

    old = _t.time() - 600
    os.utime(home, (old, old))
    ok &= check("旧首页不算本次结果", app.find_run_report(out, _t.time()) == "")
    archived = types.SimpleNamespace(last_outdir=out, last_mode="offline", started_at=_t.time())
    ok &= check("离线导出后仍能打开选中归档的原首页", app.App._find_report(archived) == home)
    archived.last_mode = "auto"
    ok &= check("新分析仍按本次启动时间筛选首页", app.App._find_report(archived) == "")

    import json as _json
    open(os.path.join(out, "run.json"), "w", encoding="utf-8").write(
        _json.dumps({"status": "partial"}))
    ok &= check("状态读得出来", app.read_run_status(out) == "部分完成",
                app.read_run_status(out))
    ok &= check("没有 run.json 时不猜", app.read_run_status(tmp) == "")

    print("PASS（图形界面）" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
