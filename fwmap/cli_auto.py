"""一个入口：给**固件镜像**或已解包目录，自动走到中文体检首页。

    fwmap auto firmware.bin -o out/fw
    fwmap auto path/to/rootfs -o out/fw

设计取舍：
- 解包用离线兜底顺序（binwalk → 7z → unsquashfs），不依赖模型；
- 解不开时分清三种情况：没装工具 / 壳解不了 / 像不像固件，各给下一步；
- 每次运行都写 `run.json`：本次输入、各阶段状态、实际产出的文件。
  **界面只认这个文件里登记的首页**，不去目录里递归找 HTML ——
  固件自带的网页也在同一棵树里，递归会打开错的页面；
- 复用输出目录时先清掉上一次的报告，避免把旧结果当成这次的。
"""
import json
import os
import sys
import time
import uuid

from . import unpack as U

OFFLINE_PLAN = ('{"attempts": [{"tool": "binwalk"}, {"tool": "7z"}, '
                '{"tool": "unsquashfs"}], "unsolvable": false}')

# 上一次运行留下的报告：复用目录时必须先清掉，否则会被当成这次的结果
STALE_FILES = ("run.json", "体检报告.md", "体检报告.html", "report.html",
               "report.json", "components.json", "verdicts.json", "verdicts.html",
               "unpack.json")


def _sha256(path: str) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_verdicts(outdir: str, run_id: str = "", trust_refuted: bool = True,
                   strict: bool = True, allow_stale: bool = False
                   ) -> tuple[int, dict]:
    """把本次判词转成 verdicts.json 并渲染 verdicts.html。

    **无论有没有裁决都落盘**：空结果也是一次结果，不能靠「文件不存在」表达，
    否则复用输出目录时会读到上一次的裁决。`trust_refuted=False` 时，
    降级模型给出的「已排除」会降为疑似。

    `strict=True` 是自动入口：材料必须记录本次运行号与目标程序摘要才生效；
    `strict=False` 用于 `fwmap materials` 手工重算，`allow_stale=True` 才导入
    旧运行留下的材料。`verdicts.json` 分开记「读到 / 绑定 / 跳过」。
    """
    from . import adjudicate as _ADJ
    from . import materials as _M
    from . import verdict as _V

    rep_path = os.path.join(outdir, "report.json")
    vs = []
    details = {"read": [], "bound": [], "skipped": []}
    if os.path.isfile(rep_path):
        with open(rep_path, encoding="utf-8-sig") as fh:
            rep = json.load(fh)
        binder = None
        items = []
        if _M.enabled():
            items = _M.load(os.path.join(outdir, "materials"), run_id)
            if items:
                _M.render(items, outdir)
                rootfs = str(rep.get("rootfs") or os.path.join(outdir, "rootfs"))

                def sha_for(binary: str) -> str:
                    rel = str(binary or "").replace("\\", "/").lstrip("/")
                    p = os.path.join(rootfs, *rel.split("/")) if rel else ""
                    return _sha256(p) if p and os.path.isfile(p) else ""

                binder = _M.provider(items, run_id=run_id, sha_for=sha_for,
                                     strict=strict, allow_stale=allow_stale)
        vs = _ADJ.from_report(rep, material_for=binder,
                              trust_refuted=trust_refuted)
        if binder:
            details = binder.report()
            by_name: dict[str, list[str]] = {}
            for v in vs:
                name = v.get("_material") or ""
                if name:
                    by_name.setdefault(name, []).append(str(v.get("id") or ""))
            for b in details["bound"]:
                b["verdicts"] = by_name.get(b["name"], [])
            # 没有被静态告警命中的登记检查：规则自己生成独立结论。
            # 独立项也要过与普通材料相同的来源核对，不能绕过 run / 摘要检查。
            bound_names = {b["name"] for b in details["bound"]}
            skipped_names = {s["name"] for s in details["skipped"]}
            for item in items:
                name = item["name"]
                if name in bound_names or name in skipped_names or item.get("issue"):
                    continue
                prov = item.get("provenance") or {}
                if not prov.get("rule"):
                    continue
                binary = str((item.get("bind") or {}).get("binary") or "")
                sha = sha_for(binary)
                why = _M.source_issue(item, binary, run_id, sha,
                                      strict=strict, allow_stale=allow_stale)
                if why:
                    details["skipped"].append({"name": name, "reason": why})
                    continue
                verified = bool(prov.get("run") and prov.get("program_sha256")
                                and prov.get("run") == run_id
                                and prov.get("program_sha256") == sha)
                v = _ADJ.standalone(len(vs) + 1, item, run_id, verified=verified)
                vs.append(v)
                details["bound"].append({
                    "name": name,
                    "binary": binary,
                    "function": str((item.get("bind") or {}).get("function") or ""),
                    "verdicts": [v["id"]],
                    "independent": True,
                    "verified": verified,
                })
    payload = {"schema": 4, "run": run_id or os.path.basename(outdir),
               "materials": details, "items": vs}
    with open(os.path.join(outdir, "verdicts.json"), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=1)
    page = os.path.join(outdir, "verdicts.html")
    if vs:
        _V.render_list(vs, outdir)
    elif os.path.isfile(page):
        os.remove(page)          # 没有裁决就不留上一轮的明细页
    return len(vs), (_ADJ.counts(vs) if vs else {})


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _clear_stale(outdir: str) -> list[str]:
    gone = []
    for name in STALE_FILES:
        p = os.path.join(outdir, name)
        if os.path.isfile(p):
            try:
                os.remove(p)
                gone.append(name)
            except OSError:
                pass
    return gone


def _write_json_atomic(path: str, data: dict) -> None:
    tmp = path + ".tmp-%s" % os.getpid()
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1, default=str)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


def _write_run(outdir: str, data: dict) -> str:
    path = os.path.join(outdir, "run.json")
    _write_json_atomic(path, data)
    return path


def cmd_auto(args) -> int:
    src = args.input
    outdir = os.path.abspath(args.out)
    host_only = bool(getattr(args, "host_only", False))
    # GUI 的「用本地模型复核」会传 --llm-model；triage 通过 find_model()
    # 读 FWMAP_LLM_MODEL，所以这里把显式指定的目录转成环境变量。
    llm_model = getattr(args, "llm_model", None)
    if llm_model:
        os.environ["FWMAP_LLM_MODEL"] = os.path.abspath(llm_model)
    if host_only and getattr(args, "vm_only", False):
        print("[!] --host-only 和 --vm-only 不能同时使用")
        return 2
    if not os.path.exists(src):
        print(f"[!] 找不到这个文件或目录：{src}")
        return 2
    os.makedirs(outdir, exist_ok=True)
    if getattr(args, "vm_only", False) and os.listdir(outdir):
        print("[!] 固件运行检查需要单独的空输出目录，请另选 -o 路径。")
        return 2
    stale = _clear_stale(outdir)
    if stale:
        print(f"[i] 输出目录里有上次的 {len(stale)} 个结果文件，已清掉（避免看错报告）")

    run = {
        "run_id": uuid.uuid4().hex,
        "input": os.path.abspath(src),
        "input_kind": "image" if os.path.isfile(src) else "dir",
        "outdir": outdir,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "status": "running",
        "stages": [],
        "files": {},
        "notes": [],
        "host_only": host_only,
    }

    def stage(name: str, ok: bool, detail: str = "") -> None:
        run["stages"].append({"name": name, "ok": ok, "detail": detail})
        _write_run(outdir, run)

    step = [0]

    def next_step() -> str:
        step[0] += 1
        return f"[{step[0]}]"

    root = src
    if os.path.isfile(src):
        print(f"{next_step()} 解包 {os.path.basename(src)}"
              f"（约 {os.path.getsize(src) // 1024} KB）…")
        res = U.unpack(src, os.path.join(outdir, "rootfs"),
                       chat=lambda _m, **_k: OFFLINE_PLAN, log=_log,
                       archive_root=outdir)
        run["unpack"] = {k: res.get(k) for k in
                         ("ok", "tool", "rootfs", "image_sha256",
                          "cleanup_error", "warning", "repaired", "reason",
                          "status", "candidates", "attempts", "missing_tools")}
        if res.get("image_sha256"):
            run["image_sha256"] = res["image_sha256"]
        if res.get("ok"):
            run["files"]["unpack"] = os.path.join(outdir, "unpack.json")
            _write_json_atomic(run["files"]["unpack"], res)
        if not res.get("ok"):
            reason = res.get("reason") or ""
            ev = res.get("evidence") or {}
            candidates = res.get("candidates") or []
            run["files"]["unpack"] = os.path.join(outdir, "unpack.json")
            _write_json_atomic(run["files"]["unpack"], res)
            run["status"] = "partial" if candidates else "failed"
            run["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            detail = (f"已提取 {sum(int(c.get('file_count') or 0) for c in candidates)} "
                      f"个文件，{len(candidates)} 个候选待选择"
                      if candidates else (reason or "unpack_failed"))
            stage("unpack", False, detail)
            # 解包失败也要有首页：诊断页是普通用户继续操作的入口。
            try:
                from . import health
                paths = health.write(outdir, state=run)
                run["files"]["home_html"] = paths["html"]
                run["files"]["home_md"] = paths["md"]
                print(f"[+] 诊断页：{paths['html']}")
            except Exception as exc:                          # noqa: BLE001
                print(f"[!] 诊断页没生成：{type(exc).__name__}: {exc}")
            if candidates:
                print(f"\n[i] 已保留 {len(candidates)} 个候选目录，"
                      "可以在图形界面点「继续主机分析」，或用：")
                print(f"    python -m fwmap resume-unpack \"{outdir}\" "
                      f"--candidate {candidates[0].get('id')} -o <新目录>")
                print("    已经提取到的文件仍在本次归档里，不会丢。")
            elif reason == "missing_tools":
                print("\n[!] 这台机器**没有装解包工具**：" + "、".join(res["missing_tools"]))
                print("    Windows 上装 7-Zip 最省事；装完不用加 PATH，本工具会自己找。")
                print("    这不是固件的问题，装好再跑一次即可。")
            elif res.get("unsolvable"):
                print("\n[!] 这层壳公开工具解不了（厂商私有格式或整体加密）。")
                print("    能确认的只有：它不是坏文件，是当前能力边界。")
            elif not ev.get("magic_hits") and (ev.get("size_kb") or 0.0) < 256:
                kb = ev.get("size_kb") or 0.0
                size_txt = f"{kb:.1f} KB" if kb >= 0.1 else f"{os.path.getsize(src)} 字节"
                print("\n[!] 这个文件**不像固件镜像**：没有识别到已知的固件头"
                      "（squashfs/cramfs/uImage/UBI 等），体积也只有 " + size_txt + "。")
                print("    请确认选的是厂商发布的固件包，而不是说明文档或升级工具。")
            elif reason == "no_output":
                print("\n[!] 工具跑完但没有提取到普通文件。")
            else:
                print("\n[!] 试过的方案都没解开。")
                print("    先把镜像和这行日志留着，别当成「固件坏了」。")
            print(f"    解包过程的证据留在：{run['files']['unpack']}")
            _write_run(outdir, run)
            return 1
        root = res["rootfs"]
        rep = res.get("repaired") or {}
        if rep.get("copied"):
            run["notes"].append(
                f"Windows 无法创建符号链接：{rep['copied']} 个链接改用目标文件的副本。"
                f"副本与链接在“谁指向谁”上等价，但**文件是独立的拷贝**，"
                f"修改其中一处不会影响另一处；动态验证需要在 Linux 上做。")
        if rep.get("exec_bits"):
            run["notes"].append(f"补了 {rep['exec_bits']} 个执行位（7z 不保留）。")
        stage("unpack", True, f"tool={res.get('tool')}")
        print(f"{next_step()} rootfs 就绪 → {root}")
    else:
        run["unpack"] = {"ok": True, "rootfs": root,
                         "image_sha256": "", "cleanup_error": ""}
        stage("unpack", True, "输入已是解包目录")

    from . import health
    vm_ok = False
    if host_only:
        print(f"{next_step()} 仅生成主机报告（跳过 VM/网页/日志观察）…", flush=True)
        stage("host_only", True, "未运行 VM；可导出离线观察包")
        run["notes"].append(
            "仅生成主机报告：未在主机运行 VM。可在输出目录导出观察包，"
            "交给离线 VM 运行后再导入。")
    else:
        from . import busybox_check
        print(f"{next_step()} 固件运行检查（BusyBox）…", flush=True)
        run["vm"] = busybox_check.check(root)
        vm_ok = run["vm"]["ok"]
        vm_detail = "BusyBox echo 校验通过" if vm_ok else run["vm"]["reason"]
        stage("vm", vm_ok, vm_detail)
        print(f"[{'+' if vm_ok else '!'}] {vm_detail}", flush=True)

        # 网页服务健康检查：只有匹配到服务档案时才做；永不因此改变任何告警裁决。
        if not getattr(args, "no_web", False):
            from . import webcheck
            print(f"{next_step()} 网页服务健康检查（HTTP）…", flush=True)
            try:
                run["web"] = webcheck.check(root, getattr(args, "web_profile", None))
            except Exception as exc:                           # noqa: BLE001
                run["web"] = {"ok": False, "outcome": "not_run",
                              "outcome_text": "HTTP 检查未完成",
                              "reason": f"{type(exc).__name__}: {exc}"}
            web = run["web"]
            web_ok = bool(web.get("ok"))
            web_done = bool(web.get("complete", web_ok))
            stage("web", web_done, web.get("outcome_text") or web.get("reason") or "")
            print(f"[{'+' if web_ok else 'i'}] "
                  f"{web.get('outcome_text') or web.get('reason') or '未完成'}", flush=True)
            # 运行观察与裁决的接线：默认关闭；即便打开，也只写说明、不改状态。
            try:
                from . import evidence as _evidence
                run["evidence"] = _evidence.attach([], web)
                if run["evidence"].get("notes"):
                    print(f"[i] 运行证据：{run['evidence']['notes'][0][:100]}")
            except Exception as exc:                           # noqa: BLE001
                run["evidence"] = {"mode": "unknown",
                                   "notes": [f"{type(exc).__name__}: {exc}"]}

    if getattr(args, "vm_only", False):
        run.update(mode="vm-only",
                   status="completed" if (vm_ok and run.get("web", {}).get(
                       "complete", run.get("web", {}).get("ok", True)))
                   else "partial",
                   finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        paths = health.write(outdir, state=run)
        run["files"].update(home_html=paths["html"], home_md=paths["md"])
        stage("summary", True)
        print(f"[+] 本次首页：{paths['html']}")
        return 0 if vm_ok else 1

    # 按固件档案执行登记的资源或日志观察。
    # 不依赖模型/反编译/静态告警；零条应用日志也是一次有效观察。
    if not host_only:
        try:
            from . import logobserve
            print(f"{next_step()} 运行观察（按固件档案）…", flush=True)
            obs_records = logobserve.collect(
                root, outdir,
                str(run.get("run_id") or run.get("started_at") or ""),
                log=_log)
            run["observations"] = obs_records
            run["observation"] = obs_records[0] if obs_records else {}
            if obs_records:
                done = all(rec.get("observation_ok") is True for rec in obs_records)
                detail = "；".join((rec.get("result") or {}).get("text") or "未记录"
                                  for rec in obs_records)
                stage("log_obs", done, detail)
                print(f"[{'+' if done else 'i'}] 运行观察：{detail}", flush=True)
            else:
                stage("log_obs", True, "没有适用于这份固件的观察")
                print("[i] 运行观察：没有适用于这份固件的观察", flush=True)
        except Exception as exc:                               # noqa: BLE001
            stage("log_obs", False, f"{type(exc).__name__}: {exc}")
            print(f"[!] 运行观察没做完：{type(exc).__name__}: {exc}")

    # 规则取证：登记的检查在真实固件里采集材料（反编译 + 要求），不依赖模型。
    # 放在静态分析之前：即使后面的分析失败，这一条独立检查仍然成立。
    try:
        from . import forensics
        print(f"{next_step()} 规则取证（登记检查）…", flush=True)
        fr = forensics.collect(
            root, outdir,
            str(run.get("run_id") or run.get("started_at") or ""), log=_log)
        run["forensics"] = fr
        n_ok = len(fr.get("collected") or [])
        stage("forensics", True,
              f"适用 {len(fr.get('registered') or [])} 项，材料 {n_ok} 项")
        print(f"[{'=' if n_ok else 'i'}] 规则取证：适用 {len(fr.get('registered') or [])} 项，"
              f"材料 {n_ok} 项", flush=True)
    except Exception as exc:                                   # noqa: BLE001
        stage("forensics", False, f"{type(exc).__name__}: {exc}")
        print(f"[!] 规则取证没做完：{type(exc).__name__}: {exc}")

    print(f"{next_step()} 四层分析（扫描 → 端点 → 数据流 → 查重）…（这一步最慢）")
    from .triage import triage

    try:
        t_tri = time.time()
        res2 = triage(root, outdir, binaries=args.binaries,
                      use_agent=bool(args.llm), use_verify=not args.no_verify,
                      log=_log)
        triage_ok = True
    except Exception as exc:                                   # noqa: BLE001
        res2 = {}
        triage_ok = False
        stage("triage", False, f"{type(exc).__name__}: {exc}")
        print(f"\n[!] 分析中途失败：{type(exc).__name__}: {exc}")
        print("    已经做出来的部分仍在输出目录里，可以打开看看做到哪一步。")

    html = os.path.join(outdir, "report.html")
    if triage_ok:
        stage("triage", True, f"耗时 {int(time.time() - t_tri)} 秒")

    # 记下**实际加载的权重**（不是命令行写了什么）：评审要求能核对这一点。
    if args.llm:
        try:
            from .agent import llm as _llm
            loaded = str(getattr(_llm._MODEL, "name_or_path", "") or "")
            run["llm"] = {"configured": _llm.find_model(None),
                          "loaded": loaded or "(未知)",
                          "endpoint": _llm.endpoint() or ""}
        except Exception:                                     # noqa: BLE001
            run["llm"] = {"configured": "", "loaded": "(未记录)"}
    run["files"]["report_html"] = html if os.path.exists(html) else ""
    run["files"]["report_json"] = os.path.join(outdir, "report.json") \
        if os.path.exists(os.path.join(outdir, "report.json")) else ""

    # 组件与版本依据（只读，不执行固件里的程序）
    try:
        from . import advisories as _A
        from . import components as _C
        comp = _C.scan(root)
        _A.attach(comp, _A.load())
        comp_path = os.path.join(outdir, "components.json")
        with open(comp_path, "w", encoding="utf-8") as fh:
            json.dump(comp, fh, ensure_ascii=False, indent=1)
        run["files"]["components"] = comp_path
        matched = sum(1 for m in (comp.get("advisories") or {}).values()
                      if m.get("status") == "matched")
        stage("components", True,
              f"{len(comp.get('components') or [])} 个组件，公告匹配 {matched}")
        print(f"[+] 组件清单：{len(comp.get('components') or [])} 个"
              f"（{'有结构化元数据' if comp.get('structural') else '仅名称候选'}）"
              f"，公告 {len((comp.get('advisory_data') or {}).get('ids') or [])} 条，"
              f"匹配 {matched}")
    except Exception as exc:                                   # noqa: BLE001
        stage("components", False, f"{type(exc).__name__}: {exc}")
        print(f"[!] 组件识别没做完：{type(exc).__name__}: {exc}")

    # 逐项裁决：把本次判词转成可核对的记录（只读本次结果，不再问模型）
    adj_ok = True
    try:
        llm = run.get("llm") or {}
        conf = os.path.basename(str(llm.get("configured") or ""))
        loaded = os.path.basename(str(llm.get("loaded") or ""))
        trust = (not conf) or (conf == loaded)
        n, c = write_verdicts(
            outdir, str(run.get("run_id") or run.get("started_at") or ""),
            trust_refuted=trust)
        stage("adjudicate", True,
              (f"{n} 条：成立 {c.get('vulnerable', 0)}、"
               f"疑似 {c.get('suspected', 0)}、"
               f"已排除 {c.get('refuted', 0)}、未完成 {c.get('unfinished', 0)}")
              if n else "没有可裁决的判词")
        print(f"[+] 逐项裁决：{n} 条"
              + (f"（成立 {c.get('vulnerable', 0)}、疑似 {c.get('suspected', 0)}、"
                 f"已排除 {c.get('refuted', 0)}）"
                 if n else "（本次没有判词，已写空结果）"))
    except Exception as exc:                                   # noqa: BLE001
        adj_ok = False
        stage("adjudicate", False, f"{type(exc).__name__}: {exc}")
        print(f"[!] 逐项裁决没做完：{type(exc).__name__}: {exc}")

    # 一页中文首页（本次运行的入口页）。
    # 状态必须**先算好再传给渲染**：正常入口是「先出首页、后写 run.json」，
    # 首页自己去读盘只会读到 running，和事后 `fwmap summary` 重建的结果对不上。
    home = ""
    if not triage_ok:
        run["status"] = "partial" if os.path.exists(html) else "failed"
    elif os.path.exists(html):
        # 裁决阶段失败也要算部分完成：报告里少了逐项结论，不能说「完成」
        run["status"] = "completed" if adj_ok else "partial"
    else:
        run["status"] = "partial"
    run["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        paths = health.write(outdir, state=run)
        home = paths["html"]
        run["files"]["home_html"] = home
        run["files"]["home_md"] = paths["md"]
        stage("summary", True)
    except Exception as exc:                                   # noqa: BLE001
        # 首页没生成出来就不能算 completed（用户点开是空的）
        if run["status"] == "completed":
            run["status"] = "partial"
        stage("summary", False, f"{type(exc).__name__}: {exc}")
        print(f"[!] 一页版体检报告没生成：{type(exc).__name__}: {exc}")

    _write_run(outdir, run)

    print("")
    label = {"completed": "已完成", "partial": "部分完成",
             "failed": "未完成"}.get(run["status"], run["status"])
    print(f"[{label}] 本次首页：{home or '（没生成）'}")
    if os.path.exists(html):
        print(f"         技术详情：{html}")
    s = res2.get("summary") if isinstance(res2, dict) else None
    if isinstance(s, dict):
        print(f"         端点 {s.get('endpoints', '—')} · 链 {s.get('chains', '—')} · "
              f"已公开 {s.get('known', '—')} / 未命中 {s.get('unknown', '—')}")
    for n in run["notes"]:
        print(f"[!] {n}")
    return 0 if run["status"] == "completed" else 1
