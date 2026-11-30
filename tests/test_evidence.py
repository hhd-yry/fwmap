"""运行证据接线的测试：默认关闭、永不改判。"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import evidence  # noqa: E402


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def main() -> int:
    ok = True
    verdicts = [{"id": "R1", "status": "suspected"}, {"id": "R2", "status": "refuted"}]

    os.environ.pop(evidence.MODE_ENV, None)
    res = evidence.attach(verdicts, {"outcome": "login_page"})
    ok &= check("默认关闭", evidence.mode() == "off")
    ok &= check("关闭时不改状态", res["verdicts"] == verdicts and not res["changed"])
    ok &= check("关闭时写明「不参与裁决」",
                any("不参与裁决" in n for n in res["notes"]), res["notes"])

    os.environ[evidence.MODE_ENV] = "on"
    for outcome in ("page_ok", "login_page", "refused", "timeout", "service_exit",
                    "not_run"):
        res = evidence.attach(verdicts, {"outcome": outcome})
        ok &= check(f"打开后 {outcome} 也不改判",
                    res["verdicts"] == verdicts and not res["changed"], res)
        ok &= check(f"打开后 {outcome} 有说明", bool(res["notes"]))
    ok &= check("打开后服务可达只作前提",
                any("运行前提" in n for n in evidence.attach(
                    verdicts, {"outcome": "page_ok"})["notes"]))
    os.environ.pop(evidence.MODE_ENV, None)

    res = evidence.attach(verdicts, None)
    ok &= check("没有观察时说明为空", any("没有网页服务观察" in n for n in res["notes"]))

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
