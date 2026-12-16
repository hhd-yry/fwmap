"""独立模拟界面的交互测试（S1–S3、按钮状态、只读查看与迟到通知）。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk.m2sim import M2SimApp  # noqa: E402


class M2SimUITests(unittest.TestCase):
    def setUp(self):
        try:
            self.app = M2SimApp("s1_external")
        except Exception as exc:  # 无显示环境不阻断纯逻辑测试
            self.skipTest(f"Tk 不可用：{exc}")
        self.app.withdraw()
        self.app.update_idletasks()

    def tearDown(self):
        if getattr(self, "app", None) is not None:
            try:
                self.app._close_view()
                self.app.destroy()
            except Exception:
                pass

    def press(self, label):
        button = self.app.buttons[label]
        self.assertNotEqual(str(button.cget("state")), "disabled",
                            f"按钮应可用：{label}")
        self.app.click(label)

    def var(self, key):
        return self.app.vars[key].get()

    def log(self):
        return "\n".join(self.app.sim.log)

    def test_s1_wait_pause_resume_single_start(self):
        app = self.app
        self.assertEqual(self.var("action"), "等待")
        self.assertEqual(self.var("status"), "等待")
        self.assertIn("剩余 12 次", self.var("progress"))
        self.assertIn("下次检查 5 秒后", self.var("progress"))
        self.assertIn("可用", self.var("reading0"))
        self.assertIn("已用", self.var("reading1"))
        self.assertIn("归属 外部程序", self.var("reading1"))
        self.assertEqual(self.var("readings_note"), "三项分列，不相加；未知不等于 0。")
        self.assertEqual(app.buttons["查看已保存结果"].cget("text"), "查看已保存结果")

        self.press("推进到下次检查")
        self.assertEqual(self.var("action"), "检查中")
        self.assertIn("待执行检查：#1", self.var("pending"))
        self.assertIn("剩余 11 次", self.var("progress"))
        self.assertEqual(str(app.buttons["推进到下次检查"].cget("state")), "disabled")
        self.press("暂停检查")
        self.assertEqual(self.var("action"), "已暂停")
        self.assertIn("待执行检查：无", self.var("pending"))
        self.assertIn("冻结", self.var("progress"))
        self.assertIn("已暂停检查，手动继续后再检查", self.var("summary"))
        old_request = app.sim.last_issued
        self.assertFalse(app.sim.session.accept_result(
            old_request, True, now=app.sim.clock()))
        self.press("旧请求再来就绪")
        self.assertIn("已拒绝", self.log())
        self.assertEqual(self.var("action"), "已暂停")
        self.assertEqual(app.sim.started_count, 0)
        self.assertFalse(app.sim.session.started_once)

        self.press("继续检查")
        self.assertEqual(self.var("action"), "等待")
        self.assertIn("剩余 11 次", self.var("progress"))
        self.press("推进到下次检查")
        self.assertEqual(self.var("action"), "检查中")
        self.assertIn("待执行检查：#2", self.var("pending"))
        self.press("触发本轮就绪")
        self.assertEqual(self.var("action"), "空闲")
        self.assertEqual(self.var("status"), "使用中")
        self.assertEqual(app.sim.started_count, 1)
        self.assertIn("只启动一次", self.log())
        self.press("旧请求再来就绪")
        self.assertIn("已拒绝", self.log())
        self.assertEqual(app.sim.started_count, 1)
        self.assertEqual(self.var("task").count("7B（模拟配置）"), 1)

    def test_s1_limit_then_one_manual_check(self):
        app = self.app
        app._on_scenario("s1_unknown")
        self.assertIn("归属 未知", self.var("reading1"))
        for _ in range(12):
            self.press("推进到下次检查")
            self.assertEqual(self.var("action"), "检查中")
            self.press("本轮仍不可用")
        self.assertEqual(self.var("action"), "已停止自动检查")
        self.assertIn("自动检查已停止", self.var("progress"))
        self.assertEqual(app.sim.session.auto_checks_left, 0)
        self.assertIn("立即检查一次", app.buttons)
        self.press("旧请求再来就绪")
        self.assertIn("已拒绝", self.log())
        self.assertEqual(self.var("action"), "已停止自动检查")
        self.assertEqual(app.sim.started_count, 0)
        self.press("立即检查一次")
        self.assertEqual(self.var("action"), "检查中")
        self.assertEqual(app.sim.session.active_request.kind, "manual")
        self.assertIn("待执行检查：#13", self.var("pending"))
        self.press("触发本轮就绪")
        self.assertEqual(self.var("status"), "使用中")
        self.assertEqual(app.sim.started_count, 1)

    def test_s1_cancel_blocks_late_ready(self):
        app = self.app
        self.press("推进到下次检查")
        self.press("取消等待")
        self.assertEqual(self.var("action"), "已取消等待")
        self.assertEqual(self.var("status"), "未使用")
        self.assertIn("已取消等待，不会自动开始", self.var("summary"))
        self.assertEqual(app.sim.started_count, 0)
        self.press("旧请求再来就绪")
        self.assertIn("已拒绝", self.log())
        self.assertEqual(app.sim.started_count, 0)
        self.assertEqual(str(app.buttons["暂停检查"].cget("state")), "disabled")

    def test_s2_release_sequence_only_final_step_is_released(self):
        app = self.app
        app._on_scenario("s2_release")
        self.assertEqual(self.var("action"), "空闲")
        self.assertEqual(self.var("status"), "使用中")
        self.assertEqual(app.buttons["查看已保存结果"].cget("text"), "尚无已保存结果")
        self.assertEqual(str(app.buttons["查看已保存结果"].cget("state")), "disabled")
        self.press("保存待确认")
        self.assertIn("保存未确认", self.var("result"))
        self.assertEqual(str(app.buttons["查看已保存结果"].cget("state")), "disabled")
        self.assertIn("保存 缺", self.var("evidence"))
        self.press("退出延迟")
        self.assertEqual(self.var("status"), "使用中")
        self.assertNotIn("本任务占用的资源已释放", self.var("summary"))
        self.press("保存成功")
        self.assertEqual(self.var("status"), "释放中")
        self.assertIn("已保存本次结果，可以查看", self.var("result"))
        self.assertEqual(str(app.buttons["查看已保存结果"].cget("state")), "normal")
        self.assertIn("保存 有", self.var("evidence"))
        self.assertIn("退出 缺", self.var("evidence"))
        self.press("退出完成")
        self.assertEqual(self.var("status"), "回收未核实")
        self.assertIn("不能显示已释放", self.var("summary"))
        self.assertIn("退出 有", self.var("evidence"))
        self.assertIn("回收 缺", self.var("evidence"))
        self.press("回收未知")
        self.assertEqual(self.var("status"), "回收未核实")
        self.assertNotIn("本任务占用的资源已释放", self.var("summary"))
        self.press("回收完成")
        self.assertEqual(self.var("status"), "已释放")
        self.assertIn("本任务占用的资源已释放，其他程序仍可能占用显存",
                      self.var("summary"))
        self.assertEqual(app.sim.session.missing_release_evidence(), [])
        self.assertIn("归属 外部程序", self.var("reading1"))

    def test_s2_unreadable_save_and_release_failure_late_success(self):
        app = self.app
        app._on_scenario("s2_release")
        self.press("保存成功但暂不可读")
        self.assertIn("暂不可读", self.var("result"))
        self.assertEqual(str(app.buttons["查看已保存结果"].cget("state")), "disabled")
        self.assertEqual(app.buttons["查看已保存结果"].cget("text"), "已保存但暂不可读")
        self.assertIn("保存 缺", self.var("evidence"))
        self.press("保存成功")
        self.assertEqual(str(app.buttons["查看已保存结果"].cget("state")), "normal")
        self.press("退出完成")
        self.press("释放失败")
        self.assertEqual(self.var("status"), "释放失败")
        self.assertIn("释放失败：模拟释放失败", self.var("summary"))
        self.assertIn("不自动重试", self.var("summary"))
        self.press("迟到回收成功")
        self.assertEqual(self.var("status"), "释放失败")
        self.assertEqual(app.sim.session.release_error, "模拟释放失败")
        self.assertIn("被拒绝", self.log())
        self.assertNotIn("本任务占用的资源已释放", self.var("summary"))

    def test_s3_readings_unknown_stale_zero_do_not_change_state(self):
        app = self.app
        app._on_scenario("s3_abnormal")
        self.assertEqual(self.var("action"), "检查中")
        for index in range(3):
            self.assertIn("归属 未知", self.var(f"reading{index}"))
        self.assertIn("系统可用内存", self.var("reading0"))
        self.assertIn("可用", self.var("reading0"))
        self.assertIn("专用显存", self.var("reading1"))
        self.assertIn("已用", self.var("reading1"))
        self.assertIn("共享显存", self.var("reading2"))
        for index in range(3):
            self.assertIn("来源 模拟采样", self.var(f"reading{index}"))
            self.assertIn("采样 18:00:05", self.var(f"reading{index}"))
        self.assertIn("GB", self.var("reading0"))
        self.assertIn("GB", self.var("reading1"))
        self.assertIn("MB", self.var("reading2"))
        self.assertEqual(self.var("readings_note"), "三项分列，不相加；未知不等于 0。")
        self.press("采样失败")
        self.assertIn("未知", self.var("reading1"))
        self.assertIn("未采样", self.var("reading1"))
        self.assertNotIn("0 B", self.var("reading1"))
        self.assertEqual(self.var("action"), "检查中")
        self.assertEqual(self.var("status"), "等待")
        self.press("过期读数")
        self.assertIn("上次采样 18:00:00", self.var("reading1"))
        self.assertIn("1.5 GB", self.var("reading1"))
        self.assertEqual(self.var("action"), "检查中")
        self.press("实测为零")
        self.assertIn("0 B", self.var("reading1"))
        self.assertIn("实测为 0", self.var("reading1"))
        self.assertEqual(self.var("action"), "检查中")

    def test_s3_switch_new_round_close_reject_late_notifications(self):
        app = self.app
        app._on_scenario("s3_abnormal")
        self.assertIsNotNone(app.sim.session.active_request)
        self.press("切换到新任务")
        self.assertIn("S3-任务2", self.var("task"))
        self.assertEqual(self.var("action"), "等待")
        self.assertIsNone(app.sim.session.active_request)
        self.press("迟到通知（旧任务）")
        self.assertIn("被拒绝", self.log())
        self.assertFalse(app.sim.session.started_once)
        self.assertEqual(self.var("action"), "等待")

        app._on_scenario("s3_abnormal")
        old_round = app.sim.session.round_id
        self.press("同号新一轮")
        self.assertEqual(app.sim.session.task_id, "S3-任务1")
        self.assertNotEqual(app.sim.session.round_id, old_round)
        self.assertEqual(self.var("action"), "等待")
        self.press("迟到通知（旧任务）")
        self.assertIn("被拒绝", self.log())
        self.assertEqual(self.var("action"), "等待")

        app._on_scenario("s3_abnormal")
        self.press("关闭页面")
        self.assertEqual(self.var("action"), "页面已关闭")
        self.assertEqual(str(app.buttons["采样失败"].cget("state")), "disabled")
        self.assertEqual(str(app.buttons["关闭页面"].cget("state")), "disabled")
        self.assertEqual(str(app.buttons["迟到通知（旧任务）"].cget("state")), "normal")
        self.press("迟到通知（旧任务）")
        self.assertEqual(self.var("action"), "页面已关闭")
        self.assertFalse(app.sim.session.started_once)
        self.assertIn("被拒绝", self.log())

    def test_view_result_is_read_only_and_preserves_state(self):
        app = self.app
        self.press("推进到下次检查")
        before = (self.var("action"), self.var("status"), app.sim.session.auto_checks_left,
                  round(app.sim.session.auto_time_left, 3),
                  app.sim.session.active_request.request_id if app.sim.session.active_request else None,
                  str(app.buttons["取消等待"].cget("state")))
        self.press("查看已保存结果")
        self.assertIsNotNone(app.view_window)
        self.assertTrue(app.view_window.winfo_exists())
        after = (self.var("action"), self.var("status"), app.sim.session.auto_checks_left,
                 round(app.sim.session.auto_time_left, 3),
                 app.sim.session.active_request.request_id if app.sim.session.active_request else None,
                 str(app.buttons["取消等待"].cget("state")))
        self.assertEqual(before, after)
        self.assertEqual(before[0], "检查中")
        self.assertEqual(before[-1], "normal")
        self.assertIn("只读", self.log())
        app._close_view()
        self.assertIsNone(app.view_window)
        self.assertEqual(self.var("action"), "检查中")


if __name__ == "__main__":
    unittest.main()
