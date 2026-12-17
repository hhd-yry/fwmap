"""M2 第三批：只读实机采样器测试（全部使用合成命令输出，不读取本机 GPU）。"""
from datetime import datetime
from types import SimpleNamespace
import json
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk.resourcesample import (  # noqa: E402
    AdapterMemory, GpuMemory, ResourceSampler, SystemMemory, adapter_luid,
    evaluate_wait, free_vram_bytes, match_nvidia_adapter,
    parse_adapter_counters, parse_gpu_processes, parse_nvidia_smi,
    query_nvidia_smi, query_windows_adapters, query_windows_gpu_processes,
    summarize_processes,
)
from desk.resourcestate import Measure, Owner, ResourceSnapshot  # noqa: E402

MIB = 1 << 20
GIB = 1 << 30
NVIDIA_LUID = "luid_0x00000000_0x00018EE0_phys_0"
NVIDIA_SHORT = "0x00018EE0"
AMD_LUID = "luid_0x00000000_0x00017A06_phys_0"
GPU_USED_MIB = 551
GPU_TOTAL_MIB = 8188
GPU_FREE_MIB = 7406
GPU_RESERVED_MIB = 232
ADAPTER_DEDICATED = 570056704
ADAPTER_SHARED = 100663296


def smi_csv(*, used=GPU_USED_MIB, total=GPU_TOTAL_MIB, free=GPU_FREE_MIB,
            reserved=GPU_RESERVED_MIB, name="NVIDIA GeForce RTX 4060 Laptop GPU",
            extra_rows=""):
    row = (f"0, {name}, GPU-89dedf5f-01dc-ee0b-beee-b96722d43cf7, 617.14, "
           f"{total}, {used}, {free}, {reserved}")
    return row + (("\n" + extra_rows) if extra_rows else "") + "\n"


def adapter_json(rows=None):
    if rows is None:
        rows = [
            {"Name": NVIDIA_LUID, "DedicatedUsage": ADAPTER_DEDICATED,
             "SharedUsage": ADAPTER_SHARED},
            {"Name": AMD_LUID, "DedicatedUsage": 362180608,
             "SharedUsage": 102793216},
        ]
    return json.dumps(rows)


def process_rows(dedicated=(560 * MIB,), shared=(96 * MIB,)):
    return [
        {"Pid": 1000 + index, "Luid": "0x00000000_0x00018EE0_phys_0",
         "ProcessName": f"p{index}", "DedicatedUsage": ded,
         "SharedUsage": sh}
        for index, (ded, sh) in enumerate(zip(dedicated, shared))
    ]


class FakeRunner:
    def __init__(self, *, smi_rc=0, smi_out=None, smi_err="",
                 adapter_rc=0, adapter_out=None, adapter_err="",
                 process_rc=0, process_out=None, process_err="",
                 raise_for=None):
        self.smi_rc = smi_rc
        self.smi_out = smi_csv() if smi_out is None else smi_out
        self.smi_err = smi_err
        self.adapter_rc = adapter_rc
        self.adapter_out = adapter_json() if adapter_out is None else adapter_out
        self.adapter_err = adapter_err
        self.process_rc = process_rc
        self.process_out = (json.dumps(process_rows())
                            if process_out is None else process_out)
        self.process_err = process_err
        self.raise_for = raise_for or ()
        self.calls = []

    def __call__(self, command, **kwargs):
        text = " ".join(str(part) for part in command)
        self.calls.append(text)
        if any(token in text for token in self.raise_for):
            raise RuntimeError("模拟命令失败")
        if command and command[0] == "nvidia-smi":
            return SimpleNamespace(returncode=self.smi_rc, stdout=self.smi_out,
                                   stderr=self.smi_err)
        if "GPUProcessMemory" in text:
            return SimpleNamespace(returncode=self.process_rc,
                                   stdout=self.process_out,
                                   stderr=self.process_err)
        if "GPUAdapterMemory" in text:
            return SimpleNamespace(returncode=self.adapter_rc,
                                   stdout=self.adapter_out,
                                   stderr=self.adapter_err)
        raise AssertionError("未预期的命令：" + text)


def sampler(runner=None, *, nvidia_smi="nvidia-smi", windows=True,
            memory=None):
    runner = runner or FakeRunner()
    return ResourceSampler(
        platform_name="win32" if windows else "linux",
        nvidia_smi=nvidia_smi,
        runner=runner,
        which=(lambda name: name) if nvidia_smi else (lambda name: None),
        timeout=2.0,
        memory_reader=(lambda: memory if memory is not None else SystemMemory(
            5 * GIB, 16 * GIB, "GlobalMemoryStatusEx")),
        now=lambda: datetime(2026, 12, 16, 14, 20, 5),
        clock=lambda: 0.0,
        windows_counters=windows,
    )


class ParseTests(unittest.TestCase):
    def test_parse_nvidia_smi(self):
        gpus, errors = parse_nvidia_smi(smi_csv())
        self.assertEqual(errors, [])
        self.assertEqual(len(gpus), 1)
        gpu = gpus[0]
        self.assertEqual(gpu.name, "NVIDIA GeForce RTX 4060 Laptop GPU")
        self.assertEqual(gpu.total_mib, 8188)
        self.assertEqual(gpu.used_mib, 551)
        self.assertEqual(gpu.driver_version, "617.14")

    def test_parse_nvidia_smi_unknown_and_malformed(self):
        gpus, errors = parse_nvidia_smi(
            "0, GPU, UUID, 1.0, 8188, [N/A], [N/A], 0\n"
            "bad,row\n")
        self.assertEqual(len(gpus), 1)
        self.assertIsNone(gpus[0].used_mib)
        self.assertTrue(any("字段不足" in item for item in errors))

    def test_parse_adapter_counters_single_and_list(self):
        single = parse_adapter_counters(json.dumps(
            {"Name": NVIDIA_LUID, "DedicatedUsage": 10, "SharedUsage": 20}))
        self.assertEqual(single, [AdapterMemory(NVIDIA_LUID, 10, 20)])
        rows = parse_adapter_counters(adapter_json())
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].dedicated_bytes, ADAPTER_DEDICATED)
        self.assertEqual(rows[0].shared_bytes, ADAPTER_SHARED)

    def test_parse_gpu_processes_normalizes_luid(self):
        rows = parse_gpu_processes(json.dumps(process_rows()))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["luid"], NVIDIA_SHORT)
        self.assertEqual(rows[0]["pid"], 1000)
        self.assertEqual(rows[0]["dedicated_bytes"], 560 * MIB)
        self.assertEqual(adapter_luid(NVIDIA_LUID), NVIDIA_SHORT)
        self.assertEqual(adapter_luid("0x18ee0"), "0x00018EE0")


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.gpu = GpuMemory(0, "RTX", "uuid", "617.14",
                             GPU_TOTAL_MIB, GPU_USED_MIB, GPU_FREE_MIB,
                             GPU_RESERVED_MIB)
        self.adapters, _ = query_windows_adapters(runner=FakeRunner())

    def test_match_picks_closest_adapter(self):
        adapter, detail = match_nvidia_adapter(self.gpu, self.adapters)
        self.assertIsNotNone(adapter)
        self.assertEqual(adapter.name, NVIDIA_LUID)
        self.assertIn("差", detail)

    def test_match_rejects_far_adapter_and_ties(self):
        far = AdapterMemory(NVIDIA_LUID, 100 * MIB, 1)
        adapter, detail = match_nvidia_adapter(self.gpu, [far])
        self.assertIsNone(adapter)
        self.assertIn("不对应", detail)
        tie = [AdapterMemory("a", 570056704, 1), AdapterMemory("b", 585474048, 1)]
        adapter, detail = match_nvidia_adapter(self.gpu, tie)
        self.assertIsNone(adapter)
        self.assertIn("无法唯一对应", detail)
        near = [AdapterMemory("a", 570056704, 1), AdapterMemory("b", 598000000, 1)]
        adapter, detail = match_nvidia_adapter(self.gpu, near)
        self.assertIsNone(adapter)
        self.assertIn("多个适配器", detail)

    def test_match_unknown_used_amount(self):
        gpu = GpuMemory(0, "RTX", "uuid", "617.14", None, None, None, None)
        adapter, detail = match_nvidia_adapter(gpu, self.adapters)
        self.assertIsNone(adapter)
        self.assertIn("未给出已用量", detail)


class ProcessSummaryTests(unittest.TestCase):
    def setUp(self):
        self.adapter = AdapterMemory(NVIDIA_LUID, ADAPTER_DEDICATED, ADAPTER_SHARED)
        self.rows = parse_gpu_processes(json.dumps(process_rows()))

    def test_consistent_process_summary_is_still_only_diagnostic(self):
        summary = summarize_processes(
            self.rows, luid=NVIDIA_SHORT, adapter=self.adapter,
            nvidia_used_bytes=GPU_USED_MIB * MIB)
        self.assertTrue(summary["ownership_reliable"])
        self.assertEqual(summary["sum_dedicated_bytes"], 560 * MIB)
        self.assertEqual(summary["sum_shared_bytes"], 96 * MIB)

    def test_oversized_process_sum_is_reported_unreliable(self):
        rows = parse_gpu_processes(json.dumps(process_rows(
            dedicated=(900 * MIB, 300 * MIB), shared=(96 * MIB, 0))))
        summary = summarize_processes(
            rows, luid=NVIDIA_SHORT, adapter=self.adapter,
            nvidia_used_bytes=GPU_USED_MIB * MIB)
        self.assertFalse(summary["ownership_reliable"])
        self.assertTrue(any("专用显存汇总与适配器相差" in item
                            for item in summary["reasons"]))

    def test_wrong_luid_rows_are_not_summed(self):
        rows = [{"luid": "0x00017A06", "dedicated_bytes": 100 * MIB,
                 "shared_bytes": 0}]
        summary = summarize_processes(
            rows, luid=NVIDIA_SHORT, adapter=self.adapter,
            nvidia_used_bytes=GPU_USED_MIB * MIB)
        self.assertEqual(summary["process_rows"], 0)
        self.assertEqual(summary["sum_dedicated_bytes"], 0)
        self.assertFalse(summary["ownership_reliable"])


class SamplerTests(unittest.TestCase):
    def test_sample_success_and_integer_units(self):
        runner = FakeRunner()
        result = sampler(runner).sample()
        snap = result.snapshot
        self.assertEqual(result.captured_at, "2026-12-16 14:20:05")
        self.assertEqual(snap.system_available.value, 5 * GIB)
        self.assertEqual(snap.system_available.measure, Measure.AVAILABLE)
        self.assertEqual(snap.system_available.sampled_at, "2026-12-16 14:20:05")
        self.assertEqual(snap.system_available.source, "GlobalMemoryStatusEx")
        self.assertEqual(snap.system_available.owner, Owner.UNKNOWN)
        self.assertIn("总量 16.0 GB", snap.system_available.note)
        self.assertEqual(snap.dedicated_vram.value, GPU_USED_MIB * MIB)
        self.assertEqual(snap.dedicated_vram.measure, Measure.USED)
        self.assertEqual(snap.dedicated_vram.source, "nvidia-smi")
        self.assertEqual(snap.dedicated_vram.owner, Owner.UNKNOWN)
        self.assertIn("整机读数", snap.dedicated_vram.note)
        self.assertEqual(snap.dedicated_vram.owner, Owner.UNKNOWN)
        self.assertEqual(snap.shared_vram.value, ADAPTER_SHARED)
        self.assertEqual(snap.shared_vram.source, "Windows GPU Adapter Memory")
        self.assertEqual(snap.shared_vram.owner, Owner.UNKNOWN)
        lines = snap.lines()
        self.assertIn("系统可用内存：5.0 GB（可用", lines[0])
        self.assertIn("专用显存：551.0 MB（已用", lines[1])
        self.assertIn("共享显存：96.0 MB（已用", lines[2])
        self.assertIn("不相加", lines[3])
        self.assertEqual(result.environment["gpu"],
                         "NVIDIA GeForce RTX 4060 Laptop GPU")
        self.assertEqual(result.environment["driver"], "617.14")
        self.assertTrue(any("整机读数" in note for note in result.notes))
        self.assertTrue(all(status.ok for status in result.sources))
        payload = result.to_dict()
        json.dumps(payload, ensure_ascii=False)
        self.assertIn("readings", payload)

    def test_sample_unknown_on_nvidia_smi_failure_no_zero(self):
        runner = FakeRunner(smi_rc=1, smi_err="NVIDIA-SMI has failed")
        result = sampler(runner).sample()
        snap = result.snapshot
        self.assertIsNone(snap.dedicated_vram.value)
        self.assertIsNone(snap.shared_vram.value)
        self.assertEqual(snap.system_available.value, 5 * GIB)
        self.assertIn("采样失败", snap.dedicated_vram.note)
        self.assertIn("NVIDIA-SMI has failed", snap.dedicated_vram.note)
        self.assertNotIn("0 B", snap.dedicated_vram.describe("专用显存"))
        self.assertNotIn("0 B", snap.shared_vram.describe("共享显存"))
        self.assertFalse(any(status.name == "专用显存" and status.ok
                             for status in result.sources))
        self.assertIn("采样失败", snap.shared_vram.describe("共享显存"))
        self.assertTrue(result.raw["nvidia_smi_error"])

    def test_sample_disabled_nvidia_smi_still_reads_system(self):
        runner = FakeRunner()
        result = sampler(runner, nvidia_smi=None).sample()
        self.assertEqual(result.snapshot.system_available.value, 5 * GIB)
        self.assertIsNone(result.snapshot.dedicated_vram.value)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertIn("已禁用", result.snapshot.dedicated_vram.note)
        self.assertNotIn("0 B", result.snapshot.dedicated_vram.describe("专用显存"))
        # 仅系统内存；不调用 nvidia-smi/PowerShell
        self.assertFalse(any("nvidia-smi" in call for call in runner.calls))

    def test_sample_adapter_counter_failure_keeps_dedicated_unknown_shared(self):
        runner = FakeRunner(adapter_rc=1, adapter_err="counter failed")
        result = sampler(runner).sample()
        self.assertEqual(result.snapshot.dedicated_vram.value, GPU_USED_MIB * MIB)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertIn("counter failed", result.snapshot.shared_vram.note)
        self.assertNotIn("0 B", result.snapshot.shared_vram.describe("共享显存"))

    def test_sample_adapter_mismatch_marks_shared_unknown(self):
        runner = FakeRunner(adapter_out=adapter_json([
            {"Name": NVIDIA_LUID, "DedicatedUsage": 100 * MIB,
             "SharedUsage": 10 * MIB}]))
        result = sampler(runner).sample()
        self.assertEqual(result.snapshot.dedicated_vram.value, GPU_USED_MIB * MIB)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertIn("不对应", result.snapshot.shared_vram.note)
        self.assertIsNone(result.raw["adapter_match"]["matched"])

    def test_sample_multiple_gpus_uses_first_and_does_not_sum(self):
        extra = ("1, NVIDIA GeForce RTX 4090, GPU-other, 617.14, 24564, 1000, "
                 "23000, 100")
        runner = FakeRunner(smi_out=smi_csv(extra_rows=extra))
        result = sampler(runner).sample()
        self.assertEqual(result.snapshot.dedicated_vram.value, GPU_USED_MIB * MIB)
        self.assertIn("仅显示第 1 块（共 2 块）",
                      result.snapshot.dedicated_vram.note)
        self.assertEqual(len(result.raw["gpus"]), 2)

    def test_sample_missing_used_marks_unknown(self):
        runner = FakeRunner(smi_out=smi_csv(used="[N/A]", free="[N/A]"))
        result = sampler(runner).sample()
        self.assertIsNone(result.snapshot.dedicated_vram.value)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertIn("未返回 memory.used",
                      result.snapshot.dedicated_vram.note)
        self.assertNotIn("0 B", result.snapshot.dedicated_vram.describe("专用显存"))

    def test_sample_timeout_and_memory_failure(self):
        runner = FakeRunner(raise_for=("nvidia-smi", "GPUAdapterMemory"))
        memory = SystemMemory(None, None, "GlobalMemoryStatusEx", "读取内存失败")
        result = sampler(runner, memory=memory).sample()
        self.assertIsNone(result.snapshot.system_available.value)
        self.assertIsNone(result.snapshot.dedicated_vram.value)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertIn("读取内存失败", result.snapshot.system_available.note)
        self.assertIn("RuntimeError", result.snapshot.dedicated_vram.note)
        self.assertFalse(any(status.ok for status in result.sources))
        self.assertNotIn("0 B", result.snapshot.system_available.describe(
            "系统可用内存"))

    def test_include_processes_reports_unreliable_sums(self):
        runner = FakeRunner(process_out=json.dumps(process_rows(
            dedicated=(900 * MIB, 300 * MIB), shared=(96 * MIB, 0))))
        result = sampler(runner).sample(include_processes=True)
        summary = result.raw["process_summary"]
        self.assertFalse(summary["ownership_reliable"])
        self.assertTrue(any("不一致" in note for note in result.notes))
        self.assertTrue(any("GPUProcessMemory" in call for call in runner.calls))

    def test_non_windows_marks_shared_unknown(self):
        runner = FakeRunner()
        result = sampler(runner, windows=False).sample()
        self.assertEqual(result.snapshot.system_available.value, 5 * GIB)
        self.assertEqual(result.snapshot.dedicated_vram.value, GPU_USED_MIB * MIB)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertIn("非 Windows", result.snapshot.shared_vram.note)
        self.assertFalse(any("powershell" in call.lower() for call in runner.calls))


class ReadingIntegrityTests(unittest.TestCase):
    def test_missing_or_bad_counter_never_looks_like_zero(self):
        for bad in (None, False, -1, 1.2, "0", "", 2 ** 64):
            with self.subTest(bad=bad):
                row = {"Name": NVIDIA_LUID, "DedicatedUsage": ADAPTER_DEDICATED,
                       "SharedUsage": bad}
                result = sampler(FakeRunner(adapter_out=adapter_json([row]))).sample()
                self.assertIsNone(result.snapshot.shared_vram.value)
                self.assertEqual(result.snapshot.dedicated_vram.value, GPU_USED_MIB * MIB)
                self.assertFalse(result.sources[2].ok)
                self.assertNotIn("实测为 0", result.snapshot.lines()[2])

    def test_missing_property_and_invalid_dedicated_do_not_match_another_adapter(self):
        for row in ({"Name": "partial", "DedicatedUsage": ADAPTER_DEDICATED},
                    {"Name": "partial", "SharedUsage": 1}):
            other = {"Name": "other", "DedicatedUsage": ADAPTER_DEDICATED, "SharedUsage": 1}
            for rows in ([row], [row, other]):
                result = sampler(FakeRunner(adapter_out=adapter_json(rows))).sample()
                self.assertIsNone(result.snapshot.shared_vram.value)

    def test_explicit_zero_is_still_a_measurement(self):
        row = {"Name": NVIDIA_LUID, "DedicatedUsage": ADAPTER_DEDICATED, "SharedUsage": 0}
        result = sampler(FakeRunner(adapter_out=adapter_json([row]))).sample()
        self.assertEqual(result.snapshot.shared_vram.value, 0)
        self.assertIn("实测为 0", result.snapshot.lines()[2])
        self.assertTrue(result.sources[2].ok)

    def test_incomplete_process_row_is_not_a_zero_byte_diagnostic(self):
        rows = process_rows()
        del rows[0]["SharedUsage"]
        result = sampler(FakeRunner(process_out=json.dumps(rows))).sample(include_processes=True)
        self.assertNotIn("process_summary", result.raw)
        self.assertTrue(result.raw["gpu_process_error"])
        self.assertTrue(result.sources[2].ok)

    def test_invalid_gpu_fields_are_isolated_without_crashing(self):
        for field in ("used", "free", "total"):
            for bad in ("nan", "inf", "-1", "1e300"):
                with self.subTest(field=field, bad=bad):
                    result = sampler(FakeRunner(smi_out=smi_csv(**{field: bad}))).sample()
                    self.assertEqual(result.snapshot.system_available.value, 5 * GIB)
                    self.assertIsNone(free_vram_bytes(result))
                    self.assertFalse(evaluate_wait(result, need_vram_gb=0).sufficient)
                    if field == "used":
                        self.assertIsNone(result.snapshot.dedicated_vram.value)
                    json.dumps(result.to_dict(), allow_nan=False)

    def test_inconsistent_smi_values_or_invalid_raw_rows_cannot_meet_threshold(self):
        for fields in (dict(free=8192), dict(used=9000), dict(used=4000, free=6000)):
            result = sampler(FakeRunner(smi_out=smi_csv(**fields))).sample()
            self.assertIsNone(free_vram_bytes(result))
            self.assertFalse(evaluate_wait(result, need_vram_gb=0).known)
        result = sampler().sample()
        for raw in ([{"free_mib": True}], [{"free_mib": float("inf")}], {1: "bad"}, [None]):
            result.raw["gpus"] = raw
            self.assertIsNone(free_vram_bytes(result))

    def test_reserved_is_optional_but_contradiction_is_visible(self):
        for value in (4999, 9000, "nan", -1):
            result = sampler(FakeRunner(smi_out=smi_csv(reserved=value))).sample()
            self.assertIsNone(result.raw["gpus"][0]["reserved_mib"])
            self.assertIn("保留量无法核对", result.snapshot.dedicated_vram.note)
            self.assertFalse(result.sources[1].ok)
            self.assertEqual(free_vram_bytes(result), GPU_FREE_MIB * MIB)
        normal = sampler(FakeRunner(smi_out=smi_csv(reserved="[N/A]"))).sample()
        self.assertTrue(normal.sources[1].ok)
        self.assertNotIn("保留量", normal.snapshot.dedicated_vram.note)
        self.assertEqual(free_vram_bytes(normal), GPU_FREE_MIB * MIB)

    def test_missing_first_gpu_does_not_substitute_second(self):
        second = "1, other, GPU-other, 617.14, 8192, 500, 7406, 100"
        result = sampler(FakeRunner(smi_out="broken,row\n" + second)).sample()
        self.assertIsNone(free_vram_bytes(result))
        self.assertIsNone(result.snapshot.dedicated_vram.value)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertFalse(result.sources[1].ok)
        self.assertEqual(len(result.raw["gpus"]), 1)

    def test_partial_smi_source_cannot_silently_pass(self):
        result = sampler(FakeRunner(smi_out=smi_csv(extra_rows="broken,row"))).sample()
        self.assertEqual(result.snapshot.dedicated_vram.value, GPU_USED_MIB * MIB)
        self.assertFalse(result.sources[1].ok)
        self.assertIsNone(free_vram_bytes(result))
        self.assertFalse(evaluate_wait(result, need_vram_gb=4).known)

    def test_threshold_compares_exact_values_at_rounding_boundary(self):
        for free in (4095, 4096, 4097):
            result = sampler(FakeRunner(smi_out=smi_csv(free=free))).sample()
            ev = evaluate_wait(result, need_vram_gb=4)
            self.assertEqual(ev.sufficient, free >= 4096)
            if free == 4095:
                self.assertIn("4095 MiB", ev.summary())
                self.assertIn("4096 MiB", ev.summary())


class QueryErrorTests(unittest.TestCase):
    def test_query_helpers_return_errors_instead_of_raising(self):
        gpus, error = query_nvidia_smi(
            "nvidia-smi", runner=FakeRunner(raise_for=("nvidia-smi",)),
            which=lambda name: name)
        self.assertEqual(gpus, [])
        self.assertIn("RuntimeError", error)
        adapters, error = query_windows_adapters(
            runner=FakeRunner(adapter_out="not-json"))
        self.assertEqual(adapters, [])
        self.assertIn("解析失败", error)
        processes, error = query_windows_gpu_processes(
            runner=FakeRunner(process_rc=1, process_err="denied"))
        self.assertEqual(processes, [])
        self.assertIn("denied", error)

    def test_unknown_result_snapshot_is_resource_snapshot(self):
        result = sampler(FakeRunner(smi_rc=1)).sample()
        self.assertIsInstance(result.snapshot, ResourceSnapshot)
        self.assertIsNone(result.snapshot.dedicated_vram.value)
        self.assertEqual(result.snapshot.dedicated_vram.owner, Owner.UNKNOWN)


class SlowCommandTests(unittest.TestCase):
    def test_total_timeout_skips_adapter_query(self):
        class SlowSmiRunner(FakeRunner):
            def __call__(self, command, **kwargs):
                if command and command[0] == "nvidia-smi":
                    time.sleep(0.08)
                return super().__call__(command, **kwargs)

        sampler_ = ResourceSampler(
            platform_name="win32", nvidia_smi="nvidia-smi",
            runner=SlowSmiRunner(), which=lambda name: name, timeout=0.05,
            memory_reader=lambda: SystemMemory(5 * GIB, 16 * GIB,
                                               "GlobalMemoryStatusEx"),
            now=lambda: datetime(2026, 12, 16, 14, 20, 5),
            clock=time.monotonic, windows_counters=True)
        result = sampler_.sample()
        self.assertEqual(result.snapshot.dedicated_vram.value, GPU_USED_MIB * MIB)
        self.assertIsNone(result.snapshot.shared_vram.value)
        self.assertIn("总超时", result.raw["adapter_error"])
        self.assertIn("采样失败", result.snapshot.shared_vram.note)


class WaitEvaluationTests(unittest.TestCase):
    def test_free_vram_and_sufficient(self):
        result = sampler(FakeRunner()).sample()
        self.assertEqual(free_vram_bytes(result), GPU_FREE_MIB * MIB)
        evaluation = evaluate_wait(result, need_vram_gb=4.0)
        self.assertTrue(evaluation.known)
        self.assertTrue(evaluation.sufficient)
        self.assertEqual(evaluation.free_vram_bytes, GPU_FREE_MIB * MIB)
        self.assertEqual(evaluation.available_ram_bytes, 5 * GIB)
        self.assertIn("≥ 门槛", evaluation.summary())

    def test_insufficient_and_exact_threshold(self):
        result = sampler(FakeRunner()).sample()
        too_much = evaluate_wait(result, need_vram_gb=8.0)
        self.assertTrue(too_much.known)
        self.assertFalse(too_much.sufficient)
        self.assertTrue(any("专用显存空闲" in reason for reason in too_much.reasons))
        exact = evaluate_wait(result, need_vram_gb=GPU_FREE_MIB * MIB / GIB)
        self.assertTrue(exact.sufficient)

    def test_unknown_gpu_is_not_ready(self):
        result = sampler(FakeRunner(smi_rc=1, smi_err="failed")).sample()
        evaluation = evaluate_wait(result, need_vram_gb=0.0)
        self.assertFalse(evaluation.known)
        self.assertFalse(evaluation.sufficient)
        self.assertIsNone(evaluation.free_vram_bytes)
        self.assertIn("未知", evaluation.summary())

    def test_optional_ram_gate(self):
        memory = SystemMemory(2 * GIB, 16 * GIB, "GlobalMemoryStatusEx")
        result = sampler(FakeRunner(), memory=memory).sample()
        self.assertFalse(evaluate_wait(result, need_vram_gb=4.0,
                                       need_ram_gb=3.0).sufficient)
        self.assertTrue(evaluate_wait(result, need_vram_gb=4.0,
                                      need_ram_gb=2.0).sufficient)
        self.assertFalse(evaluate_wait(result, need_vram_gb=4.0,
                                       need_ram_gb=3.0).sufficient)

    def test_unknown_ram_only_blocks_when_gated(self):
        memory = SystemMemory(None, None, "GlobalMemoryStatusEx", "失败")
        result = sampler(FakeRunner(), memory=memory).sample()
        self.assertTrue(evaluate_wait(result, need_vram_gb=4.0).sufficient)
        gated = evaluate_wait(result, need_vram_gb=4.0, need_ram_gb=1.0)
        self.assertFalse(gated.known)
        self.assertFalse(gated.sufficient)
        self.assertTrue(any("内存未知" in reason for reason in gated.reasons))


if __name__ == "__main__":
    unittest.main()
