"""简洁版偏好的纯逻辑测试：校验、原子保存、回退依据；不打开窗口。"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import prefstore  # noqa: E402
from fwmap import modelidentity  # noqa: E402

R5 = modelidentity.LEDGER["r5"]["weight_sha256"]
R9 = modelidentity.LEDGER["r9"]["weight_sha256"]


class ValidationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base_dir = self.root / "base"
        self.base_dir.mkdir()
        self.adapter_dir = self.root / "adapter"
        self.adapter_dir.mkdir()
        (self.adapter_dir / "adapter_config.json").write_text(json.dumps({
            "base_model_name_or_path": str(self.base_dir)}), encoding="utf-8")
        (self.adapter_dir / "adapter_model.safetensors").write_bytes(b"adapter")
        self.valid = {"model": str(self.base_dir),
                      "special_base": str(self.base_dir),
                      "special_adapter": str(self.adapter_dir)}

    def check(self, path):
        return (str(path) == str(self.base_dir), "目录可用" if str(path) == str(self.base_dir)
                else "这个目录不存在")

    def validate(self, **changes):
        cfg = dict(self.valid)
        cfg.update(changes)
        return prefstore.validate_config(
            cfg, model_check=self.check,
            hash_func=lambda p: "f" * 64, ledger={"r5": {"weight_sha256": R5},
                                                  "r9": {"weight_sha256": R9}})

    def test_valid_config_with_unknown_adapter_warns_not_blocks(self):
        result = self.validate()
        self.assertTrue(result["ok"], result)
        self.assertTrue(any("未在台账登记" in w for w in result["warnings"]))
        self.assertEqual(result["config"]["model"], str(self.base_dir))

    def test_missing_model_directory_is_named(self):
        result = self.validate(model=str(self.root / "absent"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["field"], "model")
        self.assertIn("普通复核模型", result["errors"][0]["message"])
        self.assertIn("这个目录不存在", result["errors"][0]["message"])

    def test_empty_model_is_allowed_with_warning(self):
        result = self.validate(model="")
        self.assertTrue(result["ok"])
        self.assertTrue(any("未填写" in w for w in result["warnings"]))

    def test_partial_special_pair_is_invalid(self):
        result = self.validate(special_adapter="")
        self.assertFalse(result["ok"])
        self.assertTrue(any(e["field"] == "special" for e in result["errors"]))
        self.assertIn("同时配置基座和适配器", prefstore.describe(result))

    def test_invalid_special_base_is_named(self):
        result = self.validate(special_base=str(self.root / "absent-base"))
        self.assertFalse(result["ok"])
        self.assertTrue(any(e["field"] == "special_base" for e in result["errors"]))
        self.assertIn("专项复核基座", prefstore.describe(result))

    def test_adapter_missing_directory_and_config(self):
        result = self.validate(special_adapter=str(self.root / "absent-adapter"))
        self.assertIn("适配器", prefstore.describe(result))
        self.assertIn("这个目录不存在", prefstore.describe(result))

        empty = self.root / "empty-adapter"
        empty.mkdir()
        result = self.validate(special_adapter=str(empty))
        self.assertIn("缺少 adapter_config.json", prefstore.describe(result))

    def test_adapter_base_mismatch_is_explicit(self):
        other = self.root / "other-base"
        other.mkdir()
        (self.adapter_dir / "adapter_config.json").write_text(json.dumps({
            "base_model_name_or_path": str(other)}), encoding="utf-8")
        result = self.validate()
        self.assertFalse(result["ok"])
        self.assertIn("不匹配", prefstore.describe(result))
        self.assertIn(str(other), prefstore.describe(result))

    def test_adapter_missing_base_identity_and_weight(self):
        (self.adapter_dir / "adapter_config.json").write_text(json.dumps({}),
                                                             encoding="utf-8")
        result = self.validate()
        self.assertIn("未记录 base_model_name_or_path", prefstore.describe(result))

        (self.adapter_dir / "adapter_config.json").write_text(json.dumps({
            "base_model_name_or_path": str(self.base_dir)}), encoding="utf-8")
        (self.adapter_dir / "adapter_model.safetensors").unlink()
        result = self.validate()
        self.assertIn("缺少 adapter_model.safetensors", prefstore.describe(result))

    def test_known_r9_adapter_is_task_mismatch_but_r5_matches(self):
        r9 = prefstore.validate_config(
            self.valid, model_check=self.check,
            hash_func=lambda p: R9,
            ledger={"r5": {"weight_sha256": R5}, "r9": {"weight_sha256": R9}})
        self.assertFalse(r9["ok"])
        self.assertIn("任务不匹配", prefstore.describe(r9))
        self.assertIn("R9", prefstore.describe(r9))
        self.assertIn("不接日志专项复核", prefstore.describe(r9))

        r5 = prefstore.validate_config(
            self.valid, model_check=self.check,
            hash_func=lambda p: R5,
            ledger={"r5": {"weight_sha256": R5}, "r9": {"weight_sha256": R9}})
        self.assertTrue(r5["ok"], r5)
        self.assertEqual(r5["warnings"], [])


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.prefs = self.root / "preferences.json"
        self.kg = self.root / "preferences.known-good.json"

    def test_preferences_missing_unreadable_and_roundtrip(self):
        self.assertEqual(prefstore.load_preferences(self.prefs), (None, "missing"))
        self.assertTrue(prefstore.save_preferences(self.prefs, {
            "model": " /m ", "special_base": "/b", "special_adapter": "/a",
            "ignored": "x"})[0])
        loaded, state = prefstore.load_preferences(self.prefs)
        self.assertEqual(state, "")
        self.assertEqual(loaded, {"model": "/m", "special_base": "/b",
                                  "special_adapter": "/a"})
        self.assertNotIn("ignored", self.prefs.read_text(encoding="utf-8"))
        self.assertEqual(list(self.root.glob("*.tmp")), [])
        self.prefs.write_text("{", encoding="utf-8")
        self.assertEqual(prefstore.load_preferences(self.prefs), (None, "unreadable"))

    def test_save_failure_keeps_old_file_and_cleans_temp(self):
        self.assertTrue(prefstore.save_preferences(self.prefs, {"model": "/A"})[0])
        before = self.prefs.read_bytes()
        with patch.object(Path, "replace", side_effect=OSError("模拟替换失败")):
            ok, reason = prefstore.save_preferences(self.prefs, {"model": "/B"})
        self.assertFalse(ok)
        self.assertIn("模拟替换失败", reason)
        self.assertEqual(before, self.prefs.read_bytes())
        self.assertEqual(list(self.root.glob("*.tmp")), [])

        with patch("builtins.open", side_effect=OSError("磁盘写满")):
            ok, reason = prefstore.save_preferences(self.prefs, {"model": "/C"})
        self.assertFalse(ok)
        self.assertIn("磁盘写满", reason)
        self.assertEqual(before, self.prefs.read_bytes())
        self.assertEqual(list(self.root.glob("*.tmp")), [])

    def test_known_good_roundtrip_and_error_states(self):
        self.assertEqual(prefstore.load_known_good(self.kg), (None, "missing"))
        ok, error = prefstore.save_known_good(
            self.kg, {"model": "/A"}, basis_kind="simulated",
            basis_text="测试模拟依据")
        self.assertTrue(ok, error)
        snapshot, state = prefstore.load_known_good(self.kg)
        self.assertEqual(state, "")
        self.assertEqual(snapshot["config"], {"model": "/A", "special_base": "",
                                              "special_adapter": ""})
        self.assertEqual(snapshot["basis"]["kind"], "simulated")
        self.assertIn("测试模拟依据", snapshot["basis"]["text"])
        self.assertEqual(list(self.root.glob("*.tmp")), [])

        self.kg.write_text("[", encoding="utf-8")
        self.assertEqual(prefstore.load_known_good(self.kg), (None, "unreadable"))
        self.kg.write_text(json.dumps({"config": {}, "basis": {}}), encoding="utf-8")
        self.assertEqual(prefstore.load_known_good(self.kg), (None, "invalid"))

    def test_mark_requires_basis_text(self):
        ok, error = prefstore.save_known_good(self.kg, {"model": "/A"}, basis_text="")
        self.assertFalse(ok)
        self.assertIn("依据", error)
        self.assertFalse(self.kg.exists())


if __name__ == "__main__":
    unittest.main()
