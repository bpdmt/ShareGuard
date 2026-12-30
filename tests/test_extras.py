# -*- coding: utf-8 -*-
"""CLI / Future AGI 适配层 单元测试。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from shareguard import cli, fi_adapter  # noqa: E402


class TestFiAdapter(unittest.TestCase):
    def test_fixture_eval_perfect(self):
        rep = fi_adapter.evaluate_fixtures()
        self.assertEqual(rep["cases"], len(fi_adapter.FIXTURES))
        self.assertEqual(rep["fp"], 0)
        self.assertEqual(rep["fn"], 0)
        self.assertEqual(rep["precision"], 1.0)
        self.assertEqual(rep["recall"], 1.0)
        self.assertEqual(rep["redaction_leaks"], 0)

    def test_eval_rows(self):
        rows = fi_adapter.build_eval_rows()
        self.assertEqual(len(rows), len(fi_adapter.FIXTURES))
        first = json.loads(rows[0]["output"])
        self.assertIn("cn_id", first["finding_types"])

    def test_guard_export(self):
        self.assertFalse(fi_adapter.guard_export({"F01": "token"}, confirmed=False)["allowed"])
        self.assertTrue(fi_adapter.guard_export({"F01": "token"}, confirmed=True)["allowed"])
        self.assertEqual(fi_adapter.guard_export({"F01": "keep"}, True)["reason"], "human_kept_some")
        self.assertEqual(fi_adapter.guard_export({}, True)["reason"], "no_findings")

    def test_cloud_degrades_without_keys(self):
        old = {k: __import__("os").environ.pop(k, None) for k in ("FI_API_KEY", "FI_SECRET_KEY")}
        try:
            r = fi_adapter.run_futureagi_evaluate()
            self.assertFalse(r["ok"])
            self.assertIn("note", r)
        finally:
            for k, v in old.items():
                if v is not None:
                    __import__("os").environ[k] = v


class TestCli(unittest.TestCase):
    def test_check_writes_outputs_and_exit_code(self):
        draft = ROOT / "examples" / "draft.md"
        with tempfile.TemporaryDirectory() as td:
            rc = cli.main(["check", str(draft), "--terms", "天枢计划,星海科技", "--out-dir", td])
            self.assertEqual(rc, 2)  # 含高风险 -> 退出码 2
            san = (Path(td) / "draft.sanitized.md").read_text(encoding="utf-8")
            rep = (Path(td) / "draft.report.md").read_text(encoding="utf-8")
            fj = json.loads((Path(td) / "draft.findings.json").read_text(encoding="utf-8"))
            self.assertNotIn("13800138000", san)
            self.assertNotIn("11010519900307451X", san)
            self.assertIn("ShareGuard 分享前隐私体检报告", rep)
            self.assertGreaterEqual(len(fj["findings"]), 9)

    def test_keep_flag(self):
        draft = ROOT / "examples" / "draft.md"
        with tempfile.TemporaryDirectory() as td:
            rc = cli.main(["check", str(draft), "--keep", "F01", "--out-dir", td])
            self.assertEqual(rc, 2)
            san = (Path(td) / "draft.sanitized.md").read_text(encoding="utf-8")
            self.assertIn("13800138000", san)  # F01 手机号被人工保留
            rep = (Path(td) / "draft.report.md").read_text(encoding="utf-8")
            self.assertIn("人工保留", rep)


if __name__ == "__main__":
    unittest.main(verbosity=2)
