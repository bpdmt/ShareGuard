# -*- coding: utf-8 -*-
"""ShareGuard 规则引擎与脱敏执行器单元测试（仅标准库 unittest）。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shareguard.detectors import Finding, luhn_ok, risk_summary, scan_text, valid_cn_id  # noqa: E402
from shareguard.redact import apply_decisions, mask_value  # noqa: E402


class TestChecksums(unittest.TestCase):
    def test_cn_id_valid(self):
        self.assertTrue(valid_cn_id("11010519900307451X"))
        self.assertFalse(valid_cn_id("110105199003074512"))
        self.assertFalse(valid_cn_id("11010519900307451"))

    def test_luhn(self):
        self.assertTrue(luhn_ok("6222020200112233446"))
        self.assertFalse(luhn_ok("6222020200112233445"))
        self.assertFalse(luhn_ok("123"))


class TestScan(unittest.TestCase):
    def test_basic_types(self):
        text = ("联系人 13800138000 邮箱 a@b.com 身份证 11010519900307451X "
                "卡号 6222 0202 0011 2233 446 IP 192.168.1.20 "
                "口令 password=abc12345 key sk-demo1234567890abcdefgh")
        fs = scan_text(text)
        types = {f.type for f in fs}
        for t in ("phone", "email", "cn_id", "bank_card", "private_ip", "access_code", "api_key"):
            self.assertIn(t, types, f"missing {t}: {types}")

    def test_no_overlap(self):
        # 身份证号内部的 11 位数字不应再被当成手机号
        text = "身份证 11010519900307451X"
        fs = scan_text(text)
        self.assertEqual([f.type for f in fs], ["cn_id"])

    def test_invalid_id_downgraded(self):
        text = "编号 110105199003074512 请核对"
        fs = scan_text(text)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "low")
        self.assertEqual(fs[0].advice, "review")

    def test_bank_card_requires_luhn(self):
        self.assertEqual(scan_text("订单号 6222020200112233445"), [])
        fs = scan_text("卡号 6222020200112233446")
        self.assertEqual([f.type for f in fs], ["bank_card"])

    def test_custom_terms(self):
        fs = scan_text("关于天枢计划的说明", ["天枢计划", "x"])
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].type, "custom_term")

    def test_private_key_block(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        fs = scan_text(text)
        self.assertIn("private_key", [f.type for f in fs])

    def test_risk_summary(self):
        fs = scan_text("手机 13800138000")
        r = risk_summary(fs)
        self.assertEqual(r["level"], "high")
        self.assertEqual(r["total"], 1)
        self.assertEqual(risk_summary([])["level"], "safe")


class TestRedact(unittest.TestCase):
    TEXT = "手机 13800138000，邮箱 a@b.com，身份证 11010519900307451X。"

    def _findings(self):
        return scan_text(self.TEXT)

    def test_token_and_mask(self):
        fs = self._findings()
        dec = {fs[0].id: "token", fs[1].id: "mask", fs[2].id: "token"}
        out = apply_decisions(self.TEXT, fs, dec, doc_name="t.md")
        san = out["sanitized"]
        self.assertNotIn("13800138000", san)
        self.assertNotIn("a@b.com", san)
        self.assertNotIn("11010519900307451X", san)
        self.assertIn("〔手机号-01〕", san)
        self.assertIn("a***@b.com", san)
        self.assertIn("〔身份证号-01〕", san)
        self.assertEqual(out["stats"]["token"], 2)
        self.assertEqual(out["stats"]["mask"], 1)

    def test_keep_and_delete(self):
        fs = self._findings()
        dec = {f.id: "keep" for f in fs}
        out = apply_decisions(self.TEXT, fs, dec)
        self.assertEqual(out["sanitized"], self.TEXT)
        self.assertEqual(out["stats"]["keep"], len(fs))
        dec2 = {f.id: "delete" for f in fs}
        out2 = apply_decisions(self.TEXT, fs, dec2)
        self.assertNotIn("13800138000", out2["sanitized"])
        self.assertIn("人工保留", out["report_md"])
        self.assertEqual(out2["stats"]["keep"], 0)

    def test_report_does_not_leak_raw(self):
        fs = self._findings()
        out = apply_decisions(self.TEXT, fs, {}, doc_name="周报.md")
        rep = out["report_md"]
        self.assertIn("ShareGuard 分享前隐私体检报告", rep)
        self.assertIn("周报.md", rep)
        self.assertNotIn("13800138000", rep)
        self.assertNotIn("11010519900307451X", rep)
        self.assertIn("L1:C", rep)

    def test_mask_value_shapes(self):
        self.assertEqual(mask_value("13800138000", "phone"), "138****8000")
        self.assertTrue(mask_value("11010519900307451X", "cn_id").startswith("1101"))
        self.assertNotIn("@", mask_value("abcdef@x.com", "email").split("@")[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
