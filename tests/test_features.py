# -*- coding: utf-8 -*-
"""新能力回归：扩展规则（护照/车牌/统一社会信用代码）、.docx 解析、/api/extract。"""
import base64
import http.client
import io
import json
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from http.server import ThreadingHTTPServer  # noqa: E402

from shareguard import cli, server  # noqa: E402
from shareguard.detectors import _USCC_CHARS, _USCC_W, scan_text, valid_uscc  # noqa: E402
from shareguard.docx_reader import extract_docx_text  # noqa: E402
from shareguard.redact import apply_decisions, mask_value  # noqa: E402


def _make_uscc(prefix17: str) -> str:
    total = sum(_USCC_CHARS.index(c) * w for c, w in zip(prefix17, _USCC_W))
    return prefix17 + _USCC_CHARS[(31 - total % 31) % 31]


def _make_docx(paragraphs, extra_bad=False) -> bytes:
    body = "".join(
        "<w:p><w:r><w:t xml:space=\"preserve\">" + p.replace("&", "&amp;").replace("<", "&lt;") +
        "</w:t></w:r></w:p>" for p in paragraphs
    )
    xml = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           '<w:body>' + body + '</w:body></w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        if not extra_bad:
            z.writestr("word/document.xml", xml)
        else:
            z.writestr("word/other.xml", xml)
    return buf.getvalue()


class TestNewRules(unittest.TestCase):
    def test_uscc(self):
        u = _make_uscc("91110108551385082")
        self.assertTrue(valid_uscc(u))
        self.assertFalse(valid_uscc(u[:-1] + ("0" if u[-1] != "0" else "1")))
        fs = scan_text("主体信用代码 " + u + " 已核实")
        self.assertEqual([f.type for f in fs], ["uscc"])
        self.assertNotIn(u[4:-2], apply_decisions("主体信用代码 " + u, fs, {})["sanitized"])

    def test_invalid_uscc_ignored(self):
        self.assertEqual(scan_text("编号 911101085513850820 请核对"), [])

    def test_passport(self):
        fs = scan_text("护照 E12345678，旧版 G87654321。")
        self.assertEqual([f.type for f in fs], ["passport", "passport"])
        out = apply_decisions("护照 E12345678", fs, {})
        self.assertNotIn("E12345678", out["sanitized"])
        self.assertEqual(mask_value("E12345678", "passport"), "E1***78")

    def test_plate(self):
        fs = scan_text("车牌 京A12345、沪AD12345、粤B12345警 都登记了")
        self.assertEqual([f.type for f in fs], ["plate"] * 3)
        self.assertEqual(fs[2].text, "粤B12345警")
        self.assertEqual(mask_value("京A12345", "plate"), "京A***5")

    def test_no_false_positive_on_plain_text(self):
        text = "2026 年 12 月 30 日 E 轮评审结束，方案待定，A 组跟进。"
        self.assertEqual(scan_text(text), [])


class TestDocx(unittest.TestCase):
    def test_extract_paragraphs(self):
        data = _make_docx(["第一段：手机 13800138000", "第二段 <&> 特殊字符"])
        text = extract_docx_text(data)
        self.assertIn("13800138000", text)
        self.assertIn("第二段 <&> 特殊字符", text)
        self.assertEqual(len(text.splitlines()), 2)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            extract_docx_text(b"not a zip")
        with self.assertRaises(ValueError):
            extract_docx_text(_make_docx(["x"], extra_bad=True))

    def test_cli_checks_docx(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "周报.docx"
            p.write_bytes(_make_docx(["联系人 13800138000", "内网 192.168.1.8"]))
            rc = cli.main(["check", str(p), "--out-dir", td])
            self.assertEqual(rc, 2)
            san = (Path(td) / "周报.sanitized.md").read_text(encoding="utf-8")
            self.assertNotIn("13800138000", san)
            self.assertNotIn("192.168.1.8", san)


class TestExtractEndpoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def post(self, obj):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", "/api/extract", body=json.dumps(obj).encode("utf-8"),
                     headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        raw = r.read()
        conn.close()
        return r.status, json.loads(raw)

    def test_extract_ok(self):
        data = _make_docx(["手机 13800138000"])
        code, res = self.post({"data_base64": base64.b64encode(data).decode()})
        self.assertEqual(code, 200)
        self.assertIn("13800138000", res["text"])

    def test_extract_bad_inputs(self):
        code, res = self.post({"data_base64": "!!!notbase64!!!"})
        self.assertEqual(code, 400)
        self.assertIn("error", res)
        code2, res2 = self.post({"data_base64": base64.b64encode(b"hello").decode()})
        self.assertEqual(code2, 400)
        self.assertIn("docx", res2["error"])
        code3, res3 = self.post({})
        self.assertEqual(code3, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
