# -*- coding: utf-8 -*-
"""安全与健壮性回归测试：本地服务基线、规则顺序、性能、报告注入防护。"""
import http.client
import json
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from http.server import ThreadingHTTPServer  # noqa: E402

from shareguard import server  # noqa: E402
from shareguard.detectors import scan_text  # noqa: E402
from shareguard.redact import apply_decisions  # noqa: E402


class _ServerFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse()
        raw = r.read()
        conn.close()
        return r.status, dict(r.getheaders()), raw


class TestServerHardening(_ServerFixture):
    def test_index_has_security_headers(self):
        code, hdrs, raw = self.req("GET", "/")
        self.assertEqual(code, 200)
        low = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(low.get("x-content-type-options"), "nosniff")
        self.assertIn("default-src 'self'", low.get("content-security-policy", ""))
        self.assertEqual(low.get("x-frame-options"), "DENY")
        self.assertIn("ShareGuard".encode("utf-8"), raw)

    def test_bad_host_rejected(self):
        code, _, raw = self.req("GET", "/api/health", headers={"Host": "evil.example.com"})
        self.assertEqual(code, 403)
        self.assertIn("error", json.loads(raw))

    def test_cross_origin_post_rejected(self):
        code, _, raw = self.req("POST", "/api/review", {"text": "13800138000"},
                                headers={"Origin": "http://evil.example.com"})
        self.assertEqual(code, 403)
        self.assertIn("error", json.loads(raw))

    def test_same_origin_post_allowed(self):
        code, _, raw = self.req("POST", "/api/review", {"text": "13800138000"},
                                headers={"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["risk"]["high"], 1)

    def test_non_json_content_type_rejected(self):
        code, _, raw = self.req("POST", "/api/review", {"text": "13800138000"},
                                headers={"Content-Type": "text/plain"})
        self.assertEqual(code, 415)
        self.assertIn("error", json.loads(raw))

    def test_non_object_body_returns_400_not_disconnect(self):
        code, _, raw = self.req("POST", "/api/review", b"[]")
        self.assertEqual(code, 400)
        self.assertIn("error", json.loads(raw))
        code2, _, raw2 = self.req("POST", "/api/review", b"{bad")
        self.assertEqual(code2, 400)
        self.assertIn("error", json.loads(raw2))

    def test_missing_text_field_400(self):
        code, _, raw = self.req("POST", "/api/review", {"text": 123})
        self.assertEqual(code, 400)
        code2, _, raw2 = self.req("POST", "/api/redact", {"findings": []})
        self.assertEqual(code2, 400)

    def test_oversized_text_rejected(self):
        code, _, raw = self.req("POST", "/api/review", {"text": "a" * (server.MAX_TEXT + 1)})
        self.assertEqual(code, 413)
        self.assertIn("过长", json.loads(raw)["error"])

    def test_redact_reports_skipped_findings(self):
        text = "手机 13800138000"
        fs = [f.to_dict() for f in scan_text(text)]
        # 客户端把正文改了但沿用旧 findings：应跳过并计数
        code, _, raw = self.req("POST", "/api/redact", {
            "text": "手机 13900139000", "findings": fs, "decisions": {"F01": "token"}})
        self.assertEqual(code, 200)
        data = json.loads(raw)
        self.assertEqual(data["stats"]["skipped"], 1)
        self.assertEqual(data["stats"]["findings"], 0)
        self.assertIn("13900139000", data["sanitized"])

    def test_redact_against_text_works(self):
        text = "手机 13800138000，邮箱 a@b.com"
        fs = [f.to_dict() for f in scan_text(text)]
        decisions = {f["id"]: ("token" if f["type"] == "phone" else "mask") for f in fs}
        code, _, raw = self.req("POST", "/api/redact", {
            "text": text, "findings": fs, "decisions": decisions, "doc_name": "x.md"})
        self.assertEqual(code, 200)
        data = json.loads(raw)
        self.assertEqual(data["stats"]["skipped"], 0)
        self.assertNotIn("13800138000", data["sanitized"])
        self.assertNotIn("a@b.com", data["sanitized"])

    def test_report_injection_escaped(self):
        text = "手机 13800138000"
        fs = [f.to_dict() for f in scan_text(text)]
        fs[0]["label"] = "手机 | 号\n## 伪造章节"
        fs[0]["basis"] = "依据 | 注入\n---"
        fs[0]["severity"] = "critical"
        code, _, raw = self.req("POST", "/api/redact", {
            "text": text, "findings": fs, "decisions": {"F01": "token"}, "doc_name": "a|b\nc"})
        self.assertEqual(code, 200)
        rep = json.loads(raw)["report_md"]
        self.assertNotIn("\n## 伪造章节", rep)
        self.assertNotIn("\n---", rep)
        self.assertIn("\\|", rep)
        self.assertNotIn("critical", rep)  # 非法严重级回退为「中」


class TestRuleOrderAndPerf(unittest.TestCase):
    def test_password_with_phone_deleted_as_whole(self):
        text = "临时口令 password=13800138000，请勿外传"
        fs = scan_text(text)
        self.assertEqual([f.type for f in fs], ["access_code"])
        out = apply_decisions(text, fs, {}, doc_name="t.md")
        self.assertNotIn("138", out["sanitized"])
        self.assertNotIn("password", out["sanitized"])

    def test_api_key_still_detected_before_access_code(self):
        text = "api_key=sk-demo1234567890abcdefgh"
        fs = scan_text(text)
        self.assertEqual(len(fs), 1)
        self.assertIn(fs[0].type, ("api_key", "access_code"))

    def test_large_text_scan_is_fast(self):
        big = "本周进展正常，联系人 13800138000，其余无异常。其他内容占位文本 abcdefg \n" * 5000
        t0 = time.time()
        fs = scan_text(big)
        dt = time.time() - t0
        self.assertEqual(len(fs), 5000)
        self.assertLess(dt, 3.0, f"scan too slow: {dt:.2f}s")

    def test_clean_text_no_findings(self):
        self.assertEqual(scan_text("本周完成 3 项需求评审，代码已合并。"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
