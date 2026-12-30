"""ShareGuard 本地服务：标准库 http.server（无第三方依赖，仅监听 127.0.0.1）。

安全基线（面向本地隐私工具）：
- 只绑定 127.0.0.1，不对外网暴露；
- 校验 Host（防 DNS rebinding）、Origin（防跨站 POST）、Content-Type（只收 application/json）；
- 响应带 CSP / nosniff / frame 防护等安全头；
- 请求体、文本长度、findings 数量均有上限；所有异常转为 JSON 错误，不让连接裸断。
"""
from __future__ import annotations

import base64
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .agent import run_review
from .detectors import Finding
from .docx_reader import extract_docx_text
from .redact import VALID_DECISIONS, VALID_SEVERITIES, apply_decisions

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"
MAX_BODY = 4 * 1024 * 1024        # 4MB 请求体上限
MAX_TEXT = 500_000                # 单次体检 / 脱敏的文本长度上限（字符）
MAX_FINDINGS = 20_000             # 单次脱敏提交的命中项上限
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def _clean_str(value, default: str = "", limit: int = 200) -> str:
    if not isinstance(value, str):
        return default
    value = value.strip()
    if not value:
        return default
    return value[:limit]


class Handler(BaseHTTPRequestHandler):
    server_version = "ShareGuard/0.1"
    sys_version = ""
    timeout = 30  # 单连接读超时，避免慢连接长期占用线程

    # ---------- helpers ----------
    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CSP)

    def _send_json(self, obj, code: int = 200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self) -> bool:
        """只接受本机 Host 头（防 DNS rebinding 把外部域名解析到 127.0.0.1）。"""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return False
        hostname = urlparse("//" + host).hostname or ""
        return hostname in ALLOWED_HOSTS

    def _origin_ok(self) -> bool:
        """若带 Origin 头，必须与当前 Host 同源（防任意网页跨站向本机服务发 POST）。"""
        origin = self.headers.get("Origin")
        if not origin:
            return True
        o = urlparse(origin)
        if o.scheme != "http":
            return False
        return (o.netloc or "").lower() == (self.headers.get("Host") or "").strip().lower()

    def _read_json(self):
        """返回 (body_dict, None) 或 (None, (code, message))。"""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype and ctype != "application/json":
            return None, (415, "Content-Type 必须为 application/json")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None, (400, "Content-Length 非法")
        if n <= 0:
            return None, (400, "请求体为空")
        if n > MAX_BODY:
            return None, (413, f"请求体过大（上限 {MAX_BODY // (1024 * 1024)}MB）")
        raw = self.rfile.read(n)
        try:
            body = json.loads(raw.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            return None, (400, "请求体不是合法 JSON")
        if not isinstance(body, dict):
            return None, (400, "请求体须为 JSON 对象")
        return body, None

    def log_message(self, fmt, *args):  # 静默常规访问日志，避免噪声
        pass

    # ---------- routes ----------
    def do_GET(self):  # noqa: N802
        try:
            if not self._host_ok():
                self._send_json({"error": "Host 不被允许（仅限本机访问）"}, 403)
                return
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                f = WEB_DIR / "index.html"
                if not f.exists():
                    self._send_json({"error": "web/index.html 缺失"}, 500)
                    return
                data = f.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self._security_headers()
                self.end_headers()
                self.wfile.write(data)
                return
            if path == "/api/health":
                self._send_json({"ok": True, "app": "ShareGuard", "version": "0.1"})
                return
            self._send_json({"error": "not found"}, 404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # noqa: BLE001
            self._safe_500()

    def do_POST(self):  # noqa: N802
        try:
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # noqa: BLE001
            self._safe_500()

    def _safe_500(self):
        try:
            self._send_json({"error": "服务内部错误"}, 500)
        except Exception:  # noqa: BLE001
            pass

    def _handle_post(self):
        if not self._host_ok():
            self._send_json({"error": "Host 不被允许（仅限本机访问）"}, 403)
            return
        if not self._origin_ok():
            self._send_json({"error": "跨站请求被拒绝（Origin 与当前站点不一致）"}, 403)
            return
        path = urlparse(self.path).path
        if path not in ("/api/review", "/api/redact", "/api/extract"):
            self._send_json({"error": "not found"}, 404)
            return
        body, err = self._read_json()
        if err is not None:
            self._send_json({"error": err[1]}, err[0])
            return

        if path == "/api/extract":
            b64 = body.get("data_base64")
            if not isinstance(b64, str) or not b64:
                self._send_json({"error": "缺少 data_base64"}, 400)
                return
            try:
                raw = base64.b64decode(b64, validate=True)
            except Exception:  # noqa: BLE001
                self._send_json({"error": "data_base64 不是合法 Base64"}, 400)
                return
            if len(raw) > 3 * 1024 * 1024:
                self._send_json({"error": "docx 文件过大（上限 3MB）"}, 413)
                return
            try:
                text = extract_docx_text(raw)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
                return
            if len(text) > MAX_TEXT:
                self._send_json({"error": f"文档过长（{len(text)} 字符，上限 {MAX_TEXT} 字符），请分段体检"}, 413)
                return
            self._send_json({"text": text, "chars": len(text)})
            return

        if path == "/api/review":
            text = body.get("text")
            if not isinstance(text, str):
                self._send_json({"error": "text 必须为字符串"}, 400)
                return
            if len(text) > MAX_TEXT:
                self._send_json({"error": f"文档过长（{len(text)} 字符，上限 {MAX_TEXT} 字符），请分段体检"}, 413)
                return
            terms = body.get("custom_terms") or []
            if isinstance(terms, str):
                terms = [t.strip() for t in terms.replace("，", "\n").replace(",", "\n").splitlines()]
            if not isinstance(terms, list):
                terms = []
            terms = [t for t in terms if isinstance(t, str) and t.strip()][:50]
            res = run_review(text, custom_terms=terms,
                             doc_name=_clean_str(body.get("doc_name"), "未命名文档"),
                             use_llm=bool(body.get("use_llm")))
            self._send_json(res)
            return

        if path == "/api/redact":
            text = body.get("text")
            if not isinstance(text, str):
                self._send_json({"error": "text 必须为字符串"}, 400)
                return
            if len(text) > MAX_TEXT:
                self._send_json({"error": f"文档过长（{len(text)} 字符，上限 {MAX_TEXT} 字符），请分段处理"}, 413)
                return
            fdicts = body.get("findings") or []
            if not isinstance(fdicts, list):
                self._send_json({"error": "findings 必须为数组"}, 400)
                return
            if len(fdicts) > MAX_FINDINGS:
                self._send_json({"error": f"findings 数量过多（上限 {MAX_FINDINGS}）"}, 413)
                return
            decisions = body.get("decisions") or {}
            if not isinstance(decisions, dict):
                decisions = {}
            findings = []
            skipped = 0
            for d in fdicts:
                if not isinstance(d, dict):
                    skipped += 1
                    continue
                try:
                    f = Finding(**d)
                    # 防篡改：只接受与原文完全对得上的区间
                    ok = (isinstance(f.start, int) and isinstance(f.end, int)
                          and 0 <= f.start < f.end <= len(text) and text[f.start:f.end] == f.text)
                except (TypeError, ValueError):
                    ok = False
                if not ok:
                    skipped += 1
                    continue
                # 规整客户端传入的展示字段，避免构造内容污染审计报告
                f.id = str(f.id)[:40]
                f.type = str(f.type)[:40]
                f.label = str(f.label)[:80]
                f.basis = str(f.basis)[:200]
                f.note = str(f.note)[:200]
                f.severity = f.severity if f.severity in VALID_SEVERITIES else "medium"
                f.advice = f.advice if (f.advice in VALID_DECISIONS or f.advice == "review") else "token"
                findings.append(f)
            res = apply_decisions(text, findings, decisions,
                                  doc_name=_clean_str(body.get("doc_name"), "未命名文档"),
                                  meta={"purpose": _clean_str(body.get("purpose"), "对外分享前体检")})
            res["stats"]["skipped"] = skipped
            self._send_json(res)
            return


def main(argv=None):
    argv = argv or sys.argv[1:]
    port = int(argv[0]) if argv else int(os.environ.get("SHAREGUARD_PORT", "8090"))
    host = "127.0.0.1"
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"ShareGuard 运行于 http://{host}:{port}  (Ctrl+C 退出)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
