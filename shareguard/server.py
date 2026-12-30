"""ShareGuard 本地服务：标准库 http.server（无第三方依赖，仅监听 127.0.0.1）。"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .agent import run_review
from .detectors import Finding
from .redact import apply_decisions

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"
MAX_BODY = 4 * 1024 * 1024  # 4MB


class Handler(BaseHTTPRequestHandler):
    server_version = "ShareGuard/0.1"

    # ---------- helpers ----------
    def _send_json(self, obj, code: int = 200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > MAX_BODY:
            return None
        raw = self.rfile.read(n)
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            return None

    def log_message(self, fmt, *args):  # 静默常规访问日志，避免噪声
        pass

    # ---------- routes ----------
    def do_GET(self):  # noqa: N802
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
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/api/health":
            self._send_json({"ok": True, "app": "ShareGuard", "version": "0.1"})
            return
        self._send_json({"error": "not found"}, 404)

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        body = self._read_json()
        if body is None:
            self._send_json({"error": "请求体为空或不是合法 JSON"}, 400)
            return

        if path == "/api/review":
            text = body.get("text") or ""
            if not isinstance(text, str):
                self._send_json({"error": "text 必须为字符串"}, 400)
                return
            terms = body.get("custom_terms") or []
            if isinstance(terms, str):
                terms = [t.strip() for t in terms.replace("，", "\n").replace(",", "\n").splitlines()]
            terms = [t for t in terms if isinstance(t, str) and t.strip()][:50]
            res = run_review(text, custom_terms=terms, doc_name=body.get("doc_name") or "未命名文档",
                             use_llm=bool(body.get("use_llm")))
            self._send_json(res)
            return

        if path == "/api/redact":
            text = body.get("text") or ""
            fdicts = body.get("findings") or []
            decisions = body.get("decisions") or {}
            if not isinstance(decisions, dict):
                decisions = {}
            findings = []
            for d in fdicts:
                try:
                    f = Finding(**d)
                except TypeError:
                    continue
                # 防篡改：只接受与原文完全对得上的区间
                if 0 <= f.start < f.end <= len(text) and text[f.start:f.end] == f.text:
                    findings.append(f)
            res = apply_decisions(text, findings, decisions, doc_name=body.get("doc_name") or "未命名文档",
                                  meta={"purpose": body.get("purpose") or "对外分享前体检"})
            self._send_json(res)
            return

        self._send_json({"error": "not found"}, 404)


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
