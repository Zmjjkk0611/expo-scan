#!/usr/bin/env python3
"""演示用的“裸奔 Jupyter”服务：只监听本机，故意缺少安全头。

    python examples/demo_server.py &
    python -m expo_scan 127.0.0.1:8888 --no-docker
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "Jupyter/1.0"

    def do_GET(self) -> None:  # noqa: N802
        body = b"<html><head><title>Jupyter Notebook</title></head><body>demo</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # 静音
        pass


if __name__ == "__main__":
    print("demo server: http://127.0.0.1:8888")
    HTTPServer(("127.0.0.1", 8888), Handler).serve_forever()
