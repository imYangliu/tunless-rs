#!/usr/bin/env python3
"""Minimal loopback browser double for the isolated CAS test."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit


class FastHTTPServer(HTTPServer):
    def server_bind(self):
        # Avoid slow reverse-DNS getfqdn() lookups on loopback in CI runners.
        super(HTTPServer, self).server_bind()
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]


class Browser(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.protocol_version = "HTTP/1.1"
        if self.path == '/json/list':
            ws = f'ws://127.0.0.1:{self.server.server_port}/devtools/page/1'
            data = json.dumps([dict(type="page", url="about:blank", webSocketDebuggerUrl=ws)]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True
            return
        assert self.path == '/devtools/page/1'
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()

        def message():
            head = self.rfile.read(2)
            assert head[0] == 129 and head[1] & 128
            length = head[1] & 127
            if length == 126:
                length = int.from_bytes(self.rfile.read(2), 'big')
            mask = self.rfile.read(4)
            return json.loads(bytes(v ^ mask[i % 4] for i, v in enumerate(self.rfile.read(length))))

        assert message()['method'] == 'Fetch.enable'
        url = urlsplit(message()['params']['url'])
        assert url.hostname == '127.0.0.1' and url.path == '/passport/v1/public/casLogin'
        target = f'https://{url.netloc}/passport/v1/auth/cas?sfDomain=sso&ticket=fixture'
        data = json.dumps(dict(method="Fetch.requestPaused", params=dict(requestId="i", request=dict(url=target)))).encode()
        self.wfile.write(bytes([129, 126]) + len(data).to_bytes(2, "big") + data)
        self.wfile.flush()
        self.close_connection = True


if __name__ == "__main__":
    path = next(Path(s.split("=", 1)[1]) for s in sys.argv if s.startswith("--user-data-dir="))
    with FastHTTPServer(("127.0.0.1", 0), Browser) as server:
        (path / "DevToolsActivePort").write_text(str(server.server_port) + "\n")
        server.serve_forever()
