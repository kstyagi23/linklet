"""Serve the built Console and proxy its API to the fixed local control plane."""

from __future__ import annotations

import argparse
import ipaddress
import mimetypes
import signal
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 8 * 1024 * 1024
HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, handler):
        self.capacity = threading.BoundedSemaphore(32)
        self.tls_context = None
        super().__init__(address, handler)

    def process_request(self, request, address):
        if not self.capacity.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.capacity.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(10)
            if self.tls_context is not None:
                request = self.tls_context.wrap_socket(request, server_side=True)
            super().process_request_thread(request, address)
        except (OSError, ssl.SSLError):
            request.close()
        finally:
            self.capacity.release()


def handler_type(root: Path, backend: str, context: ssl.SSLContext | None):
    """Each process has one immutable document root and proxy origin."""
    parsed = urlsplit(backend)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Backend must be a configured HTTP(S) origin without credentials"
        )
    if (
        parsed.scheme == "http"
        and not ipaddress.ip_address(parsed.hostname).is_loopback
    ):
        raise ValueError("Plaintext backend proxying is restricted to loopback")
    root = root.resolve(strict=True)
    if not (root / "index.html").is_file():
        raise ValueError("Build Linklet Console before serving it")
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "LinkletConsole"
        sys_version = ""

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, _format, *args):
            # Query strings can contain verification tokens; never log request data.
            return

        def respond(
            self,
            status,
            content: bytes,
            mime="application/json",
            *,
            headers=None,
            close=False,
        ):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if close:
                self.close_connection = True
                self.send_header("Connection", "close")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(content)

        def route(self):
            path = urlsplit(self.path).path
            proxy = path.startswith("/api/v1/") or path in {
                "/api/v1",
                "/openapi.json",
                "/livez",
                "/readyz",
                "/docs",
                "/docs/oauth2-redirect",
            }
            if proxy:
                self.proxy()
            elif self.command in {"GET", "HEAD"}:
                self.static(path)
            else:
                self.respond(
                    405, b'{"error":{"code":"method_not_allowed"}}', close=True
                )

        def proxy(self):
            if self.headers.get("Transfer-Encoding"):
                self.respond(
                    411, b'{"error":{"code":"content_length_required"}}', close=True
                )
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.respond(
                    400, b'{"error":{"code":"invalid_content_length"}}', close=True
                )
                return
            if not 0 <= length <= MAX_REQUEST:
                self.respond(413, b'{"error":{"code":"request_too_large"}}', close=True)
                return
            try:
                content = self.rfile.read(length) if length else None
                if length and len(content) != length:
                    self.respond(
                        400, b'{"error":{"code":"incomplete_request"}}', close=True
                    )
                    return
                connection_headers = {
                    part.strip().lower()
                    for part in self.headers.get("Connection", "").split(",")
                }
                excluded = (
                    HOP_HEADERS
                    | connection_headers
                    | {"host", "content-length", "forwarded"}
                )
                headers = {
                    name: value
                    for name, value in self.headers.items()
                    if name.lower() not in excluded
                    and not name.lower().startswith("x-forwarded-")
                }
                request = Request(
                    backend.rstrip("/") + self.path,
                    data=content,
                    method=self.command,
                    headers=headers,
                )
                try:
                    response = opener.open(request, timeout=10)
                except HTTPError as error:
                    response = error
                with response:
                    payload = response.read(MAX_RESPONSE + 1)
                    if len(payload) > MAX_RESPONSE:
                        self.respond(
                            502,
                            b'{"error":{"code":"upstream_response_too_large"}}',
                            close=True,
                        )
                        return
                    excluded = HOP_HEADERS | {
                        "content-length",
                        "content-type",
                        "server",
                        "date",
                        "x-content-type-options",
                    }
                    forwarded = {
                        name: value
                        for name, value in response.headers.items()
                        if name.lower() not in excluded
                    }
                    self.respond(
                        response.status,
                        payload,
                        response.headers.get("Content-Type", "application/json"),
                        headers=forwarded,
                    )
            except (OSError, URLError, TimeoutError):
                self.respond(
                    502, b'{"error":{"code":"control_plane_unavailable"}}', close=True
                )

        def static(self, encoded: str):
            path = unquote(encoded)
            if (
                "\\" in path
                or "\x00" in path
                or any(part.startswith(".") for part in path.split("/"))
            ):
                self.respond(404, b'{"error":{"code":"not_found"}}')
                return
            target = (root / path.lstrip("/")).resolve()
            if not target.is_relative_to(root):
                self.respond(404, b'{"error":{"code":"not_found"}}')
                return
            if not target.is_file():
                if Path(path).suffix:
                    self.respond(404, b'{"error":{"code":"not_found"}}')
                    return
                target = root / "index.html"
            try:
                payload = target.read_bytes()
            except OSError:
                self.respond(404, b'{"error":{"code":"not_found"}}')
                return
            mime = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            if target.suffix in {".js", ".mjs"}:
                mime = "application/javascript"
            headers = {
                "Cache-Control": "no-store"
                if target.name == "index.html"
                else "public, max-age=3600"
            }
            if target.name == "index.html":
                headers["Content-Security-Policy"] = (
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
                )
            self.respond(200, payload, mime, headers=headers)

        do_GET = route
        do_HEAD = route
        do_POST = route
        do_PATCH = route
        do_DELETE = route
        do_OPTIONS = route

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5173)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--backend", required=True)
    parser.add_argument("--backend-ca", type=Path)
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    args = parser.parse_args()
    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("Both dashboard TLS certificate and key are required")
    if not 1 <= args.port <= 65535:
        parser.error("Dashboard port must be in 1-65535")
    if not args.tls_cert and not ipaddress.ip_address(args.host).is_loopback:
        parser.error("Non-loopback dashboard binding requires TLS")
    import socket

    if ":" in args.host:
        DashboardServer.address_family = socket.AF_INET6
    context = (
        ssl.create_default_context(cafile=str(args.backend_ca))
        if args.backend_ca
        else None
    )
    handler = handler_type(args.root, args.backend, context)
    server = DashboardServer((args.host, args.port), handler)
    if args.tls_cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(str(args.tls_cert), str(args.tls_key))
        server.tls_context = tls
    stopped = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    server.timeout = 0.5
    try:
        while not stopped.is_set():
            server.handle_request()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
