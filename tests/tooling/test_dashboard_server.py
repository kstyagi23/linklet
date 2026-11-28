"""Static/proxy dashboard boundary tests using isolated loopback HTTP servers."""

import importlib.util
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from linklet_control.crypto import initialize_secrets

ROOT = Path(__file__).resolve().parents[2]


def module():
    spec = importlib.util.spec_from_file_location(
        "linklet_dashboard_server_tests", ROOT / "scripts/dashboard_server.py"
    )
    assert spec and spec.loader
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


@pytest.fixture
def dashboard(tmp_path):
    server_module = module()
    (tmp_path / "index.html").write_text("<h1>Linklet</h1>", encoding="utf-8")
    (tmp_path / "asset.js").write_text("console.log('Linklet')", encoding="utf-8")
    observed = []

    class Api(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            observed.append(
                (
                    self.path,
                    self.headers.get("Authorization"),
                    body,
                    self.headers.get("X-Forwarded-Client-Cert"),
                )
            )
            payload = json.dumps({"status": "ok"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    proxy = server_module.DashboardServer(
        ("127.0.0.1", 0),
        server_module.handler_type(
            tmp_path, f"http://127.0.0.1:{upstream.server_port}", None
        ),
    )
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True)
        for server in (upstream, proxy)
    ]
    for thread in threads:
        thread.start()
    try:
        yield f"http://127.0.0.1:{proxy.server_port}", observed
    finally:
        for server in (proxy, upstream):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=3)


def test_static_spa_and_javascript_content_types(dashboard):
    base, _ = dashboard
    with urlopen(base + "/nested-page", timeout=3) as response:
        assert response.read() == b"<h1>Linklet</h1>"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    with urlopen(base + "/asset.js", timeout=3) as response:
        assert response.headers["Content-Type"] == "application/javascript"


@pytest.mark.parametrize(
    "path", ["/.env", "/%2e%2e/secret", "/%5csecret", "/missing.js"]
)
def test_static_paths_do_not_escape_or_expose_dotfiles(dashboard, path):
    base, _ = dashboard
    with pytest.raises(HTTPError) as error:
        urlopen(base + path, timeout=3)
    assert error.value.code == 404


def test_api_proxy_is_fixed_origin_and_strips_forwarded_identity(dashboard):
    base, observed = dashboard
    request = Request(
        base + "/api/v1/auth/login",
        data=b'{"email":"test@example.com"}',
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer synthetic-test",
            "X-Forwarded-Client-Cert": "untrusted",
            "Connection": "close",
        },
    )
    with urlopen(request, timeout=3) as response:
        assert json.loads(response.read())["status"] == "ok"
    assert observed == [
        (
            "/api/v1/auth/login",
            "Bearer synthetic-test",
            b'{"email":"test@example.com"}',
            None,
        )
    ]


def test_api_proxy_rejects_oversized_body_before_upstream(dashboard):
    base, observed = dashboard
    request = Request(base + "/api/v1/auth/login", data=b"x" * 65537)
    with pytest.raises(HTTPError) as error:
        urlopen(request, timeout=3)
    assert error.value.code == 413
    assert not observed


def test_proxy_rejects_arbitrary_insecure_upstream(tmp_path):
    (tmp_path / "index.html").write_text("Linklet", encoding="utf-8")
    with pytest.raises(ValueError):
        module().handler_type(tmp_path, "http://untrusted.example.com", None)


def test_stalled_tls_handshake_does_not_block_other_dashboard_clients(tmp_path):
    root = tmp_path / "web"
    root.mkdir()
    (root / "index.html").write_text("Linklet TLS", encoding="utf-8")
    secrets = tmp_path / "keys"
    initialize_secrets(secrets)
    server_module = module()
    server = server_module.DashboardServer(
        ("127.0.0.1", 0), server_module.handler_type(root, "http://127.0.0.1:1", None)
    )
    server.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.tls_context.load_cert_chain(
        secrets / "listener.pem", secrets / "listener-key.pem"
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=2):
            context = ssl.create_default_context(cafile=str(secrets / "ca.pem"))
            with urlopen(
                f"https://127.0.0.1:{server.server_port}/", context=context, timeout=2
            ) as response:
                assert response.read() == b"Linklet TLS"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
