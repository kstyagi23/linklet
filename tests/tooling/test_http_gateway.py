"""HTTP upgrade and TLS passthrough use disposable loopback-only servers."""

import asyncio
import importlib.util
import ssl
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from linklet_control.browser_tls import ensure_browser_tls
from linklet_control.crypto import initialize_secrets
from linklet_control.settings import Settings

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def module():
    spec = importlib.util.spec_from_file_location(
        "linklet_http_gateway_tests", ROOT / "scripts/http_gateway.py"
    )
    assert spec and spec.loader
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


@asynccontextmanager
async def gateway(module, upstream_port=1):
    instance = module.HttpGateway(
        "127.0.0.1", upstream_port, "https://console.example.com:5173"
    )
    server = await asyncio.start_server(
        instance.handle, "127.0.0.1", 0, limit=module.MAX_HEADERS
    )
    try:
        yield instance, server.sockets[0].getsockname()[1]
    finally:
        server.close()
        await server.wait_closed()
        await instance.close()


async def request(module, port, data):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(data)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), timeout=3)
    finally:
        await module.close_writer(writer)


@pytest.mark.asyncio
async def test_http_redirect_preserves_target_but_never_trusts_host(module, capsys):
    async with gateway(module) as (_, port):
        result = await request(
            module,
            port,
            b"GET /api/v1/verify?token=PUBLIC_TEST_TOKEN HTTP/1.1\r\n"
            b"Host: attacker.example\r\n\r\n",
        )
    assert result.startswith(b"HTTP/1.1 308 Permanent Redirect\r\n")
    assert (
        b"Location: https://console.example.com:5173/api/v1/verify?token=PUBLIC_TEST_TOKEN\r\n"
        in result
    )
    assert b"Cache-Control: no-store\r\n" in result
    assert b"attacker.example" not in result
    assert capsys.readouterr() == ("", "")


@pytest.mark.asyncio
async def test_http_post_is_redirected_without_forwarding_credentials(module):
    observed = []

    async def upstream(reader, writer):
        observed.append(await reader.read())
        await module.close_writer(writer)

    server = await asyncio.start_server(upstream, "127.0.0.1", 0)
    try:
        async with gateway(module, server.sockets[0].getsockname()[1]) as (_, port):
            result = await request(
                module,
                port,
                b"POST /api/v1/auth/login HTTP/1.1\r\n"
                b"Host: console.example.com\r\nContent-Length: 20\r\n\r\n"
                b"PUBLIC_TEST_PASSWORD",
            )
        assert result.startswith(b"HTTP/1.1 308")
        assert b"PUBLIC_TEST_PASSWORD" not in result
        assert not observed
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_http_head_has_no_body(module):
    async with gateway(module) as (_, port):
        result = await request(module, port, b"HEAD / HTTP/1.0\r\n\r\n")
    assert result.startswith(b"HTTP/1.1 308")
    assert b"Content-Length: 0\r\n" in result
    assert result.endswith(b"\r\n\r\n")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "line",
    [
        b"GET http://attacker.example/ HTTP/1.1",
        b"CONNECT attacker.example:443 HTTP/1.1",
        b"GET / HTTP/9.9",
        b"GET /\x00secret HTTP/1.1",
    ],
)
async def test_invalid_http_requests_never_become_a_forward_proxy(module, line):
    async with gateway(module) as (_, port):
        result = await request(module, port, line + b"\r\n\r\n")
    assert result.startswith(b"HTTP/1.1 400")
    assert b"Location:" not in result


@pytest.mark.asyncio
async def test_oversized_http_headers_are_bounded(module):
    async with gateway(module) as (_, port):
        result = await request(
            module,
            port,
            b"GET / HTTP/1.1\r\nX-Large: " + b"x" * (module.MAX_HEADERS + 1),
        )
    assert result.startswith(b"HTTP/1.1 431")


@pytest.mark.parametrize(
    "origin",
    [
        "http://console.example.com",
        "https://user:secret@console.example.com",
        "https://console.example.com/path",
        "https://console.example.com?token=secret",
        "https://console.example.com:0",
        "https://console.example.com\r\nLocation: https://attacker.example.com",
    ],
)
def test_redirect_origins_must_be_fixed_https_origins(module, origin):
    with pytest.raises(ValueError, match="fixed HTTPS origin"):
        module.HttpGateway("127.0.0.1", 8080, origin)


@pytest.mark.parametrize("host", ["192.168.50.2", "0.0.0.0", "localhost"])
def test_tls_upstreams_cannot_be_remote_or_dns_selected(module, host):
    with pytest.raises(ValueError):
        module.HttpGateway(host, 8080, "https://console.example.com")


@pytest.mark.asyncio
async def test_tls_passthrough_retains_certificate_verification_and_handles_idle_clients(
    module, tmp_path
):
    secrets = tmp_path / "keys"
    initialize_secrets(secrets)
    ensure_browser_tls(
        Settings(
            environment="development",
            database_url="sqlite:///:memory:",
            state_dir=secrets,
        ),
        ["127.0.0.1"],
    )
    browser = secrets / "browser-tls"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
    context.load_cert_chain(browser / "listener.pem", browser / "listener-key.pem")
    observed = []

    async def upstream(reader, writer):
        try:
            observed.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        finally:
            await module.close_writer(writer)

    server = await asyncio.start_server(upstream, "127.0.0.1", 0, ssl=context)
    try:
        async with gateway(module, server.sockets[0].getsockname()[1]) as (_, port):
            _, idle = await asyncio.open_connection("127.0.0.1", port)
            trusted = ssl.create_default_context(cafile=str(browser / "ca.pem"))
            trusted.maximum_version = ssl.TLSVersion.TLSv1_2
            trusted.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", port, ssl=trusted, server_hostname="127.0.0.1"
            )
            try:
                writer.write(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                await writer.drain()
                result = await asyncio.wait_for(reader.read(), timeout=3)
                assert result.endswith(b"\r\n\r\nok")
                assert len(observed) == 1
            finally:
                await module.close_writer(writer)
                await module.close_writer(idle)
            untrusted = ssl.create_default_context()
            with pytest.raises(ssl.SSLCertVerificationError):
                await asyncio.open_connection(
                    "127.0.0.1", port, ssl=untrusted, server_hostname="127.0.0.1"
                )
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_tls_relay_keeps_response_after_client_half_close(module):
    async def upstream(reader, writer):
        payload = await reader.read()
        writer.write(b"reply:" + payload)
        await writer.drain()
        await module.close_writer(writer)

    server = await asyncio.start_server(upstream, "127.0.0.1", 0)
    try:
        async with gateway(module, server.sockets[0].getsockname()[1]) as (_, port):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(b"\x16PUBLIC_TEST_OPAQUE_TLS_BYTES")
                await writer.drain()
                writer.write_eof()
                result = await asyncio.wait_for(reader.read(), timeout=3)
                assert result == b"reply:\x16PUBLIC_TEST_OPAQUE_TLS_BYTES"
            finally:
                await module.close_writer(writer)
    finally:
        server.close()
        await server.wait_closed()
