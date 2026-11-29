"""Accept HTTP redirects and opaque TLS traffic on one fixed application port."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import signal
import sys
from urllib.parse import urlsplit

MAX_HEADERS = 16 * 1024
MAX_TARGET = 8 * 1024
MAX_CONNECTIONS = 32
IDLE_TIMEOUT = 30


def https_origin(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or (parsed.port is not None and not 1 <= parsed.port <= 65535)
            or any(ord(character) < 33 or ord(character) > 126 for character in value)
        ):
            raise ValueError
    except ValueError:
        raise ValueError(
            "Redirects require a fixed HTTPS origin without credentials."
        ) from None
    return value.rstrip("/")


async def close_writer(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=2)
    except (OSError, TimeoutError):
        pass


class HttpGateway:
    """Not a forward proxy: TLS is relayed only to the configured loopback server."""

    def __init__(self, upstream_host: str, upstream_port: int, redirect_origin: str):
        if not ipaddress.ip_address(upstream_host).is_loopback:
            raise ValueError("TLS upstreams must be fixed numeric loopback addresses.")
        if not 1 <= upstream_port <= 65535:
            raise ValueError("TLS upstream port must be in 1-65535.")
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.redirect_origin = https_origin(redirect_origin)
        self.connections = set()

    async def handle(self, reader, writer):
        if len(self.connections) >= MAX_CONNECTIONS:
            await close_writer(writer)
            return
        task = asyncio.current_task()
        self.connections.add(task)
        try:
            first = await asyncio.wait_for(reader.readexactly(1), timeout=10)
            if first == b"\x16":
                await self.relay_tls(reader, writer, first)
            else:
                await self.redirect_http(reader, writer, first)
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            # Never log request paths, headers, bodies, or TLS data.
            pass
        finally:
            try:
                await close_writer(writer)
            finally:
                self.connections.discard(task)

    async def redirect_http(self, reader, writer, first: bytes):
        try:
            headers = first + await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=10
            )
            if len(headers) > MAX_HEADERS:
                raise asyncio.LimitOverrunError("Headers too large.", len(headers))
            line = headers.split(b"\r\n", 1)[0].decode("ascii")
            method, target, version = line.split(" ")
            if (
                version not in {"HTTP/1.0", "HTTP/1.1"}
                or not method.isalpha()
                or not method.isupper()
                or not target.startswith("/")
                or len(target) > MAX_TARGET
                or any(
                    ord(character) < 33 or ord(character) > 126 for character in target
                )
            ):
                raise ValueError
        except asyncio.LimitOverrunError:
            await self.respond(writer, 431, b"Request headers too large.\n")
            return
        except (ValueError, UnicodeError):
            await self.respond(writer, 400, b"Invalid HTTP request.\n")
            return
        # Ignore Host and never read/forward an HTTP request body. The browser
        # reaches the HTTPS origin before receiving a login form or API content.
        await self.respond(
            writer,
            308,
            b"Linklet requires HTTPS; redirecting.\n" if method != "HEAD" else b"",
            location=self.redirect_origin + target,
        )

    async def respond(self, writer, status: int, body: bytes, *, location=None):
        reason = {
            308: "Permanent Redirect",
            400: "Bad Request",
            431: "Request Header Fields Too Large",
        }[status]
        headers = [
            f"HTTP/1.1 {status} {reason}",
            "Content-Type: text/plain; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Connection: close",
        ]
        if location is not None:
            headers.append("Location: " + location)
        writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()

    async def relay_tls(self, reader, writer, first: bytes):
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(self.upstream_host, self.upstream_port), timeout=5
        )

        async def pump(source, destination):
            while data := await asyncio.wait_for(
                source.read(64 * 1024), timeout=IDLE_TIMEOUT
            ):
                destination.write(data)
                await destination.drain()
            if destination.can_write_eof():
                destination.write_eof()
                await destination.drain()

        tasks = []
        try:
            upstream_writer.write(first)
            await upstream_writer.drain()
            tasks = [
                asyncio.create_task(pump(reader, upstream_writer)),
                asyncio.create_task(pump(upstream_reader, writer)),
            ]
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await close_writer(upstream_writer)

    async def close(self):
        tasks = list(self.connections)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def serve(args):
    host = "127.0.0.1" if args.host == "localhost" else args.host
    ipaddress.ip_address(host)
    if not 1 <= args.port <= 65535 or args.port == args.upstream_port:
        raise ValueError("Gateway port must be valid and distinct from its upstream.")
    gateway = HttpGateway(args.upstream_host, args.upstream_port, args.https_origin)
    server = await asyncio.start_server(
        gateway.handle, host, args.port, limit=MAX_HEADERS
    )
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: loop.call_soon_threadsafe(stopped.set))
    try:
        async with server:
            await stopped.wait()
    finally:
        server.close()
        await server.wait_closed()
        await gateway.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--upstream-host", required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--https-origin", required=True)
    args = parser.parse_args()
    try:
        asyncio.run(serve(args))
        return 0
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError):
        print(
            "HTTP/TLS gateway could not start; check its fixed origin, ports, and permissions.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
