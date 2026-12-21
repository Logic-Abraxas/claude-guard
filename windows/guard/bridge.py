"""Local authorized HTTPS CONNECT proxy with SSRF protection, IPv4-only DoH resolution, and fail-closed outage check."""

from __future__ import annotations

import asyncio
import re
from typing import Awaitable, Callable

from .routing import active_proxy, destination, invalidate_proxy

_live: set[asyncio.Task] = set()


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        try:
            writer.write_eof()
        except OSError:
            pass


def parse_connect_host(header: bytes) -> bytes | None:
    """Validate `CONNECT <domain>:443 HTTP/1.x` strictly; reject raw IPs, non-443 ports, and local domains."""
    first_line = header.split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"CONNECT ([a-zA-Z0-9.-]+):443 HTTP/1\.[01]", first_line)
    if not match:
        return None
    name = match.group(1).lower()
    if (
        b"." not in name
        or not re.search(rb"[a-z]", name.rsplit(b".", 1)[-1])
        or name.endswith((b".localhost", b".local", b".internal", b".home.arpa", b".test", b".invalid", b".onion"))
    ):
        return None
    return name


async def handle_proxy_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    authorize: Callable[[bytes], Awaitable[bool]] | None = None,
    connect_proxy=asyncio.open_connection,
) -> None:
    current = asyncio.current_task()
    if current is not None:
        _live.add(current)
    upstream: asyncio.StreamWriter | None = None
    try:
        header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 12)
        host = parse_connect_host(header)
        if not host:
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        if authorize is not None and not await authorize(header):
            writer.write(b"HTTP/1.1 403 Guard blocked\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        try:
            proxy = await asyncio.to_thread(active_proxy)
            resolved_ip = (await asyncio.to_thread(destination, host)).encode("ascii")
        except (OSError, ValueError, KeyError, TimeoutError):
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        try:
            other, upstream = await asyncio.wait_for(connect_proxy(*proxy), 5)
        except OSError:
            if connect_proxy is asyncio.open_connection:
                invalidate_proxy()
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        upstream.write(b"CONNECT " + resolved_ip + b":443 HTTP/1.1\r\nHost: " + resolved_ip + b":443\r\n\r\n")
        await upstream.drain()

        pumps = [
            asyncio.create_task(pipe(reader, upstream)),
            asyncio.create_task(pipe(other, writer)),
        ]
        try:
            await asyncio.gather(*pumps)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        if current is not None:
            _live.discard(current)
        writer.close()
        if upstream is not None:
            upstream.close()


async def outage_check() -> bool:
    """Exercise the production CONNECT handler with a refused upstream proxy to verify zero direct fallback."""
    attempts: list[tuple[str, int]] = []

    async def refuse(host: str, port: int):
        attempts.append((host, port))
        raise ConnectionRefusedError()

    class _Sink:
        received = b""

        def write(self, data: bytes) -> None:
            self.received += data

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

    source = asyncio.StreamReader()
    source.feed_data(b"CONNECT www.cloudflare.com:443 HTTP/1.1\r\n\r\n")
    source.feed_eof()
    sink = _Sink()
    try:
        expected = await asyncio.to_thread(active_proxy)
    except OSError:
        return False

    await handle_proxy_client(source, sink, authorize=None, connect_proxy=refuse)  # type: ignore[arg-type]
    return attempts == [expected] and b" 200 " not in sink.received
