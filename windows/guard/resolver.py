"""Local encrypted DNS-over-HTTPS (DoH) resolver listening on 127.0.0.1:18053 (UDP + TCP).

Uses a Windows-resilient UDP socket loop with SIO_UDP_CONNRESET disabled so ICMP Port Unreachable
(WinError 10054) can never terminate the UDP receiver, and forwards DNS wire messages strictly
through the active local proxy (Fail-Closed: never falls back to direct DNS).
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import http.client
import os
import socket
import ssl
import struct
import sys
import threading

from .config import load_config
from .routing import active_proxy, invalidate_proxy

LIMIT = 32
_SSL_CTX = ssl.create_default_context()
_LOCAL = threading.local()
_SIO_UDP_CONNRESET = 0x9800000C
_DOH_TARGETS = (
    ("1.1.1.1", "cloudflare-dns.com"),
    ("1.0.0.1", "cloudflare-dns.com"),
    ("cloudflare-dns.com", "cloudflare-dns.com"),
)


def _close_local() -> None:
    conn = getattr(_LOCAL, "conn", None)
    _LOCAL.conn = None
    _LOCAL.key = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def _candidate_ports() -> tuple[int, ...]:
    forced = os.environ.get("CLAUDE_DOH_PROXY_PORT", "").strip()
    if forced.isdigit():
        return (int(forced),)
    ports: list[int] = []
    try:
        _, p = active_proxy()
        ports.append(p)
    except OSError:
        pass
    cfg_port = int(load_config()["proxy"].get("v2rayn_port") or 10808)
    if cfg_port not in ports:
        ports.append(cfg_port)
    return tuple(ports)


def lookup(query: bytes) -> bytes:
    last_err: Exception | None = None
    mime = "application/dns-message"
    for port in _candidate_ports():
        for connect_target, sni_host in _DOH_TARGETS:
            key = (port, connect_target, sni_host)
            for _attempt in range(2):
                conn = getattr(_LOCAL, "conn", None)
                if conn is None or getattr(_LOCAL, "key", None) != key:
                    _close_local()
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
                    try:
                        conn.set_tunnel(connect_target, 443)
                        conn.connect()
                        conn.sock = _SSL_CTX.wrap_socket(conn.sock, server_hostname=sni_host)
                    except Exception as exc:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        if isinstance(exc, OSError):
                            invalidate_proxy()
                        last_err = exc
                        break
                    _LOCAL.conn = conn
                    _LOCAL.key = key
                try:
                    conn.request(
                        "POST",
                        "/dns-query",
                        body=query,
                        headers={
                            "Host": sni_host,
                            "Content-Type": mime,
                            "Accept": mime,
                            "Connection": "keep-alive",
                        },
                    )
                    resp = conn.getresponse()
                    if resp.status != 200 or resp.getheader("Content-Type", "").split(";")[0] != mime:
                        _close_local()
                        raise ValueError(f"DoH request rejected (status={resp.status})")
                    data = resp.read(65536)
                    if not 12 <= len(data) <= 65535 or data[:2] != query[:2] or not (data[2] & 128):
                        _close_local()
                        raise ValueError("invalid DNS response")
                    if resp.will_close:
                        _close_local()
                    return data
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    _close_local()
                    last_err = exc
    raise last_err or OSError("no DoH proxy available")


def short_reply(query: bytes, flags: bytes) -> bytes:
    pos = 12
    while pos < len(query) and 0 < query[pos] <= 63:
        pos += 1 + query[pos]
    if query[4:6] == b"\x00\x01" and pos + 5 <= len(query) and query[pos] == 0:
        return query[:2] + flags + b"\x00\x01" + bytes(6) + query[12 : pos + 5]
    return query[:2] + flags + bytes(8)


def answer_sync(query: bytes, udp: bool) -> bytes:
    if len(query) < 12:
        return b""
    try:
        data = lookup(query)
        if udp and len(data) > 512:
            return short_reply(query, b"\x83\x80")
        return data
    except (OSError, ValueError, http.client.HTTPException):
        return short_reply(query, b"\x81\x82")


async def answer(query: bytes, udp: bool) -> bytes:
    return await asyncio.get_running_loop().run_in_executor(None, answer_sync, query, udp)


def _disable_udp_connreset(sock: socket.socket) -> None:
    """Disable WinSock SIO_UDP_CONNRESET (10054) via ws2_32.WSAIoctl on Windows."""
    if sys.platform != "win32":
        return
    try:
        ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)
        ws2.WSAIoctl.argtypes = [
            ctypes.c_size_t,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        ws2.WSAIoctl.restype = ctypes.c_int
        flag = wintypes.BOOL(False)
        returned = wintypes.DWORD(0)
        ws2.WSAIoctl(
            sock.fileno(),
            _SIO_UDP_CONNRESET,
            ctypes.byref(flag),
            ctypes.sizeof(flag),
            None,
            0,
            ctypes.byref(returned),
            None,
            None,
        )
    except Exception:
        pass


class ResilientUdpServer:
    """Thread-backed UDP DNS server immune to Windows SIO_UDP_CONNRESET (10054) termination."""

    def __init__(self, address: str, port: int):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _disable_udp_connreset(self._sock)
        self._sock.bind((address, port))
        self._sock.settimeout(0.5)
        self._stop = threading.Event()
        self._pool = ThreadPoolExecutor(max_workers=12, thread_name_prefix="guard-doh-udp")
        self._thread = threading.Thread(target=self._serve, name="guard-doh-udp-loop", daemon=True)
        self._thread.start()

    def _handle(self, data: bytes, peer: tuple[str, int]) -> None:
        reply = answer_sync(data, True)
        if reply and not self._stop.is_set():
            try:
                self._sock.sendto(reply, peer)
            except OSError:
                pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            if len(data) >= 12:
                try:
                    self._pool.submit(self._handle, data, peer)
                except RuntimeError:
                    break

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._pool.shutdown(wait=False)


async def stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            head = await asyncio.wait_for(reader.readexactly(2), 10)
            (size,) = struct.unpack("!H", head)
            if size < 12:
                break
            query = await asyncio.wait_for(reader.readexactly(size), 10)
            data = await answer(query, False)
            writer.write(struct.pack("!H", len(data)) + data)
            await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
        pass
    finally:
        writer.close()


async def start_resolver(address: str | None = None, port: int | None = None):
    cfg = load_config()["proxy"]
    addr = address or str(cfg.get("doh_address") or "127.0.0.1")
    bind_port = int(port or cfg.get("doh_port") or 18053)
    tcp_server = await asyncio.start_server(stream, addr, bind_port)
    udp_server = ResilientUdpServer(addr, bind_port)
    return tcp_server, udp_server


async def main() -> None:
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=12))
    tcp_server, udp_server = await start_resolver()
    try:
        async with tcp_server:
            await tcp_server.serve_forever()
    finally:
        udp_server.close()


if __name__ == "__main__":
    asyncio.run(main())
