import asyncio
import http.client
import os
import re
import socket
import ssl
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ADDRESS = "127.66.0.53"
LIMIT = 32
DEFAULT_PORTS = (10808, 7897, 7890, 7891, 6960, 10809, 2080, 12334, 20171, 1080, 8889)
_SYS_CFG = Path("/etc/claude-guard/config.toml")
_CFG_CACHE = (0.0, DEFAULT_PORTS)
_last_port = None
_SSL_CTX = ssl.create_default_context()
_LOCAL = threading.local()

def _close_local():
    conn = getattr(_LOCAL, "conn", None)
    _LOCAL.conn = None
    _LOCAL.port = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass

def _tcp_open(port, timeout=0.18):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False

def _configured_ports():
    global _CFG_CACHE
    now = time.monotonic()
    if now < _CFG_CACHE[0]:
        return _CFG_CACHE[1]
    ports = list(DEFAULT_PORTS)
    if _SYS_CFG.is_file():
        try:
            text = _SYS_CFG.read_text(encoding="utf-8-sig")
            mode_m = re.search(r'(?m)^\s*mode\s*=\s*"([a-zA-Z]+)"', text)
            strict_m = re.search(r'(?m)^\s*strict_v2rayn\s*=\s*(true|false)', text)
            vport_m = re.search(r'(?m)^\s*v2rayn_port\s*=\s*(\d+)', text)
            fb_m = re.search(r'(?m)^\s*fallback_ports\s*=\s*\[([^\]]+)\]', text)
            vport = int(vport_m.group(1)) if vport_m else 10808
            mode = mode_m.group(1).lower() if mode_m else ("v2rayn" if (strict_m and strict_m.group(1) == "true") else "auto")
            if strict_m and strict_m.group(1) == "false":
                mode = "any"
            if mode == "v2rayn":
                ports = [vport]
            else:
                parsed = [vport]
                if fb_m:
                    for tok in fb_m.group(1).split(","):
                        tok = tok.strip()
                        if tok.isdigit() and 1 <= int(tok) <= 65535 and int(tok) not in parsed:
                            parsed.append(int(tok))
                for p in DEFAULT_PORTS:
                    if p not in parsed:
                        parsed.append(p)
                ports = parsed
        except OSError:
            pass
    result = tuple(ports)
    _CFG_CACHE = (now + 10.0, result)
    return result

def _candidate_ports():
    forced = os.environ.get("CLAUDE_DOH_PROXY_PORT")
    if forced:
        return (int(forced),)
    base = _configured_ports()
    ordered = ((_last_port,) + tuple(p for p in base if p != _last_port)) if _last_port in base else base
    if len(ordered) == 1:
        return ordered
    live = tuple(p for p in ordered if _tcp_open(p))
    return live or ordered

def lookup(query):
    global _last_port
    last_err = None
    mime = "application/dns-message"
    for port in _candidate_ports():
        for attempt in range(2):
            conn = getattr(_LOCAL, "conn", None)
            if conn is None or getattr(_LOCAL, "port", None) != port:
                _close_local()
                conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=8, context=_SSL_CTX)
                conn.set_tunnel("cloudflare-dns.com", 443)
                _LOCAL.conn = conn
                _LOCAL.port = port
            try:
                conn.request("POST", "/dns-query", body=query,
                             headers={"Host": "cloudflare-dns.com", "Content-Type": mime, "Accept": mime, "Connection": "keep-alive"})
                resp = conn.getresponse()
                if resp.status != 200 or resp.getheader("Content-Type", "").split(";")[0] != mime:
                    _close_local()
                    raise ValueError("DoH request rejected")
                data = resp.read(65536)
                if not 12 <= len(data) <= 65535 or data[:2] != query[:2] or not data[2] & 128:
                    _close_local()
                    raise ValueError("invalid DNS response")
                if resp.will_close:
                    _close_local()
                _last_port = port
                return data
            except (OSError, ValueError, http.client.HTTPException) as exc:
                _close_local()
                last_err = exc
    raise last_err or OSError("no DoH proxy available")

def short_reply(query, flags):
    # Preserve one ordinary question and discard additional records.
    pos = 12
    while pos < len(query) and 0 < query[pos] <= 63:
        pos += 1 + query[pos]
    if query[4:6] == b"\x00\x01" and pos + 5 <= len(query) and query[pos] == 0:
        return query[:2] + flags + b"\0\1" + bytes(6) + query[12:pos + 5]
    return query[:2] + flags + bytes(8)

async def answer(query, udp):
    if len(query) < 12:
        return b""
    try:
        data = await asyncio.get_running_loop().run_in_executor(None, lookup, query)
        if udp and len(data) > 512:
            return short_reply(query, b"\x83\x80")
        return data
    except (OSError, ValueError, http.client.HTTPException):
        return short_reply(query, b"\x81\x82")

class Datagram(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.pending = set()

    def datagram_received(self, data, peer):
        if len(self.pending) < LIMIT and len(data) >= 12:
            task = asyncio.create_task(self.reply(data, peer))
            self.pending.add(task)
            task.add_done_callback(self.pending.discard)

    async def reply(self, data, peer):
        self.transport.sendto(await answer(data, True), peer)

async def stream(reader, writer):
    try:
        while True:
            head = await asyncio.wait_for(reader.readexactly(2), 10)
            size, = struct.unpack("!H", head)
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

async def main():
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=12))
    server = await asyncio.start_server(stream, ADDRESS, 53)
    await loop.create_datagram_endpoint(Datagram, local_addr=(ADDRESS, 53))
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
