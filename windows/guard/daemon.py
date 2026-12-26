"""Singleton Windows Guard Daemon hosting the authorized HTTPS proxy, DoH resolver, and 13-point gate RPC."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import os
import re
import secrets
import signal
import sys
import time

from . import bridge, gate, measure, resolver
from .config import load_config, runtime_dir


def make_authorizer(monitor: gate.Monitor):
    async def authorize(header: bytes) -> bool:
        words = header.split(b"\r\n", 1)[0].split()
        if len(words) < 2 or words[0] != b"CONNECT":
            return False
        host = words[1].split(b":")[0].decode("ascii", "ignore").lower()
        if not host or not re.search(r"[a-z]", host):
            return False
        # Allow trace probe domain ONLY during an active gate check (resolver and ipwho.is
        # talk directly to the verified upstream proxy and never need port 18960 bypass).
        if host == "www.cloudflare.com" and monitor.lock.locked():
            return True

        age = time.monotonic() - monitor.checked
        failed = any(monitor.items)
        # Fail-closed immediately while an initial or failing check holds monitor.lock:
        # awaiting monitor.lock here deadlocks HeadlessChrome's proxy socket pool when
        # Chrome initiates background connections (gstatic/accounts/google) during check #10.
        if monitor.lock.locked() and (monitor.checked == 0 or failed):
            return False

        if monitor.checked == 0 or age > 900 or (failed and age >= monitor.fail_retry_interval()):
            await monitor.check(fast=(monitor.checked > 0))
        elif age > 300 and not monitor.lock.locked() and (monitor.refresh is None or monitor.refresh.done()):
            monitor.refresh = asyncio.create_task(monitor.check(fast=True))
        return not any(monitor.items)

    return authorize


async def run_daemon() -> int:
    cfg = load_config()["proxy"]
    guard_proxy_port = int(cfg.get("guard_proxy_port") or 18960)
    gport = int(cfg.get("gate_port") or 18411)
    doh_addr = str(cfg.get("doh_address") or "127.0.0.1")
    doh_port = int(cfg.get("doh_port") or 18053)

    rdir = runtime_dir()
    rdir.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(24)
    token_file = rdir / "daemon.token"
    pid_file = rdir / "daemon.pid"
    log_file = rdir / "daemon.log"

    stop_event = asyncio.Event()

    def request_stop() -> None:
        stop_event.set()

    def _log_exc(_loop, context) -> None:
        try:
            with log_file.open("a", encoding="utf-8") as f:
                f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {context.get('message', '')}: {context.get('exception')!r}\n")
        except OSError:
            pass

    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=16))
    loop.set_exception_handler(_log_exc)

    monitor = gate.Monitor(
        measure_fn=measure.run_measure_async,
        shutdown_token=token,
        shutdown_cb=request_stop,
    )
    authorize = make_authorizer(monitor)

    # Let resolver talk directly to the verified active upstream proxy (single-hop encrypted DoH, zero deadlock)
    os.environ.pop("CLAUDE_DOH_PROXY_PORT", None)

    proxy_server = await asyncio.start_server(
        partial(bridge.handle_proxy_client, authorize=authorize),
        "127.0.0.1",
        guard_proxy_port,
    )
    gate_server = await asyncio.start_server(monitor.handle, "127.0.0.1", gport)
    doh_tcp, doh_udp = await resolver.start_resolver(doh_addr, doh_port)

    token_file.write_text(token, encoding="utf-8")
    pid_file.write_text(str(os.getpid()), encoding="utf-8")

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, lambda *_args: loop.call_soon_threadsafe(stop_event.set))
            except (ValueError, OSError):
                pass

    try:
        await stop_event.wait()
    finally:
        proxy_server.close()
        gate_server.close()
        doh_tcp.close()
        doh_udp.close()
        for f in (pid_file, token_file):
            try:
                f.unlink()
            except OSError:
                pass
    return 0


def main() -> None:
    try:
        rc = asyncio.run(run_daemon())
    except OSError as exc:
        print(f"Guard daemon failed to bind: {exc}", file=sys.stderr)
        sys.exit(1)
    sys.exit(rc)


if __name__ == "__main__":
    main()
