"""13-point compliance monitor, status-bar & report formatting, and TTL/IP-change escalation."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import subprocess
import sys
import time
from typing import Any

from . import procutil
from .config import load_config

NAMES = (
    "环境外出站",
    "代理连接",
    "DNS",
    "系统时区与语言",
    "浏览器时区与语言",
    "宿主管理接口",
    "代理故障断网",
    "UDP",
    "IPv6",
    "美国出口一致性",
    "WebRTC防泄露",
    "DNS出口归属地",
    "v2rayN TUN与全局",
)

IDLE_REFRESH_SEC = 300
FULL_TTL_SEC = 600
FAIL_RETRY_SEC = 15
FAIL_RETRY_MAX_SEC = 300
MEASURE_TIMEOUT_SEC = 35
TRANSIENT_RETRY_DELAY_SEC = 1.5
_HARD_ISOLATION_INDICES = (0, 5, 6, 7, 8, 12)
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_transient_probe_failure(items: list[str], meta: dict[str, Any]) -> bool:
    """Return True only when all hard isolation checks passed and no concrete leak/wrong-region was observed."""
    if not items or not any(items) or len(items) != len(NAMES):
        return False
    if any(items[i] for i in _HARD_ISOLATION_INDICES):
        return False
    meta = meta if isinstance(meta, dict) else {}
    expected_cc = str(meta.get("expected_country") or "US").strip().upper()
    trace = meta.get("trace")
    if isinstance(trace, (list, tuple)) and len(trace) >= 2 and trace[1] and str(trace[1]).upper() != expected_cc:
        return False
    for geo_key in ("exit_geo", "dns_geo"):
        geo = meta.get(geo_key)
        if isinstance(geo, dict) and geo.get("cc") and str(geo["cc"]).upper() != expected_cc:
            return False
    if (meta.get("webrtc_srflx") or 0) > 0 or (meta.get("webrtc_non_loopback") or 0) > 0:
        return False
    return True


def gate_port() -> int:
    return int(load_config()["proxy"].get("gate_port") or 18411)


def short_status(items: list[str]) -> tuple[str, str, str]:
    total = len(NAMES)
    passed = sum(not reason for reason in items)
    if passed == total:
        return "允许放行", "32", f"{passed}/{total}"
    pending = passed == 0 and len(set(items)) == 1
    return ("警告" if pending else "不符合"), ("33" if pending else "31"), f"{passed}/{total}"


def empty(reason: str) -> list[str]:
    return [reason] * len(NAMES)


def summary(items: list[str]) -> str:
    missing = [f"{i + 1}.{name}（{why}）" for i, (name, why) in enumerate(zip(NAMES, items)) if why]
    return (
        f"允许放行 {len(NAMES)}/{len(NAMES)}"
        if not missing
        else f"不符合 {len(NAMES) - len(missing)}/{len(NAMES)}  " + "；".join(missing)
    )


def format_status_line(items: list[str], meta: dict[str, Any]) -> str:
    state, color, count = short_status(items)
    parts = [f"{state} {count}"]
    if isinstance(meta, dict):
        v2 = meta.get("v2rayn") or {}
        eg = meta.get("exit_geo") or {}
        dg = meta.get("dns_geo") or {}
        if v2.get("ok"):
            parts.append("v2rayN TUN·全局" if v2.get("strict", True) else (v2.get("client") or f"本地代理 ({v2.get('port', '?')})"))
        elif v2.get("strict"):
            parts.append("v2rayN异常")
        elif v2:
            parts.append("代理异常")
        if eg.get("ip"):
            parts.append(f"{eg.get('cc', '?')} {eg['ip']}")
        if dg.get("cc"):
            parts.append(f"DNS:{dg['cc']}")
        if "webrtc_srflx" in meta:
            parts.append(f"WebRTC:{meta['webrtc_srflx']}/{meta.get('webrtc_non_loopback', '?')}")
        if meta.get("udp_blocked") is True:
            parts.append("UDP:封锁")
    return f"\033[{color}m{' | '.join(parts)}\033[0m"


def _fmt_geo(geo: Any) -> str:
    if not isinstance(geo, dict) or not geo.get("ip"):
        return "未取得"
    loc = " / ".join(x for x in (geo.get("region"), geo.get("city")) if x)
    detail = " · ".join(x for x in (geo.get("cc"), loc, geo.get("isp")) if x)
    return f"{geo['ip']} ({detail})" if detail else str(geo["ip"])


def format_report(items: list[str], meta: dict[str, Any]) -> str:
    lines = [summary(items)]
    if isinstance(meta, dict):
        v2 = meta.get("v2rayn") or {}
        if v2:
            if v2.get("ok"):
                if v2.get("strict", True):
                    tun_name = v2.get("tun_iface") or "TUN"
                    lines.append(
                        f"代理策略: v2rayN ({v2.get('port', 10808)}) · TUN=已连接({tun_name}) · 路由={v2.get('routing') or 'Global'}"
                    )
                else:
                    client = v2.get("client") or f"本地代理 ({v2.get('port', '?')})"
                    lines.append(f"代理策略: 自动识别 {client}（模式={v2.get('mode', 'auto')}）")
            else:
                lines.append(f"代理策略: 不符合 ({v2.get('reason') or 'v2rayN TUN/全局未确认'})")
        fw = meta.get("firewall") or {}
        if fw:
            fw_txt = "BFE+防火墙启用 · claude.exe+probe 已锁定" if fw.get("ok") else (fw.get("reason") or "异常")
            lines.append(f"防火墙策略: {fw_txt}")
        lines.append("出口归属: " + _fmt_geo(meta.get("exit_geo")))
        lines.append("DNS 出口: " + _fmt_geo(meta.get("dns_geo")))
        udp_txt = "公网 UDP(NTP/STUN) 已阻断" if meta.get("udp_blocked") else "未证实阻断"
        if "webrtc_srflx" in meta:
            w_txt = (
                f"WebRTC ICE srflx={meta['webrtc_srflx']}, "
                f"非回环={meta.get('webrtc_non_loopback', '?')}, "
                f"候选={meta.get('webrtc_candidates', '?')}"
            )
        else:
            w_txt = "WebRTC 未取得读数"
        lines.append(f"UDP/WebRTC: {udp_txt} · {w_txt}")
        extra: list[str] = []
        if "system_region" in meta:
            extra.append(f"系统={meta['system_region']}")
        if "geo_perm" in meta:
            extra.append(f"定位={meta['geo_perm']}")
        if "browser_languages" in meta:
            extra.append(f"languages={','.join(meta['browser_languages'])}")
        if "clock_skew_sec" in meta:
            extra.append(f"时钟偏差={meta['clock_skew_sec']}s")
        if extra:
            lines.append("系统/浏览器: " + " · ".join(extra))
    for i, (name, why) in enumerate(zip(NAMES, items), 1):
        tag = "PASS" if not why else f"FAIL: {why}"
        lines.append(f"  {i:2d}. {name}: [{tag}]")
    return "\n".join(lines)


def _measure_script_path() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "run_measure.py")


class Monitor:
    def __init__(self, measure_fn=None, shutdown_token: str = "", shutdown_cb=None):
        self._measure_fn = measure_fn
        self.shutdown_token = shutdown_token
        self.shutdown_cb = shutdown_cb
        self.items: list[str] = empty("未验证")
        self.meta: dict[str, Any] = {}
        self.lock = asyncio.Lock()
        self.checked = 0.0
        self.full_checked = 0.0
        self.full_trace: list[str] | None = None
        self.full_browser_meta: dict[str, Any] = {}
        self.refresh: asyncio.Task | None = None
        self.fail_streak: int = 0

    def fail_retry_interval(self) -> int:
        return min(FAIL_RETRY_MAX_SEC, FAIL_RETRY_SEC * (2 ** min(max(self.fail_streak - 1, 0), 5)))

    async def _run_measure(self, fast: bool) -> tuple[list[str], dict[str, Any]]:
        if self._measure_fn is not None:
            try:
                payload = await asyncio.wait_for(self._measure_fn(fast=fast), MEASURE_TIMEOUT_SEC)
                values = payload.get("items")
                meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
                if isinstance(values, list) and len(values) == len(NAMES) and all(isinstance(x, str) for x in values):
                    return values, meta
            except Exception:
                return empty("未取得完整检测报告"), {}
            return empty("未取得完整检测报告"), {}

        measure_script = _measure_script_path()
        args = [sys.executable, "-I", measure_script]
        if fast:
            args.append("--fast")
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        popen_kwargs: dict[str, Any] = {
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.DEVNULL,
            "env": env,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = _CREATE_NO_WINDOW
        else:
            popen_kwargs["start_new_session"] = True

        job = procutil.create_kill_on_close_job()
        p = await asyncio.create_subprocess_exec(*args, **popen_kwargs)
        procutil.assign_pid_to_job(job, p.pid)
        try:
            output, _ = await asyncio.wait_for(p.communicate(), MEASURE_TIMEOUT_SEC)
            payload = json.loads(output.decode("utf-8", "ignore"))
            values = payload.get("items")
            meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
            if p.returncode or not isinstance(values, list) or len(values) != len(NAMES) or not all(isinstance(x, str) for x in values):
                raise ValueError("invalid measure payload")
            return values, meta
        except Exception:
            if p.returncode is None:
                procutil.kill_process_tree(p.pid, job=job, force_taskkill=True)
                try:
                    p.kill()
                except OSError:
                    pass
                try:
                    await asyncio.wait_for(p.wait(), 3)
                except (asyncio.TimeoutError, OSError):
                    pass
            return empty("未取得完整检测报告"), {}
        finally:
            if job:
                procutil.terminate_job(job, 1)
                procutil.close_handle(job)

    async def check(self, fast: bool = False) -> list[str]:
        async with self.lock:
            now = time.monotonic()
            was_healthy = self.checked > 0 and not any(self.items)
            use_fast = (
                fast
                and self.full_checked > 0
                and (now - self.full_checked) < FULL_TTL_SEC
                and not any(self.items)
                and self.full_trace is not None
            )
            if self.checked == 0:
                self.items = empty("正在检测")
            values, meta = await self._run_measure(use_fast)
            if was_healthy and is_transient_probe_failure(values, meta):
                await asyncio.sleep(TRANSIENT_RETRY_DELAY_SEC)
                values, meta = await self._run_measure(use_fast)
            if use_fast and not any(values) and meta.get("trace") != self.full_trace:
                # Exit IP changed mid-session: escalate immediately to full check with browser/WebRTC.
                use_fast = False
                values, meta = await self._run_measure(False)
            if use_fast and not any(values):
                meta.update(self.full_browser_meta)
            self.items = values
            self.meta = meta
            self.checked = time.monotonic()
            if not any(values):
                self.fail_streak = 0
            if not use_fast and not any(values):
                self.full_checked = self.checked
                self.full_trace = meta.get("trace")
                self.full_browser_meta = {
                    k: meta[k]
                    for k in ("webrtc_srflx", "webrtc_non_loopback", "webrtc_candidates", "browser_languages", "geo_perm")
                    if k in meta
                }
            elif any(values):
                self.fail_streak += 1
                trace_changed = bool(meta.get("trace") and meta.get("trace") != self.full_trace)
                keep_full_cache = (
                    use_fast
                    and self.fail_streak == 1
                    and not trace_changed
                    and is_transient_probe_failure(values, meta)
                )
                if not keep_full_cache:
                    self.full_checked = 0.0
                    self.full_trace = None
                    self.full_browser_meta = {}
            return self.items

    def _client_response(self, mode: str, items: list[str], meta: dict[str, Any]) -> dict[str, Any]:
        total = len(NAMES)
        passed = sum(not reason for reason in items)
        ok = passed == total
        if mode == "client-status":
            return {"ok": ok, "exit_code": 0, "stdout": format_status_line(items, meta), "stderr": ""}
        if mode == "client-report":
            return {"ok": ok, "exit_code": 0 if ok else 2, "stdout": format_report(items, meta), "stderr": ""}
        # client-submit
        if ok:
            return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
        return {"ok": False, "exit_code": 2, "stdout": "", "stderr": summary(items)}

    async def handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(r.readline(), 2)
            action = raw.decode("utf-8", "ignore").strip()
            if action == "ping":
                w.write(json.dumps({"ok": True, "pid": os.getpid()}).encode("utf-8") + b"\n")
                await w.drain()
                return
            if action.startswith("shutdown "):
                tok = action.split(" ", 1)[1].strip()
                if self.shutdown_token and secrets.compare_digest(tok, self.shutdown_token):
                    w.write(b'{"ok":true,"stopping":true}\n')
                    await w.drain()
                    if self.shutdown_cb:
                        self.shutdown_cb()
                else:
                    w.write(b'{"ok":false,"error":"unauthorized"}\n')
                    await w.drain()
                return

            if action in ("check", "report", "client-report"):
                items = await self.check(fast=False)
            elif action in ("submit", "client-submit"):
                items = await self.check(fast=True)
            elif action in ("status", "footer", "client-status"):
                retry_sec = self.fail_retry_interval() if any(self.items) else IDLE_REFRESH_SEC
                if (
                    time.monotonic() - self.checked >= retry_sec
                    and not self.lock.locked()
                    and (self.refresh is None or self.refresh.done())
                ):
                    self.refresh = asyncio.create_task(self.check(fast=True))
                items = self.items
            else:
                return

            if action.startswith("client-"):
                reply = self._client_response(action, items, self.meta)
            else:
                reply = {"items": items, "meta": self.meta}
            w.write(json.dumps(reply, ensure_ascii=False).encode("utf-8") + b"\n")
            await w.drain()
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            w.close()
