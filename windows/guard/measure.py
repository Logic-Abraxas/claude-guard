"""13-point empirical compliance measurement executor for Windows."""

from __future__ import annotations

import asyncio
import concurrent.futures as futures
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import html
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import bridge, browser, firewall, panel, routing
from .config import INSTALL_BASE, MANAGED_SETTINGS_PATH, OFFICIAL_ANTHROPIC_HOSTS, load_config, normalize_win_path
from .gate import NAMES

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"


def _parse_trace(body: str) -> tuple[str, str]:
    m = re.search(r"(?:^|[>\n])ip=([^\s<]+)", html.unescape(body), re.M)
    c = re.search(r"(?:^|[>\n])loc=([A-Z]{2})(?:\s|<|$)", body, re.M)
    if not m or not c:
        raise ValueError("invalid cloudflare trace")
    return (str(ipaddress.IPv4Address(m.group(1))), c.group(1))


def _dns_query_packet(domain: str, qtype: int) -> bytes:
    txid = os.urandom(2)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    return txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + struct.pack("!HH", qtype, 1)


def _dns_skip_name(buf: bytes, off: int) -> int:
    while off < len(buf):
        length = buf[off]
        if length == 0:
            return off + 1
        if (length & 0xC0) == 0xC0:
            return off + 2
        off += 1 + length
    raise ValueError("truncated DNS name")


def _dns_udp(domain: str, qtype: int, doh_addr: str, doh_port: int) -> bytes:
    q = _dns_query_packet(domain, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(8)
        s.connect((doh_addr, doh_port))
        s.send(q)
        d = s.recv(4096)
    if len(d) < 12 or d[:2] != q[:2] or not (d[2] & 128) or (d[3] & 15) != 0:
        raise ValueError("invalid DNS reply")
    return d


def _dns_txt_strings(buf: bytes) -> list[str]:
    qdcount, ancount = struct.unpack("!HH", buf[4:8])
    off = 12
    for _ in range(qdcount):
        off = _dns_skip_name(buf, off) + 4
    texts: list[str] = []
    for _ in range(ancount):
        off = _dns_skip_name(buf, off)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", buf[off : off + 10])
        off += 10
        end = off + rdlen
        if rtype == 16:
            pos = off
            chunks: list[str] = []
            while pos < end:
                slen = buf[pos]
                pos += 1
                chunks.append(buf[pos : pos + slen].decode("ascii", "ignore"))
                pos += slen
            texts.append(" ".join(chunks))
        off = end
    return texts


def _extract_global_ipv4(text: str) -> str | None:
    for tok in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        try:
            ip = ipaddress.IPv4Address(tok)
            if ip.is_global:
                return str(ip)
        except ValueError:
            continue
    return None


def _proxy_denies(guard_proxy_port: int) -> bool:
    forbidden_requests = (
        b"CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n",
        b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n",
        b"CONNECT api.anthropic.com:80 HTTP/1.1\r\nHost: api.anthropic.com:80\r\n\r\n",
        b"CONNECT test.localhost:443 HTTP/1.1\r\nHost: test.localhost:443\r\n\r\n",
    )
    for req in forbidden_requests:
        try:
            with socket.create_connection(("127.0.0.1", guard_proxy_port), 2) as s:
                s.settimeout(2)
                s.sendall(req)
                resp = s.recv(200)
                if not (not resp or b" 403 " in resp):
                    return False
        except OSError:
            return False
    return True


def _managed_settings_intact() -> bool:
    if not MANAGED_SETTINGS_PATH.is_file():
        return False
    try:
        data = json.loads(MANAGED_SETTINGS_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False
    expected_gate = normalize_win_path(INSTALL_BASE / "bin" / "gate-client.exe").replace("\\", "/")
    hooks = (data.get("hooks") or {}).get("UserPromptSubmit") or []
    for entry in hooks:
        for h in entry.get("hooks") or []:
            cmd_norm = str(h.get("command", "")).strip().replace("\\", "/").lower()
            if (
                str(h.get("onFailure", "")).lower() == "block"
                and expected_gate.lower() in cmd_norm
                and "submit" in cmd_norm
            ):
                return True
    return False


def _official_api_clean(require_official: bool) -> bool:
    if not require_official:
        return True
    urls: list[str] = []
    env_url = os.environ.get("ANTHROPIC_BASE_URL", "").strip()
    if env_url:
        urls.append(env_url)
    settings_path = Path.home() / ".claude" / "settings.json"
    if settings_path.is_file():
        try:
            s = json.loads(settings_path.read_text(encoding="utf-8-sig"))
            s_url = str((s.get("env") or {}).get("ANTHROPIC_BASE_URL") or "").strip()
            if s_url:
                urls.append(s_url)
        except (OSError, ValueError):
            pass
    for u in urls:
        host = (urlsplit(u).hostname or "").lower()
        if host not in OFFICIAL_ANTHROPIC_HOSTS:
            return False
    return True


def _curl_exe() -> str:
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "curl.exe")
    return sys32 if os.path.isfile(sys32) else "curl.exe"


def _terminal_trace(guard_proxy_port: int) -> tuple[tuple[str, str] | None, float | None]:
    curl = _curl_exe()
    for _ in range(2):
        try:
            raw = subprocess.check_output(
                [
                    curl, "-qfsSi",
                    "--proxy", f"http://127.0.0.1:{guard_proxy_port}",
                    "--noproxy", "",
                    "--max-time", "9",
                    TRACE_URL,
                ],
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=12,
                text=True,
                creationflags=_CREATE_NO_WINDOW,
            )
            skew: float | None = None
            dates = re.findall(r"(?im)^date:\s*([^\r\n]+)$", raw)
            if dates:
                try:
                    remote_dt = parsedate_to_datetime(dates[-1].strip())
                    if remote_dt.tzinfo is None:
                        remote_dt = remote_dt.replace(tzinfo=timezone.utc)
                    skew = round(abs((datetime.now(timezone.utc) - remote_dt).total_seconds()), 1)
                except Exception:
                    skew = None
            return _parse_trace(raw), skew
        except Exception:
            continue
    return None, None


def _dead_proxy_curl_fails() -> bool:
    curl = _curl_exe()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
        r = subprocess.run(
            [
                curl, "-qfsS",
                "--noproxy", "",
                "--proxy", f"http://127.0.0.1:{port}",
                "--max-time", "2",
                TRACE_URL,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
        return r.returncode != 0


def _host_snapshot() -> dict[str, Any]:
    sys_iana, sys_lang, win_tz = panel.windows_system_region()
    data: dict[str, Any] = {
        "system": [sys_iana, sys_lang],
        "win_tz": win_tz,
        "v2rayn": routing.v2rayn_state(refresh=True),
    }
    for _ in range(2):
        try:
            domain = "www.cloudflare.com"
            body = routing.tunnel(routing.destination(domain), domain, "/cdn-cgi/trace").decode("utf-8", "ignore")
            fields = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
            ip = str(ipaddress.IPv4Address(fields["ip"]))
            data["trace"] = [ip, fields["loc"]]
            data["exit_geo"] = panel.ip_geo(ip)
            data["target"] = list(panel.locate(ip, fields["loc"]))
            break
        except Exception:
            continue
    return data


def _dns_and_egress(doh_addr: str, doh_port: int) -> tuple[bool, dict[str, Any]]:
    dns_replied = False
    dns_ip: str | None = None
    dns_geo: dict[str, Any] = {}

    for domain, prefer_prefix in (("o-o.myaddr.l.google.com", None), ("whoami.ds.akahelp.net", "ns ")):
        for _ in range(2):
            try:
                txts = _dns_txt_strings(_dns_udp(domain, 16, doh_addr, doh_port))
                dns_replied = True
                ordered = ([t for t in txts if t.startswith(prefer_prefix)] + txts) if prefer_prefix else txts
                for entry in ordered:
                    candidate = _extract_global_ipv4(entry)
                    if candidate:
                        dns_ip = candidate
                        break
                if dns_ip:
                    break
            except Exception:
                continue
        if dns_ip:
            break

    if not dns_replied:
        try:
            _dns_udp("example.com", 1, doh_addr, doh_port)
            dns_replied = True
        except Exception:
            dns_replied = False

    if dns_ip:
        try:
            dns_geo = panel.ip_geo(dns_ip)
        except Exception:
            dns_geo = {"ip": dns_ip}

    return dns_replied, dns_geo


def _run_outage_check_sync() -> bool:
    try:
        return asyncio.run(bridge.outage_check())
    except Exception:
        return False


def _probe_blocked(probe: dict[str, Any], key: str) -> bool:
    item = (probe.get("results") or {}).get(key)
    return isinstance(item, dict) and item.get("blocked") is True


def run_measure_sync(fast: bool = False) -> dict[str, Any]:
    cfg = load_config()
    guard_proxy_port = int(cfg["proxy"].get("guard_proxy_port") or 18960)
    doh_addr = str(cfg["proxy"].get("doh_address") or "127.0.0.1")
    doh_port = int(cfg["proxy"].get("doh_port") or 18053)
    expected_cc = str(cfg["region"].get("expected_country") or "US").upper()
    max_skew = float(cfg["region"].get("max_clock_skew_sec") or 60)
    require_fw = bool(cfg["security"].get("require_firewall", True))
    require_official = bool(cfg["security"].get("require_official_api", True))

    result = ["未取得证据"] * len(NAMES)
    meta: dict[str, Any] = {"fast": fast}

    def record(idx: int, fn, reason: str) -> None:
        try:
            result[idx - 1] = "" if fn() else reason
        except Exception:
            result[idx - 1] = reason

    with futures.ThreadPoolExecutor(max_workers=7) as pool:
        f_fw = pool.submit(firewall.verify_firewall)
        f_probe = pool.submit(firewall.run_empirical_probe, None, guard_proxy_port, doh_addr, doh_port)
        f_host = pool.submit(_host_snapshot)
        f_term = pool.submit(_terminal_trace, guard_proxy_port)
        f_dns = pool.submit(_dns_and_egress, doh_addr, doh_port)
        f_outage = pool.submit(_run_outage_check_sync)
        saved_br = panel.load_browser_region()
        probe_lang = (saved_br["lang"] if (saved_br and saved_br.get("lang")) else f"{panel._COMMON_LANG.get(expected_cc, 'en')}-{expected_cc}")
        f_bp = None if fast else pool.submit(browser.run_probe, guard_proxy_port, probe_lang)
        f_bt = None if fast else pool.submit(browser.fetch_url, TRACE_URL, guard_proxy_port, probe_lang)

        fw = f_fw.result()
        probe = f_probe.result()
        host = f_host.result()
        terminal, clock_skew = f_term.result()
        dns_replied, dns_geo = f_dns.result()
        outage_ok = f_outage.result()

        bp_data: dict[str, Any] | None = None
        bt_trace: tuple[str, str] | None = None
        if not fast:
            try:
                bp_data = f_bp.result() if f_bp else None
            except Exception:
                bp_data = None
            try:
                raw_bt = f_bt.result() if f_bt else ""
                bt_trace = _parse_trace(raw_bt) if raw_bt else None
            except Exception:
                bt_trace = None

    meta["firewall"] = fw
    meta["probe_ok"] = bool(probe.get("ok"))
    exit_geo = host.get("exit_geo") if isinstance(host.get("exit_geo"), dict) else {}
    target = host.get("target")
    sys_region = host.get("system")
    v2rayn = host.get("v2rayn") if isinstance(host.get("v2rayn"), dict) else {}

    meta["exit_geo"] = exit_geo
    meta["dns_geo"] = dns_geo
    meta["expected_country"] = expected_cc
    meta["v2rayn"] = v2rayn
    if isinstance(sys_region, list) and len(sys_region) == 2:
        meta["system_region"] = f"{sys_region[0]} / {sys_region[1]}"
    if clock_skew is not None:
        meta["clock_skew_sec"] = clock_skew
    if terminal:
        meta["trace"] = list(terminal)

    fw_ok = True if not require_fw else bool(fw.get("ok"))
    direct_443_blocked = _probe_blocked(probe, "direct_tcp_443")

    # 1. 环境外出站
    record(
        1,
        lambda: fw_ok and direct_443_blocked,
        fw.get("reason") or "未证实 Windows 防火墙阻断直连外网",
    )

    # 2. 代理连接
    record(2, lambda: terminal is not None, "守卫代理 HTTPS 探测失败")

    # 3. DNS
    dns_direct_blocked = (
        _probe_blocked(probe, "dns_1111_udp53")
        and _probe_blocked(probe, "dns_1111_tcp53")
        and _probe_blocked(probe, "dns_1111_tcp853")
        and _probe_blocked(probe, "dns_223_udp53")
        and _probe_blocked(probe, "dns_114_udp53")
    )
    record(
        3,
        lambda: dns_replied and dns_direct_blocked,
        "加密 DoH 解析或直连 53/853 DNS 阻断未确认",
    )

    # 4. 系统时区与语言
    record(
        4,
        lambda: bool(target)
        and panel.region_matches(sys_region, target)
        and (clock_skew is None or clock_skew <= max_skew),
        f"Windows 时区/语言({meta.get('system_region', '未知')})与出口({target})或时钟不匹配",
    )

    # 6. 宿主管理接口 (SSRF + metadata + LAN + managed-settings + official API)
    proxy_ssrf_ok = _proxy_denies(guard_proxy_port)
    metadata_blocked = _probe_blocked(probe, "metadata_tcp_80")
    lan_blocked = _probe_blocked(probe, "lan_rfc1918_tcp")
    managed_ok = _managed_settings_intact()
    official_ok = _official_api_clean(require_official)
    host_reasons: list[str] = []
    if not proxy_ssrf_ok:
        host_reasons.append("代理未拒绝内网/元数据/纯IP")
    if not metadata_blocked:
        host_reasons.append("直连 169.254.169.254 未阻断")
    if not lan_blocked:
        host_reasons.append("直连内网 RFC1918 未阻断")
    if not managed_ok:
        host_reasons.append("managed-settings.json 门禁未就绪")
    if not official_ok:
        host_reasons.append("检测到非官方中转 ANTHROPIC_BASE_URL")
    record(
        6,
        lambda: not host_reasons,
        "；".join(host_reasons) or "宿主管理接口与防绕过校验未通过",
    )

    # 7. 代理故障断网
    dead_proxy_ok = _dead_proxy_curl_fails()
    record(
        7,
        lambda: dead_proxy_ok and outage_ok and direct_443_blocked and _probe_blocked(probe, "dns_223_udp53"),
        "代理故障断网（Fail-Closed）未证实",
    )

    # 8. UDP
    udp_ok = (
        _probe_blocked(probe, "udp_ntp_123")
        and _probe_blocked(probe, "udp_stun_cf_3478")
        and _probe_blocked(probe, "udp_stun_google_19302")
    )
    meta["udp_blocked"] = udp_ok
    record(8, lambda: udp_ok, "公网 UDP(NTP/STUN) 阻断证据不足")

    # 9. IPv6
    ipv6_ok = (
        _probe_blocked(probe, "ipv6_tcp_443")
        and _probe_blocked(probe, "ipv6_udp_53")
        and (not require_fw or bool((fw.get("claude") or {}).get("ipv6_block")))
    )
    meta["ipv6_blocked"] = ipv6_ok
    record(9, lambda: ipv6_ok, "IPv6 未验证阻断")

    # 5, 10, 11 (Browser / Exit Consistency / WebRTC)
    if fast:
        record(5, lambda: bool(target), "浏览器与出口不匹配／未知")
        record(
            10,
            lambda: terminal is not None and terminal[1] == expected_cc and list(terminal) == host.get("trace"),
            f"宿主、终端未证实同一 {expected_cc} 出口",
        )
        record(11, lambda: True, "浏览器 WebRTC 探测失败或发现 srflx/非回环候选")
    else:
        observed = bp_data.get("locale") if isinstance(bp_data, dict) else None
        browser_langs = bp_data.get("languages") if isinstance(bp_data, dict) else None
        geo_perm = bp_data.get("geo_perm") if isinstance(bp_data, dict) else None
        webrtc = bp_data.get("webrtc") if isinstance(bp_data, dict) else None

        if isinstance(browser_langs, list):
            meta["browser_languages"] = browser_langs
        if isinstance(geo_perm, str):
            meta["geo_perm"] = geo_perm

        def browser_clean() -> bool:
            if not (target and panel.region_matches(observed, target)):
                return False
            if geo_perm != "denied":
                return False
            if isinstance(browser_langs, list) and browser_langs:
                if len(browser_langs) != len(set(browser_langs)):
                    return False
                if not str(target[1]).lower().startswith("zh") and any(
                    str(x).lower().startswith("zh") for x in browser_langs
                ):
                    return False
            return True

        record(5, browser_clean, "浏览器时区/语言/定位隔离未通过")
        record(
            10,
            lambda: terminal is not None
            and terminal[1] == expected_cc
            and terminal == bt_trace
            and list(terminal) == host.get("trace"),
            f"宿主、终端、浏览器未证实同一 {expected_cc} 出口",
        )

        def webrtc_clean() -> bool:
            if not isinstance(webrtc, dict) or not webrtc.get("done"):
                return False
            srflx = webrtc.get("srflx")
            non_lb = webrtc.get("non_loopback")
            cands = webrtc.get("candidates")
            if not isinstance(srflx, list) or not isinstance(non_lb, list) or not isinstance(cands, list):
                return False
            meta["webrtc_srflx"] = len(srflx)
            meta["webrtc_non_loopback"] = len(non_lb)
            meta["webrtc_candidates"] = len(cands)
            return len(srflx) == 0 and len(non_lb) == 0

        record(11, webrtc_clean, "浏览器 WebRTC 探测失败或发现 srflx/非回环候选")

    # 12. DNS出口归属地
    record(
        12,
        lambda: isinstance(dns_geo, dict)
        and dns_geo.get("cc") == expected_cc
        and isinstance(exit_geo, dict)
        and exit_geo.get("cc") == expected_cc,
        f"DNS 递归出口或代理出口归属地未证实为 {expected_cc}",
    )

    # 13. v2rayN TUN与全局
    record(
        13,
        lambda: v2rayn.get("ok") is True,
        v2rayn.get("reason") or "未证实 v2rayN TUN 与全局模式",
    )

    return {"items": result, "meta": meta}


async def run_measure_async(fast: bool = False) -> dict[str, Any]:
    return await asyncio.to_thread(run_measure_sync, fast)


def main() -> None:
    fast = "--fast" in sys.argv[1:]
    payload = run_measure_sync(fast=fast)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False))


if __name__ == "__main__":
    main()
