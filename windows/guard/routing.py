"""Windows-native proxy discovery, v2rayN TUN+Global verification, DoH A-record resolution, and SSRF protection."""

from __future__ import annotations

import glob
import http.client
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from .config import load_config

V2RAYN_PORT = 10808
STASHBOX_PORT = 6960

_CACHE: dict[str, tuple[float, str]] = {}
_PROXY_CACHE: tuple[float, tuple[str, int] | None] = (0.0, None)
_NETS_CACHE: tuple[float, list[ipaddress.IPv4Network] | None] = (0.0, None)
_V2RAYN_CACHE: tuple[float, dict | None] = (0.0, None)
_V2RAYN_DIR: Path | None = None
_V2RAYN_LOCK = threading.Lock()
_DNS_LOCK = threading.Lock()
_SSL_CTX = ssl.create_default_context()
_DOH_CONN: http.client.HTTPConnection | None = None
_DOH_CONN_KEY: tuple | None = None
_DOH_ENDPOINTS = (
    ("cloudflare-dns.com", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("1.0.0.1", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("1.1.1.1", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("dns.google", "dns.google", "/resolve?name={host}&type=A"),
)
_LAST_DOH: tuple[str, str, str] | None = None

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _strict_v2rayn() -> bool:
    return bool(load_config()["proxy"]["strict_v2rayn"])


def _tcp_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_local_proxy(raw: str) -> tuple[str, int] | None:
    if not raw:
        return None
    raw = raw.replace("\r", "").strip()
    if not raw:
        return None
    if "=" in raw and "://" not in raw:
        chosen = ""
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("http="):
                chosen = part[5:].strip()
                break
            if part.startswith("https=") and not chosen:
                chosen = part[6:].strip()
        raw = chosen
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    u = urlsplit(raw)
    host = (u.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return None
    try:
        port = u.port
    except ValueError:
        return None
    if not port or not (1 <= port <= 65535):
        return None
    return ("127.0.0.1", port)


def _win_sys_proxy() -> tuple[str, int] | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            if int(enabled) != 1:
                return None
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
            return _parse_local_proxy(str(server))
    except OSError:
        return None


def _close_doh_conn() -> None:
    global _DOH_CONN, _DOH_CONN_KEY
    conn = _DOH_CONN
    _DOH_CONN = None
    _DOH_CONN_KEY = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def invalidate_proxy() -> None:
    global _PROXY_CACHE, _V2RAYN_CACHE
    _PROXY_CACHE = (0.0, None)
    _V2RAYN_CACHE = (0.0, None)
    _close_doh_conn()


def _running_v2rayn_dir() -> Path | None:
    if sys.platform != "win32":
        return None
    try:
        out = subprocess.check_output(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-Process -Name v2rayN -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Path)",
            ],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            text=True,
            creationflags=_CREATE_NO_WINDOW,
        ).strip()
        if out:
            p = Path(out).resolve().parent
            if (p / "guiConfigs" / "guiNConfig.json").is_file():
                return p
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _find_v2rayn_dir() -> Path | None:
    global _V2RAYN_DIR
    if _V2RAYN_DIR is not None and (_V2RAYN_DIR / "guiConfigs" / "guiNConfig.json").is_file():
        return _V2RAYN_DIR

    cfg = load_config()
    cfg_dir = str(cfg["proxy"].get("v2rayn_dir") or "").strip()
    patterns: list[str] = []
    if cfg_dir:
        patterns.append(cfg_dir)

    home = Path.home()
    patterns.extend([
        str(home / "Desktop" / "v2rayN*"),
        str(home / "Downloads" / "v2rayN*"),
        str(home / "AppData" / "Roaming" / "v2rayN*"),
        str(home / "AppData" / "Local" / "v2rayN*"),
        r"C:\v2rayN*",
        r"D:\v2rayN*",
        r"E:\v2rayN*",
        r"F:\v2rayN*",
        r"C:\Program Files*\v2rayN*",
        r"D:\*\v2rayN*",
    ])

    for pat in patterns:
        if not pat:
            continue
        for match in sorted(glob.glob(pat)):
            p = Path(match)
            if (p / "guiConfigs" / "guiNConfig.json").is_file():
                _V2RAYN_DIR = p
                return p

    proc_dir = _running_v2rayn_dir()
    if proc_dir is not None:
        _V2RAYN_DIR = proc_dir
        return proc_dir
    return None


def _windows_tun_up() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, ""
    netsh = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "netsh.exe")
    try:
        raw = subprocess.check_output(
            [netsh, "interface", "show", "interface"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return False, ""

    for enc in ("utf-8", "gbk", "cp936", "mbcs"):
        try:
            text = raw.decode(enc, "ignore")
        except LookupError:
            continue
        for line in text.splitlines():
            low = line.lower()
            if "singbox_tun" in low or "sing-tun" in low or "wintun" in low or "mihomo" in low:
                if ("connected" in low and "disconnected" not in low) or ("已连接" in line and "已断开" not in line):
                    parts = line.strip().split()
                    name = parts[-1] if parts else "singbox_tun"
                    return True, name
    return False, ""


def v2rayn_state(refresh: bool = False) -> dict:
    global _V2RAYN_CACHE
    now = time.monotonic()
    if not refresh and _V2RAYN_CACHE[1] is not None and now < _V2RAYN_CACHE[0]:
        return _V2RAYN_CACHE[1]
    with _V2RAYN_LOCK:
        now = time.monotonic()
        if not refresh and _V2RAYN_CACHE[1] is not None and now < _V2RAYN_CACHE[0]:
            return _V2RAYN_CACHE[1]
        return _v2rayn_state_locked(now)


def _v2rayn_state_locked(now: float) -> dict:
    global _V2RAYN_CACHE

    cfg = load_config()
    strict = bool(cfg["proxy"]["strict_v2rayn"])
    default_port = int(cfg["proxy"].get("v2rayn_port") or V2RAYN_PORT)

    info = {
        "strict": strict,
        "ok": False,
        "port": default_port,
        "port_open": False,
        "enable_tun": False,
        "tun_up": False,
        "tun_iface": "",
        "routing": "",
        "is_global": False,
        "reason": "",
    }
    if not strict:
        info["ok"] = True
        _V2RAYN_CACHE = (now + 30.0, info)
        return info

    vdir = _find_v2rayn_dir()
    if vdir is None:
        info["reason"] = "未找到 v2rayN 配置目录（可设 CLAUDE_V2RAYN_DIR 或在 config.toml 配置 v2rayn_dir）"
        _V2RAYN_CACHE = (now + 10.0, info)
        return info

    try:
        vcfg = json.loads((vdir / "guiConfigs" / "guiNConfig.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        info["reason"] = "无法读取 v2rayN guiNConfig.json"
        _V2RAYN_CACHE = (now + 10.0, info)
        return info

    inbounds = vcfg.get("Inbound") or []
    if inbounds and isinstance(inbounds[0], dict) and isinstance(inbounds[0].get("LocalPort"), int):
        info["port"] = int(inbounds[0]["LocalPort"])

    info["port_open"] = _tcp_open("127.0.0.1", info["port"])
    info["enable_tun"] = bool((vcfg.get("TunModeItem") or {}).get("EnableTun"))
    routing_id = str((vcfg.get("RoutingBasicItem") or {}).get("RoutingIndexId") or "")

    db_path = vdir / "guiConfigs" / "guiNDB.db"
    if db_path.is_file():
        try:
            db_uri = db_path.resolve().as_uri() + "?mode=ro"
            con = sqlite3.connect(db_uri, uri=True, timeout=1.5)
            try:
                row = None
                if routing_id:
                    row = con.execute("SELECT Remarks FROM RoutingItem WHERE Id = ?", (routing_id,)).fetchone()
                if not row:
                    try:
                        row = con.execute("SELECT Remarks FROM RoutingItem WHERE IsActive = 1 LIMIT 1").fetchone()
                    except sqlite3.Error:
                        row = None
                if row and row[0]:
                    info["routing"] = str(row[0])
            finally:
                con.close()
        except sqlite3.Error:
            pass

    rlow = info["routing"].lower()
    info["is_global"] = ("global" in rlow) or ("全局" in info["routing"])
    info["tun_up"], info["tun_iface"] = _windows_tun_up()

    reasons: list[str] = []
    if not info["port_open"]:
        reasons.append(f"v2rayN 端口 {info['port']} 未监听")
    if not info["enable_tun"]:
        reasons.append("v2rayN 配置未开启 TUN 模式")
    if not info["tun_up"]:
        reasons.append("Windows TUN 网卡(singbox_tun)未连接")
    if not info["is_global"]:
        cur = info["routing"] or "未知"
        reasons.append(f"v2rayN 路由非全局（当前：{cur}）")

    info["ok"] = not reasons
    info["reason"] = "；".join(reasons)
    _V2RAYN_CACHE = (now + (15.0 if info["ok"] else 3.0), info)
    return info


def active_proxy(refresh: bool = False) -> tuple[str, int]:
    global _PROXY_CACHE
    now = time.monotonic()
    if not refresh and _PROXY_CACHE[1] is not None and now < _PROXY_CACHE[0]:
        return _PROXY_CACHE[1]

    if _strict_v2rayn():
        st = v2rayn_state(refresh=refresh)
        cand = ("127.0.0.1", int(st["port"]))
        if st["port_open"]:
            _PROXY_CACHE = (now + 60.0, cand)
            return cand
        invalidate_proxy()
        raise OSError(f"v2rayN proxy ({cand[1]}) unavailable")

    guard_port = int(load_config()["proxy"].get("guard_proxy_port") or 18960)
    candidates: list[tuple[str, int]] = []
    win = _win_sys_proxy()
    if win and win[1] != guard_port:
        candidates.append(win)
    for port in (V2RAYN_PORT, STASHBOX_PORT, 7897, 7890):
        c = ("127.0.0.1", port)
        if c[1] != guard_port and c not in candidates:
            candidates.append(c)
    for env_key in ("https_proxy", "http_proxy", "HTTPS_PROXY", "HTTP_PROXY"):
        c = _parse_local_proxy(os.environ.get(env_key, ""))
        if c and c[1] != guard_port and c not in candidates:
            candidates.append(c)

    for cand in candidates:
        if _tcp_open(*cand):
            _PROXY_CACHE = (now + 60.0, cand)
            return cand

    invalidate_proxy()
    raise OSError("no active local proxy available")


def proxy_label(proxy: tuple[str, int] | None = None) -> str:
    if proxy is None:
        proxy = active_proxy()
    port = proxy[1]
    if port == V2RAYN_PORT:
        return f"v2rayN ({port})"
    if port == STASHBOX_PORT:
        return f"Stashbox ({port})"
    return f"本地代理 ({port})"


def tunnel(ip: str, host: str, path: str, timeout: float = 8.0) -> bytes:
    proxy = active_proxy()
    conn = http.client.HTTPConnection(*proxy, timeout=timeout)
    try:
        conn.set_tunnel(ip, 443)
        conn.connect()
        conn.sock = _SSL_CTX.wrap_socket(conn.sock, server_hostname=host)
        accept = "application/dns-json" if ("/dns-query?" in path or "/resolve?" in path) else "*/*"
        conn.request("GET", path, headers={"Host": host, "Accept": accept})
        r = conn.getresponse()
        if r.status != 200:
            raise ValueError(f"upstream HTTP status {r.status}")
        data = r.read(65537)
        if len(data) > 65536:
            raise ValueError("oversize reply")
        return data
    except OSError:
        invalidate_proxy()
        raise
    finally:
        conn.close()


def _doh_json(connect_target: str, sni_host: str, path: str, timeout: float = 6.0) -> dict:
    global _DOH_CONN, _DOH_CONN_KEY
    proxy = active_proxy()
    key = (proxy, connect_target, sni_host)
    for attempt in range(2):
        if _DOH_CONN is None or _DOH_CONN_KEY != key:
            _close_doh_conn()
            conn = http.client.HTTPConnection(*proxy, timeout=timeout)
            try:
                conn.set_tunnel(connect_target, 443)
                conn.connect()
                conn.sock = _SSL_CTX.wrap_socket(conn.sock, server_hostname=sni_host)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                if isinstance(sys.exc_info()[1], OSError):
                    invalidate_proxy()
                raise
            _DOH_CONN = conn
            _DOH_CONN_KEY = key
        try:
            _DOH_CONN.request(
                "GET",
                path,
                headers={
                    "Host": sni_host,
                    "Accept": "application/dns-json",
                    "Connection": "keep-alive",
                },
            )
            r = _DOH_CONN.getresponse()
            if r.status != 200:
                _close_doh_conn()
                raise ValueError(f"upstream HTTP status {r.status}")
            data = r.read(65537)
            if len(data) > 65536:
                _close_doh_conn()
                raise ValueError("oversize reply")
            if r.will_close:
                _close_doh_conn()
            return json.loads(data)
        except (OSError, http.client.HTTPException):
            _close_doh_conn()
            if attempt == 1:
                invalidate_proxy()
                raise
    raise OSError("DoH request failed")


def _parse_ipconfig_networks(raw: bytes) -> list[ipaddress.IPv4Network]:
    """Parse IPv4 interface networks from Windows ipconfig output (EN UTF-8 and ZH GBK/cp936)."""
    found: list[ipaddress.IPv4Network] = []
    for enc in ("utf-8", "gbk", "cp936", "mbcs"):
        try:
            text = raw.decode(enc, "ignore")
        except LookupError:
            continue
        cur_ip: str | None = None
        for line in text.splitlines():
            m_ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            if not m_ip:
                continue
            addr = m_ip.group(1)
            low = line.lower()
            if "ipv4" in low:
                cur_ip = addr
            elif cur_ip and ("mask" in low or "掩码" in line):
                try:
                    net = ipaddress.IPv4Network(f"{cur_ip}/{addr}", strict=False)
                    if net not in found:
                        found.append(net)
                except ValueError:
                    pass
                cur_ip = None
    return found


def local_networks() -> list[ipaddress.IPv4Network]:
    """Collect locally assigned IPv4 interface networks to block host-network SSRF."""
    global _NETS_CACHE
    now = time.monotonic()
    if _NETS_CACHE[1] is not None and now < _NETS_CACHE[0]:
        return _NETS_CACHE[1]

    result: list[ipaddress.IPv4Network] = [
        ipaddress.IPv4Network("127.0.0.0/8"),
        ipaddress.IPv4Network("169.254.0.0/16"),
    ]
    if sys.platform == "win32":
        try:
            ipconfig = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ipconfig.exe")
            raw = subprocess.check_output(
                [ipconfig],
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                creationflags=_CREATE_NO_WINDOW,
            )
            for net in _parse_ipconfig_networks(raw):
                if net not in result:
                    result.append(net)
        except (OSError, subprocess.SubprocessError):
            pass

    _NETS_CACHE = (now + 60.0, result)
    return result


def destination(name: bytes | str) -> str:
    host = (name.decode("ascii") if isinstance(name, bytes) else name).lower()
    if len(host) > 253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
        raise ValueError("DNS hostname required")
    if host.endswith((".localhost", ".local", ".internal", ".home.arpa", ".test", ".invalid", ".onion")):
        raise ValueError("private hostname")

    entry = _CACHE.get(host)
    if entry and time.monotonic() < entry[0]:
        if any(ipaddress.IPv4Address(entry[1]) in network for network in local_networks()):
            raise ValueError("destination on host network")
        return entry[1]

    with _DNS_LOCK:
        entry = _CACHE.get(host)
        if entry and time.monotonic() < entry[0]:
            if any(ipaddress.IPv4Address(entry[1]) in network for network in local_networks()):
                raise ValueError("destination on host network")
            return entry[1]

        global _LAST_DOH
        endpoints = _DOH_ENDPOINTS
        if _LAST_DOH in _DOH_ENDPOINTS:
            endpoints = (_LAST_DOH,) + tuple(e for e in _DOH_ENDPOINTS if e != _LAST_DOH)

        last_err: Exception | None = None
        answer = None
        for connect_target, sni_host, path_tmpl in endpoints:
            try:
                answer = _doh_json(connect_target, sni_host, path_tmpl.format(host=quote(host)))
                _LAST_DOH = (connect_target, sni_host, path_tmpl)
                break
            except (OSError, ValueError, http.client.HTTPException) as exc:
                last_err = exc

        if answer is None:
            raise last_err or OSError("DoH bootstrap failed")

        records = [r for r in answer.get("Answer", []) if r.get("type") == 1]
        if answer.get("Status") != 0 or not records:
            raise ValueError("no public address")

        ips = [ipaddress.IPv4Address(r["data"]) for r in records]
        nets = local_networks()
        if any(
            not ip.is_global or ip.is_multicast or ip.is_reserved or any(ip in net for net in nets)
            for ip in ips
        ):
            raise ValueError("non-public destination")

        if len(_CACHE) > 256:
            _CACHE.clear()
        ttl = min(300, max(60, min(int(r.get("TTL", 60)) for r in records)))
        _CACHE[host] = (time.monotonic() + ttl, str(ips[0]))
        return str(ips[0])


def prefetch_dns(hosts: tuple[str, ...] | list[str]) -> None:
    for h in hosts:
        try:
            destination(h)
        except Exception:
            pass
