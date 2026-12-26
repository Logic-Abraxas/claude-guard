import asyncio
import glob
import http.client
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import ssl
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

V2RAYN_PORT = 10808
STASHBOX_PORT = 6960
PROXY = ("127.0.0.1", V2RAYN_PORT)
STRICT_V2RAYN = os.environ.get("CLAUDE_GUARD_ALLOW_OTHER_PROXY", "") != "1"


def _load_cfg():
    try:
        guard_dir = str(Path(__file__).resolve().parent)
        if guard_dir not in sys.path:
            sys.path.insert(0, guard_dir)
        import config
        return config.load_config()
    except Exception:
        return {
            "proxy": {
                "strict_v2rayn": os.environ.get("CLAUDE_GUARD_ALLOW_OTHER_PROXY", "") != "1",
                "v2rayn_port": V2RAYN_PORT,
                "v2rayn_dir": os.environ.get("CLAUDE_V2RAYN_DIR", "").strip(),
                "fallback_ports": [V2RAYN_PORT, 7897, 7890, STASHBOX_PORT],
            }
        }


def _strict_v2rayn():
    return bool(_load_cfg()["proxy"].get("strict_v2rayn", True))
_CACHE = {}
_PROXY_CACHE = (0.0, None)
_NETS_CACHE = (0.0, None)
_V2RAYN_CACHE = (0.0, None)
_V2RAYN_DIR = None
_V2RAYN_LOCK = threading.Lock()
_DNS_LOCK = threading.Lock()
_SSL_CTX = ssl.create_default_context()
_DOH_CONN = None
_DOH_CONN_KEY = None
_DOH_ENDPOINTS = (
    ("cloudflare-dns.com", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("1.0.0.1", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("1.1.1.1", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("dns.google", "dns.google", "/resolve?name={host}&type=A"),
)
_LAST_DOH = None


def _tcp_open(host, port, timeout=0.35):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_local_proxy(raw):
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


def _win_sys_proxy():
    reg_exe = "/mnt/c/Windows/System32/reg.exe"
    if not os.access(reg_exe, os.X_OK):
        return None
    try:
        out = subprocess.check_output(
            [reg_exe, "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    enabled = False
    server = ""
    for line in out.splitlines():
        line = line.replace("\r", "")
        if "ProxyEnable" in line and "REG_DWORD" in line:
            val = line.split("REG_DWORD", 1)[1].strip().lower()
            enabled = val in ("0x1", "1")
        elif "ProxyServer" in line and "REG_SZ" in line:
            server = line.split("REG_SZ", 1)[1].strip()
    if not enabled:
        return None
    return _parse_local_proxy(server)


def _close_doh_conn():
    global _DOH_CONN, _DOH_CONN_KEY
    conn = _DOH_CONN
    _DOH_CONN = None
    _DOH_CONN_KEY = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def invalidate_proxy():
    global _PROXY_CACHE, _V2RAYN_CACHE
    _PROXY_CACHE = (0.0, None)
    _V2RAYN_CACHE = (0.0, None)
    _close_doh_conn()


def _find_v2rayn_dir():
    global _V2RAYN_DIR
    cfg_dir = str(_load_cfg()["proxy"].get("v2rayn_dir") or "").strip()
    if cfg_dir:
        p = Path(cfg_dir)
        if (p / "guiConfigs/guiNConfig.json").is_file():
            return p
    if _V2RAYN_DIR is not None and (_V2RAYN_DIR / "guiConfigs/guiNConfig.json").is_file():
        return _V2RAYN_DIR
    env_dir = os.environ.get("CLAUDE_V2RAYN_DIR", "").strip()
    patterns = [env_dir] if env_dir else []
    patterns.extend([
        "/mnt/c/Users/*/Desktop/v2rayN*",
        "/mnt/c/Users/*/Downloads/v2rayN*",
        "/mnt/c/Users/*/AppData/Roaming/v2rayN*",
        "/mnt/c/v2rayN*",
        "/mnt/d/v2rayN*",
        "/mnt/c/Program Files*/v2rayN*",
    ])
    for pat in patterns:
        if not pat:
            continue
        for match in sorted(glob.glob(pat)):
            p = Path(match)
            if (p / "guiConfigs/guiNConfig.json").is_file():
                _V2RAYN_DIR = p
                return p
    return None


def _windows_tun_up():
    netsh = "/mnt/c/Windows/System32/netsh.exe"
    if not os.access(netsh, os.X_OK):
        return False, ""
    try:
        raw = subprocess.check_output(
            [netsh, "interface", "show", "interface"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return False, ""
    for enc in ("utf-8", "gbk"):
        text = raw.decode(enc, "ignore")
        for line in text.splitlines():
            low = line.lower()
            if "singbox_tun" in low or "sing-tun" in low or "wintun" in low:
                if ("connected" in low and "disconnected" not in low) or ("已连接" in line and "已断开" not in line):
                    name = line.strip().split()[-1]
                    return True, name
    return False, ""


def v2rayn_state(refresh=False):
    global _V2RAYN_CACHE
    now = time.monotonic()
    if not refresh and _V2RAYN_CACHE[1] is not None and now < _V2RAYN_CACHE[0]:
        return _V2RAYN_CACHE[1]
    with _V2RAYN_LOCK:
        now = time.monotonic()
        if not refresh and _V2RAYN_CACHE[1] is not None and now < _V2RAYN_CACHE[0]:
            return _V2RAYN_CACHE[1]
        return _v2rayn_state_locked(now)


_PORT_LABELS = {
    10808: "v2rayN",
    10809: "v2rayN",
    7897: "Clash Verge",
    7890: "Clash/Mihomo",
    7891: "Clash/Mihomo",
    6960: "Stashbox",
    2080: "NekoBox/NekoRay",
    12334: "Hiddify",
    20171: "v2rayA",
    8889: "本地代理",
    1080: "本地代理",
}
_DISCOVERED_LABELS = {}


def _extract_yaml_port(path, keys=("verge_mixed_port", "mixed-port", "port")):
    try:
        text = Path(path).read_text(encoding="utf-8-sig", errors="ignore")[:65536]
    except OSError:
        return None
    for key in keys:
        m = re.search(rf"(?m)^\s*{re.escape(key)}\s*:\s*['\"]?(\d{{2,5}})['\"]?", text)
        if m:
            port = int(m.group(1))
            if 1 <= port <= 65535:
                return port
    return None


def _extract_hiddify_port(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    for ib in data.get("inbounds") or []:
        if isinstance(ib, dict) and ib.get("type") in ("mixed", "http"):
            p = ib.get("listen_port")
            if isinstance(p, int) and 1 <= p <= 65535:
                return p
    return None


def discover_client_proxies():
    """Auto-read local proxy ports from popular proxy client config files (Windows host + WSL Linux)."""
    found = []
    seen = set()

    def add(port, label):
        if port and 1 <= int(port) <= 65535 and int(port) not in seen:
            seen.add(int(port))
            found.append((int(port), label))
            _DISCOVERED_LABELS[int(port)] = label

    win_roaming = sorted(glob.glob("/mnt/c/Users/*/AppData/Roaming"))
    win_homes = sorted(glob.glob("/mnt/c/Users/*"))
    lin_home = Path.home()

    yaml_specs = [
        ("Clash Verge", [Path(r) / "io.github.clash-verge-rev.clash-verge-rev" / name for r in win_roaming for name in ("verge.yaml", "clash-verge.yaml", "config.yaml")]
         + [lin_home / ".config/clash-verge/verge.yaml", lin_home / ".local/share/io.github.clash-verge-rev.clash-verge-rev/verge.yaml"]),
        ("Mihomo Party", [Path(r) / "mihomo-party" / name for r in win_roaming for name in ("config.yaml", "work/config.yaml")]
         + [lin_home / ".config/mihomo-party/config.yaml"]),
        ("Clash Nyanpasu", [Path(r) / "clash-nyanpasu/clash-config.yaml" for r in win_roaming]),
        ("FlClash", [Path(r) / "com.follow/clash/config.yaml" for r in win_roaming]),
        ("Clash/Mihomo", [Path(h) / ".config/clash/config.yaml" for h in win_homes]
         + [lin_home / ".config/clash/config.yaml", lin_home / ".config/mihomo/config.yaml"]),
    ]
    for label, paths in yaml_specs:
        for p in paths:
            if p.is_file():
                port = _extract_yaml_port(p)
                if port:
                    add(port, label)
                    break

    for r in win_roaming:
        hp = Path(r) / "app.hiddify.com/hiddify/current-config.json"
        if hp.is_file():
            port = _extract_hiddify_port(hp)
            if port:
                add(port, "Hiddify")
                break

    return found


def _discover_any_proxy(cfg):
    candidates = []

    def add(cand, label=None):
        if not cand or cand in candidates:
            return
        candidates.append(cand)
        if label:
            _DISCOVERED_LABELS[cand[1]] = label

    win = _win_sys_proxy()
    if win:
        add(win, _PORT_LABELS.get(win[1], "系统代理"))
    for port, label in discover_client_proxies():
        add(("127.0.0.1", port), label)
    fallback_ports = cfg["proxy"].get("fallback_ports") or [V2RAYN_PORT, 7897, 7890, 7891, STASHBOX_PORT, 10809, 2080, 12334, 20171, 1080, 8889]
    for port in fallback_ports:
        add(("127.0.0.1", int(port)))
    for env_key in ("https_proxy", "http_proxy", "HTTPS_PROXY", "HTTP_PROXY"):
        c = _parse_local_proxy(os.environ.get(env_key, ""))
        if c:
            add(c)

    for cand in candidates:
        if _tcp_open(*cand):
            return cand, proxy_label(cand)
    return None, ""


def _v2rayn_state_locked(now):
    global _V2RAYN_CACHE
    cfg = _load_cfg()
    mode = str(cfg["proxy"].get("mode") or ("v2rayn" if cfg["proxy"].get("strict_v2rayn", True) else "any")).lower()
    if cfg["proxy"].get("strict_v2rayn") is False:
        mode = "any"
    default_port = int(cfg["proxy"].get("v2rayn_port") or V2RAYN_PORT)

    vdir = _find_v2rayn_dir() if mode in ("auto", "v2rayn") else None
    strict = (mode == "v2rayn") or (mode == "auto" and vdir is not None)

    info = {
        "strict": strict,
        "mode": mode,
        "ok": False,
        "port": default_port,
        "client": "",
        "port_open": False,
        "enable_tun": False,
        "tun_up": False,
        "tun_iface": "",
        "routing": "",
        "is_global": False,
        "reason": "",
    }
    if not strict:
        cand, label = _discover_any_proxy(cfg)
        if cand:
            info["ok"] = True
            info["port"] = cand[1]
            info["port_open"] = True
            info["client"] = label
        else:
            info["reason"] = "未检测到运行中的本地代理端口（已自动扫描系统代理、Clash Verge、Mihomo、FlClash、Hiddify、NekoBox、v2rayN 等）"
        _V2RAYN_CACHE = (now + (15.0 if info["ok"] else 3.0), info)
        return info

    if vdir is None:
        info["reason"] = "未找到 v2rayN 配置目录（可设 CLAUDE_V2RAYN_DIR，或运行 claude-guard config set proxy.mode any 使用其他代理）"
        _V2RAYN_CACHE = (now + 10.0, info)
        return info

    try:
        vcfg = json.loads((vdir / "guiConfigs/guiNConfig.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        info["reason"] = "无法读取 v2rayN guiNConfig.json"
        _V2RAYN_CACHE = (now + 10.0, info)
        return info

    inbounds = vcfg.get("Inbound") or []
    if inbounds and isinstance(inbounds[0], dict) and isinstance(inbounds[0].get("LocalPort"), int):
        info["port"] = inbounds[0]["LocalPort"]
    info["client"] = f"v2rayN ({info['port']})"

    info["port_open"] = _tcp_open("127.0.0.1", info["port"])
    info["enable_tun"] = bool((vcfg.get("TunModeItem") or {}).get("EnableTun"))
    routing_id = str((vcfg.get("RoutingBasicItem") or {}).get("RoutingIndexId") or "")

    db_path = vdir / "guiConfigs/guiNDB.db"
    if db_path.is_file():
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.5)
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

    reasons = []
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


def active_proxy(refresh=False):
    global _PROXY_CACHE
    now = time.monotonic()
    if not refresh and _PROXY_CACHE[1] is not None and now < _PROXY_CACHE[0]:
        return _PROXY_CACHE[1]

    cfg = _load_cfg()
    st = v2rayn_state(refresh=refresh)
    if st.get("strict"):
        cand = ("127.0.0.1", st["port"])
        if st["port_open"]:
            _PROXY_CACHE = (now + 60.0, cand)
            return cand
        invalidate_proxy()
        raise OSError(f"v2rayN proxy ({cand[1]}) unavailable")

    cand, _label = _discover_any_proxy(cfg)
    if cand:
        _PROXY_CACHE = (now + 60.0, cand)
        return cand

    invalidate_proxy()
    raise OSError("no active local proxy available")


def proxy_label(proxy=None):
    if proxy is None:
        proxy = active_proxy()
    port = proxy[1]
    if port in _DISCOVERED_LABELS:
        return f"{_DISCOVERED_LABELS[port]} ({port})"
    if port in _PORT_LABELS:
        return f"{_PORT_LABELS[port]} ({port})"
    return f"本地代理 ({port})"


# Keep bootstrap independent of the DNS service being protected.
def tunnel(ip, host, path, timeout=8):
    proxy = active_proxy()
    conn = http.client.HTTPConnection(*proxy, timeout=timeout)
    proxy_connected = False
    try:
        conn.set_tunnel(ip, 443)
        conn.connect()
        proxy_connected = True
        conn.sock = _SSL_CTX.wrap_socket(conn.sock, server_hostname=host)
        conn.request("GET", path, headers={"Host":host,"Accept":("application/dns-json" if ("/dns-query?" in path or "/resolve?" in path) else "*/*")})
        r=conn.getresponse()
        if r.status != 200:
            raise ValueError("upstream HTTP status")
        data=r.read(65537)
        if len(data)>65536:
            raise ValueError("oversize reply")
        return data
    except OSError:
        if not proxy_connected:
            invalidate_proxy()
        raise
    finally:
        conn.close()


def _doh_json(connect_target, sni_host, path, timeout=6):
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
                raise ValueError("upstream HTTP status")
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

def local_networks():
    # Include addresses on locally connected networks even if they use
    # globally routable space in the host's network configuration.
    global _NETS_CACHE
    now = time.monotonic()
    if _NETS_CACHE[1] is not None and now < _NETS_CACHE[0]:
        return _NETS_CACHE[1]
    proc = subprocess.Popen(
        ["/usr/sbin/ip", "-j", "-4", "addr", "show"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        raw, _ = proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1)
        except (subprocess.TimeoutExpired, OSError):
            pass
        raise TimeoutError("ip addr show timed out")
    if proc.returncode != 0:
        raise OSError(f"ip addr show failed ({proc.returncode})")
    result=[]
    data=json.loads(raw)
    for iface in data:
        for addr in iface.get("addr_info",[]):
            result.append(ipaddress.ip_network((addr["local"],addr["prefixlen"]),strict=False))
    _NETS_CACHE = (now + 60.0, result)
    return result

def destination(name):
    host=name.decode("ascii").lower()
    if len(host)>253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",host):
        raise ValueError("DNS hostname required")
    if host.endswith((".localhost",".local",".internal",".home.arpa",".test",".invalid",".onion")):
        raise ValueError("private hostname")
    entry=_CACHE.get(host)
    if entry and time.monotonic()<entry[0]:
        if any(ipaddress.IPv4Address(entry[1]) in network for network in local_networks()):
            raise ValueError("destination on host network")
        return entry[1]
    with _DNS_LOCK:
        entry=_CACHE.get(host)
        if entry and time.monotonic()<entry[0]:
            if any(ipaddress.IPv4Address(entry[1]) in network for network in local_networks()):
                raise ValueError("destination on host network")
            return entry[1]
        global _LAST_DOH
        endpoints = _DOH_ENDPOINTS
        if _LAST_DOH in _DOH_ENDPOINTS:
            endpoints = (_LAST_DOH,) + tuple(e for e in _DOH_ENDPOINTS if e != _LAST_DOH)
        last_err = None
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
        records=[r for r in answer.get("Answer",[]) if r.get("type")==1]
        if answer.get("Status") != 0 or not records:
            raise ValueError("no public address")
        ips=[ipaddress.IPv4Address(r["data"]) for r in records]
        nets=local_networks()
        if any(not ip.is_global or ip.is_multicast or ip.is_reserved or any(ip in net for net in nets) for ip in ips):
            raise ValueError("non-public destination")
        if len(_CACHE)>256:
            _CACHE.clear()
        _CACHE[host]=(time.monotonic()+min(300,max(60,min(int(r["TTL"]) for r in records))),str(ips[0]))
        return str(ips[0])


def prefetch_dns(hosts):
    for h in hosts:
        try:
            destination(h.encode("ascii") if isinstance(h, str) else h)
        except Exception:
            pass
