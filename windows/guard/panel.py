"""Exit IP geography lookup and Windows system timezone/locale inspection & alignment."""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from .config import iana_to_windows_tz, timezones_equivalent, windows_tz_to_iana
from .routing import destination, prefetch_dns, proxy_label, tunnel, v2rayn_state

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_geo_cache: dict[tuple[str, str], tuple[float, tuple[str, str]]] = {}
_ip_geo_cache: dict[str, tuple[float, dict[str, Any]]] = {}

_COMMON_LANG = {
    "US": "en", "GB": "en", "CA": "en", "AU": "en", "NZ": "en", "SG": "en",
    "IE": "en", "JP": "ja", "KR": "ko", "DE": "de", "FR": "fr", "NL": "nl",
    "ES": "es", "IT": "it", "SE": "sv", "CH": "de", "CN": "zh", "TW": "zh", "HK": "zh",
}


def ip_geo(ip: str) -> dict[str, Any]:
    addr = ipaddress.IPv4Address(str(ip))
    if not addr.is_global:
        raise ValueError("non-global IP")
    key = str(addr)
    old = _ip_geo_cache.get(key)
    if old and time.monotonic() - old[0] < 600:
        return old[1]

    service = "ipwho.is"
    loc = json.loads(tunnel(destination(service), service, "/" + key))
    cc = str(loc.get("country_code") or "")
    if not loc.get("success") or loc.get("ip") != key or not re.fullmatch(r"[A-Z]{2}", cc):
        raise ValueError("unverified geography")
    tz = str((loc.get("timezone") or {}).get("id") or "")
    if not tz or "/" not in tz:
        raise ValueError("invalid timezone")

    info = {
        "ip": key,
        "cc": cc,
        "country": str(loc.get("country") or ""),
        "region": str(loc.get("region") or ""),
        "city": str(loc.get("city") or ""),
        "tz": tz,
        "isp": str((loc.get("connection") or {}).get("isp") or ""),
    }
    if len(_ip_geo_cache) > 128:
        _ip_geo_cache.clear()
    _ip_geo_cache[key] = (time.monotonic(), info)
    return info


def locate(ip: str, cc: str) -> tuple[str, str]:
    key = (str(ip), cc)
    old = _geo_cache.get(key)
    if old and time.monotonic() - old[0] < 600:
        return old[1]
    info = ip_geo(ip)
    if cc != info["cc"] or not re.fullmatch(r"[A-Z]{2}", cc):
        raise ValueError("unverified geography")
    zone = info["tz"]
    lang = _COMMON_LANG.get(cc, "en")
    pair = (zone, f"{lang}-{cc}")
    if len(_geo_cache) > 128:
        _geo_cache.clear()
    _geo_cache[key] = (time.monotonic(), pair)
    return pair


def geo(api: str = "https://api.anthropic.com") -> tuple[tuple[str, str] | None, str]:
    threading.Thread(target=lambda: v2rayn_state(refresh=True), daemon=True).start()
    try:
        ref_source = proxy_label() + " 参考出口"
    except Exception:
        ref_source = "代理参考出口"
    api_host = urlsplit(api).hostname or "api.anthropic.com"
    domains = [(api_host, "API 域名"), ("www.cloudflare.com", ref_source)]
    prefetched = False
    for host, source in domains:
        try:
            ip_dst = destination(host)
            if not prefetched:
                prefetched = True
                threading.Thread(target=prefetch_dns, args=(("ipwho.is", "www.cloudflare.com"),), daemon=True).start()
            trace_body = tunnel(ip_dst, host, "/cdn-cgi/trace").decode("utf-8", "ignore")
            fields = dict(s.split("=", 1) for s in trace_body.splitlines() if "=" in s)
            ip = ipaddress.IPv4Address(fields["ip"])
            if not ip.is_global:
                continue
            return locate(str(ip), fields["loc"]), f"{source} {ip} ({fields['loc']}，语言按地区推定)"
        except Exception:
            continue
    return None, "出口未知"


def windows_timezone_id() -> str:
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            ) as key:
                tz_name, _ = winreg.QueryValueEx(key, "TimeZoneKeyName")
                if tz_name:
                    return str(tz_name).strip()
        except OSError:
            pass
        try:
            tzutil = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tzutil.exe")
            return subprocess.check_output(
                [tzutil, "/g"],
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                text=True,
                creationflags=_CREATE_NO_WINDOW,
            ).strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return "UTC"


def windows_user_locale() -> str:
    if sys.platform == "win32":
        try:
            buf = ctypes.create_unicode_buffer(85)
            length = ctypes.windll.kernel32.GetUserDefaultLocaleName(buf, len(buf))
            if length > 0 and buf.value:
                return buf.value
        except Exception:
            pass
    return "en-US"


def windows_system_region() -> tuple[str, str, str]:
    """Return (iana_tz, locale_tag, win_tz_id)."""
    win_tz = windows_timezone_id()
    iana_tz = windows_tz_to_iana(win_tz) or win_tz
    lang = windows_user_locale()
    return iana_tz, lang, win_tz


def region_matches(observed: tuple[str, str] | list[str] | None, target: tuple[str, str] | list[str] | None) -> bool:
    if not observed or not target or len(observed) < 2 or len(target) < 2:
        return False
    return timezones_equivalent(observed[0], target[0]) and observed[1].lower() == target[1].lower()


def sync_windows_timezone(target_iana: str) -> tuple[bool, str]:
    """Set Windows system timezone using tzutil /s when explicitly requested."""
    win_tz = iana_to_windows_tz(target_iana)
    if not win_tz:
        return False, f"未找到 {target_iana} 对应的 Windows 时区名称"
    tzutil = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tzutil.exe")
    try:
        res = subprocess.run(
            [tzutil, "/s", win_tz],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
        if res.returncode == 0:
            return True, f"已同步 Windows 时区为 {win_tz} ({target_iana})"
        err = (res.stderr or res.stdout or "").strip()
        return False, f"tzutil 失败 (rc={res.returncode}): {err}"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
