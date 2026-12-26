"""Exit IP geography lookup and Windows system timezone/locale/browser inspection & alignment."""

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
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import iana_to_windows_tz, timezones_equivalent, user_state_dir, windows_tz_to_iana
from .routing import destination, prefetch_dns, proxy_label, tunnel, v2rayn_state

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_geo_cache: dict[tuple[str, str], tuple[float, tuple[str, str]]] = {}
_ip_geo_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_IP_GEO_TTL_SEC = 21600.0
_IP_GEO_STALE_MAX_SEC = 86400.0

_COMMON_LANG = {
    "US": "en", "GB": "en", "CA": "en", "AU": "en", "NZ": "en", "SG": "en",
    "IE": "en", "JP": "ja", "KR": "ko", "DE": "de", "FR": "fr", "NL": "nl",
    "ES": "es", "IT": "it", "SE": "sv", "CH": "de", "CN": "zh", "TW": "zh", "HK": "zh",
}


def _parse_ipinfo(key: str, loc: dict[str, Any]) -> dict[str, Any]:
    cc = str(loc.get("country") or "").strip().upper()
    if loc.get("ip") != key or not re.fullmatch(r"[A-Z]{2}", cc):
        raise ValueError("unverified ipinfo geography")
    tz = str(loc.get("timezone") or "").strip()
    if not tz or "/" not in tz:
        raise ValueError("invalid timezone")
    return {
        "ip": key,
        "cc": cc,
        "country": cc,
        "region": str(loc.get("region") or ""),
        "city": str(loc.get("city") or ""),
        "tz": tz,
        "isp": str(loc.get("org") or ""),
    }


def _parse_ipwho(key: str, loc: dict[str, Any]) -> dict[str, Any]:
    cc = str(loc.get("country_code") or "").strip().upper()
    if not loc.get("success") or loc.get("ip") != key or not re.fullmatch(r"[A-Z]{2}", cc):
        raise ValueError("unverified ipwho geography")
    tz = str((loc.get("timezone") or {}).get("id") or "").strip()
    if not tz or "/" not in tz:
        raise ValueError("invalid timezone")
    return {
        "ip": key,
        "cc": cc,
        "country": str(loc.get("country") or ""),
        "region": str(loc.get("region") or ""),
        "city": str(loc.get("city") or ""),
        "tz": tz,
        "isp": str((loc.get("connection") or {}).get("isp") or ""),
    }


def ip_geo(ip: str) -> dict[str, Any]:
    addr = ipaddress.IPv4Address(str(ip))
    if not addr.is_global:
        raise ValueError("non-global IP")
    key = str(addr)
    now = time.monotonic()
    old = _ip_geo_cache.get(key)
    if old and now - old[0] < _IP_GEO_TTL_SEC:
        return old[1]

    last_err: Exception | None = None
    providers = (
        ("ipinfo.io", f"/{key}/json", _parse_ipinfo),
        ("ipwho.is", f"/{key}", _parse_ipwho),
    )
    for service, path, parser in providers:
        try:
            loc = json.loads(tunnel(destination(service), service, path, timeout=8.0))
            info = parser(key, loc)
            if len(_ip_geo_cache) > 128:
                _ip_geo_cache.clear()
            _ip_geo_cache[key] = (time.monotonic(), info)
            return info
        except Exception as exc:
            last_err = exc
            continue
    if old and now - old[0] < _IP_GEO_STALE_MAX_SEC:
        return old[1]
    raise last_err or ValueError("unverified geography")


def locate(ip: str, cc: str) -> tuple[str, str]:
    key = (str(ip), cc)
    old = _geo_cache.get(key)
    if old and time.monotonic() - old[0] < _IP_GEO_TTL_SEC:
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
                threading.Thread(target=prefetch_dns, args=(("ipinfo.io", "ipwho.is", "www.cloudflare.com"),), daemon=True).start()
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
        # Read live registry first so long-running daemon processes observe
        # immediate Set-Culture / LocaleName changes without restarting.
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\International") as key:
                loc_name, _ = winreg.QueryValueEx(key, "LocaleName")
                if loc_name and re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]+)+", str(loc_name).strip()):
                    return str(loc_name).strip()
        except OSError:
            pass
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


def browser_region_state_path() -> Path:
    return user_state_dir() / "browser-region.json"


def load_browser_region() -> dict[str, str] | None:
    p = browser_region_state_path()
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict) and data.get("tz") and data.get("lang"):
            return {"tz": str(data["tz"]), "lang": str(data["lang"])}
    except (OSError, ValueError):
        pass
    return None


def save_browser_region(target_iana: str, target_lang: str) -> Path:
    p = browser_region_state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"tz": target_iana, "lang": target_lang}, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def region_matches(observed: tuple[str, str] | list[str] | None, target: tuple[str, str] | list[str] | None) -> bool:
    if not observed or not target or len(observed) < 2 or len(target) < 2:
        return False
    return timezones_equivalent(observed[0], target[0]) and observed[1].lower() == target[1].lower()


def _broadcast_intl_change() -> None:
    if sys.platform != "win32":
        return
    try:
        res = ctypes.c_size_t(0)
        ctypes.windll.user32.SendMessageTimeoutW(
            0xFFFF, 0x001A, 0, "intl", 2, 3000, ctypes.byref(res)
        )
    except Exception:
        pass


def sync_windows_timezone(target_iana: str, allow_uac: bool = True) -> tuple[bool, str]:
    """Set Windows system timezone using tzutil /s (auto-elevates via UAC if needed)."""
    win_tz = iana_to_windows_tz(target_iana)
    if not win_tz:
        return False, f"未找到 {target_iana} 对应的 Windows 时区名称"
    if sys.platform != "win32":
        return False, "仅在 Windows 环境下支持同步 Windows 系统时区"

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
            return True, f"已同步 Windows 系统时区为 {win_tz} ({target_iana})"
        err = (res.stderr or res.stdout or "").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        err = str(exc)

    if allow_uac:
        try:
            ps_cmd = (
                f"Start-Process -FilePath '{tzutil}' "
                f"-ArgumentList '/s','\"{win_tz}\"' -Verb RunAs -Wait -WindowStyle Hidden"
            )
            uac_res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=45,
            )
            if uac_res.returncode == 0 and windows_timezone_id().lower() == win_tz.lower():
                return True, f"已通过 UAC 授权同步 Windows 系统时区为 {win_tz} ({target_iana})"
        except (OSError, subprocess.SubprocessError) as exc:
            err = f"{err}; UAC: {exc}"

    return False, f"同步 Windows 系统时区失败：{err}"


def sync_windows_locale(target_lang: str) -> tuple[bool, str]:
    """Set Windows user regional format (LocaleName) without Admin or logout, preserving IME."""
    if not re.fullmatch(r"[a-z]{2,3}-[A-Z]{2}", target_lang):
        return False, f"无效的语言区域标签：{target_lang}"
    if sys.platform != "win32":
        return False, "仅在 Windows 环境下支持同步 Windows 系统语言"

    ok = False
    err = ""
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", f"Set-Culture -CultureInfo '{target_lang}'"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
        if res.returncode == 0:
            ok = True
        else:
            err = (res.stderr or res.stdout or "").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        err = str(exc)

    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Control Panel\International",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "LocaleName", 0, winreg.REG_SZ, target_lang)
        _broadcast_intl_change()
        ok = True
    except OSError as exc:
        if not ok:
            err = f"{err}; reg: {exc}"

    if ok:
        return True, f"已同步 Windows 用户区域语言为 {target_lang}（不影响中文输入法与界面）"
    return False, f"同步 Windows 用户区域语言失败：{err}"


def sync_windows_region(target_iana: str, target_lang: str, allow_uac: bool = True) -> tuple[bool, list[str]]:
    """Align Windows system timezone, user regional locale, and controlled browser region in one shot."""
    messages: list[str] = []
    cur_iana, cur_lang, _ = windows_system_region()
    all_ok = True

    if not timezones_equivalent(cur_iana, target_iana):
        ok_tz, msg_tz = sync_windows_timezone(target_iana, allow_uac=allow_uac)
        messages.append(("[OK] " if ok_tz else "[FAIL] ") + msg_tz)
        all_ok = all_ok and ok_tz
    else:
        messages.append(f"[OK] Windows 系统时区已一致：{target_iana}")

    if cur_lang.lower() != target_lang.lower():
        ok_lang, msg_lang = sync_windows_locale(target_lang)
        messages.append(("[OK] " if ok_lang else "[FAIL] ") + msg_lang)
        all_ok = all_ok and ok_lang
    else:
        messages.append(f"[OK] Windows 用户区域语言已一致：{target_lang}")

    try:
        save_browser_region(target_iana, target_lang)
        messages.append(f"[OK] 已对齐受控浏览器时区与语言：{target_iana} / {target_lang}")
    except OSError as exc:
        messages.append(f"[FAIL] 保存浏览器区域设置失败：{exc}")
        all_ok = False

    return all_ok, messages


def confirm_and_sync_region(
    cfg: dict[str, dict[str, Any]],
    *,
    interactive: bool = True,
    force_sync: bool = False,
) -> tuple[bool, bool, str]:
    """Check system/browser alignment against exit IP; prompt on Enter to auto-align all items.

    Returns (aligned_ok, did_change, summary_message).
    """
    target, src = geo("https://api.anthropic.com")
    if not target:
        return False, False, f"未能探测出口 IP 区域（{src}），请先检查代理是否连通。"

    sys_iana, sys_lang, _win_tz = windows_system_region()
    br_state = load_browser_region()
    br_tz = br_state["tz"] if br_state else sys_iana
    br_lang = br_state["lang"] if br_state else sys_lang

    tz_mismatch = not timezones_equivalent(sys_iana, target[0])
    lang_mismatch = sys_lang.lower() != target[1].lower()
    br_mismatch = (not timezones_equivalent(br_tz, target[0])) or (br_lang.lower() != target[1].lower())

    if not (tz_mismatch or lang_mismatch or br_mismatch):
        return True, False, f"系统与浏览器区域均已与出口一致：{target[0]} / {target[1]}"

    auto_sync = bool(cfg["region"].get("auto_sync_timezone", False))
    confirm_sync = bool(cfg["region"].get("confirm_before_sync", True))

    should_sync = force_sync
    if not should_sync:
        if interactive and confirm_sync:
            to_fix: list[str] = []
            if tz_mismatch:
                to_fix.append("Windows 系统时区")
            if lang_mismatch:
                to_fix.append("Windows 区域语言")
            if br_mismatch or tz_mismatch or lang_mismatch:
                to_fix.append("浏览器时区与语言")
            print("\n" + "=" * 64, file=sys.stderr)
            print("检测到系统或浏览器时区/语言与当前出口 IP 不一致：", file=sys.stderr)
            print(f"  出口目标   : {src}  {target[0]} / {target[1]}", file=sys.stderr)
            print(f"  当前系统   : {sys_iana} / {sys_lang}  [{'匹配' if not (tz_mismatch or lang_mismatch) else '不匹配'}]", file=sys.stderr)
            print(f"  当前浏览器 : {br_tz} / {br_lang}  [{'匹配' if not br_mismatch else '不匹配'}]", file=sys.stderr)
            print(f"  将自动同步 : {' + '.join(to_fix)} -> {target[0]} / {target[1]}", file=sys.stderr)
            print("=" * 64, file=sys.stderr)
            try:
                sys.stderr.write("按 Enter 或输入 Y 自动一键同步以上全部设置 [Y/n]: ")
                sys.stderr.flush()
                ans = sys.stdin.readline().strip().lower()
                should_sync = ans in ("", "y", "yes")
            except OSError:
                should_sync = False
        elif auto_sync:
            should_sync = True

    if not should_sync:
        return False, False, "已跳过自动同步，保留当前区域设置。"

    ok, msgs = sync_windows_region(target[0], target[1], allow_uac=interactive or force_sync)
    text = "\n".join(msgs)
    return ok, True, text
