"""Standard-user Windows Defender Firewall & BFE/mpssvc integrity verifier."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .config import detect_real_claude_bin, load_config, normalize_win_path, probe_exe_path

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_SERVICE_RUNNING = 4
_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


def is_service_running(service_name: str) -> bool:
    if sys.platform != "win32":
        return False
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE
    advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenServiceW.restype = wintypes.HANDLE
    advapi32.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SERVICE_STATUS)]
    advapi32.QueryServiceStatus.restype = wintypes.BOOL
    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL

    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return False
    svc = None
    try:
        svc = advapi32.OpenServiceW(scm, service_name, _SERVICE_QUERY_STATUS)
        if not svc:
            return False
        status = _SERVICE_STATUS()
        if not advapi32.QueryServiceStatus(svc, ctypes.byref(status)):
            return False
        return status.dwCurrentState == _SERVICE_RUNNING
    finally:
        if svc:
            advapi32.CloseServiceHandle(svc)
        advapi32.CloseServiceHandle(scm)


def parse_firewall_rule_string(raw: str) -> dict[str, Any]:
    """Parse a Windows Firewall registry rule payload (v2.xx|Action=Block|Active=TRUE|...)."""
    parsed: dict[str, Any] = {"RA4": [], "RA6": [], "RPort": [], "Profile": []}
    for token in raw.split("|"):
        if "=" not in token:
            continue
        k, v = token.split("=", 1)
        if k in ("RA4", "RA6", "RPort", "Profile"):
            parsed[k].append(v)
        else:
            parsed[k] = v
    return parsed


def _read_profile_enabled() -> dict[str, bool]:
    profiles = {
        "Domain": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        "Private": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "Public": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    }
    policy_profiles = {
        "Domain": r"SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile",
        "Private": r"SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile",
        "Public": r"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile",
    }
    result: dict[str, bool] = {}
    if sys.platform != "win32":
        return {k: False for k in profiles}

    import winreg
    for name, reg_path in profiles.items():
        enabled = False
        # GPO policy overrides local FirewallPolicy if present
        gpo_found = False
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, policy_profiles[name]) as key:
                val, _ = winreg.QueryValueEx(key, "EnableFirewall")
                enabled = int(val) == 1
                gpo_found = True
        except OSError:
            pass
        if not gpo_found:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
                    val, _ = winreg.QueryValueEx(key, "EnableFirewall")
                    enabled = int(val) == 1
            except OSError:
                enabled = False
        result[name] = enabled
    return result


def _read_guard_rules() -> list[dict[str, Any]]:
    if sys.platform != "win32":
        return []
    import winreg
    rules: list[dict[str, Any]] = []
    reg_path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
            count = winreg.QueryInfoKey(key)[1]
            for i in range(count):
                name, val, _ = winreg.EnumValue(key, i)
                if not isinstance(val, str):
                    continue
                if "ClaudeGuard-" in name or "ClaudeGuard-" in val or "Claude Windows Guard" in val:
                    parsed = parse_firewall_rule_string(val)
                    parsed["_reg_name"] = name
                    rules.append(parsed)
    except OSError:
        return []
    return rules


def _has_ipv4_non_loopback_block(rule: dict[str, Any]) -> bool:
    ra4 = set(rule.get("RA4") or [])
    two_range = {
        "0.0.0.0-127.0.0.0",
        "127.0.0.2-255.255.255.255",
    }
    three_range = {
        "0.0.0.0-127.0.0.0",
        "127.0.0.2-127.66.0.52",
        "127.66.0.54-255.255.255.255",
    }
    return two_range.issubset(ra4) or three_range.issubset(ra4)


def _has_ipv6_all_block(rule: dict[str, Any]) -> bool:
    ra6 = {x.lower() for x in (rule.get("RA6") or [])}
    if any(
        x in (
            "::/0",
            "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "0000:0000:0000:0000:0000:0000:0000:0000-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        )
        for x in ra6
    ):
        return True
    # Windows New-NetFirewallRule rejects /0; accept union of two /1 halves (::/1 + 8000::/1)
    has_low = any(x in ("::/1", "0000::/1", "::-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "0000:0000:0000:0000:0000:0000:0000:0000-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") for x in ra6)
    has_high = any(x in ("8000::/1", "8000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "8000:0000:0000:0000:0000:0000:0000:0000-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") for x in ra6)
    return has_low and has_high


def _rule_matches_program(rule: dict[str, Any], target_exe: Path) -> bool:
    app = str(rule.get("App") or "")
    if not app:
        return False
    expanded = os.path.expandvars(app)
    return normalize_win_path(expanded) == normalize_win_path(target_exe)


def _covers_all_profiles(rule: dict[str, Any]) -> bool:
    """Ensure rule applies to Any profile (omitted Profile=) or all of Domain, Private, Public."""
    profs = {str(p).strip().lower() for p in (rule.get("Profile") or []) if str(p).strip()}
    if not profs or "any" in profs:
        return True
    return {"domain", "private", "public"}.issubset(profs)


def verify_target_rules(rules: list[dict[str, Any]], target_exe: Path, upstream_port: int) -> dict[str, Any]:
    active_block_out = [
        r for r in rules
        if r.get("Action") == "Block"
        and str(r.get("Active", "")).upper() == "TRUE"
        and str(r.get("Dir", "")).lower() == "out"
        and _covers_all_profiles(r)
        and _rule_matches_program(r, target_exe)
    ]

    ipv4_ok = any(_has_ipv4_non_loopback_block(r) and "Protocol" not in r for r in active_block_out)
    ipv6_ok = any(_has_ipv6_all_block(r) and "Protocol" not in r for r in active_block_out)

    # Protocol 6 = TCP, Protocol 17 = UDP in Windows Firewall registry serialization
    tcp_loopback_ports: set[str] = set()
    udp_loopback_ports: set[str] = set()
    for r in active_block_out:
        ra4 = set(r.get("RA4") or [])
        if "127.0.0.1" in ra4 or "127.0.0.1/255.255.255.255" in ra4 or "127.0.0.1-127.0.0.1" in ra4:
            proto = str(r.get("Protocol") or "")
            ports = set(str(p) for p in (r.get("RPort") or []))
            if proto == "6":
                tcp_loopback_ports.update(ports)
            elif proto == "17":
                udp_loopback_ports.update(ports)

    required_tcp = {str(upstream_port), "53", "853", "6960"}
    required_udp = {"53", "853", "123", "3478", "19302"}
    tcp_bypass_ok = required_tcp.issubset(tcp_loopback_ports)
    udp_bypass_ok = required_udp.issubset(udp_loopback_ports)

    return {
        "exe": str(target_exe),
        "rule_count": len(active_block_out),
        "ipv4_block": ipv4_ok,
        "ipv6_block": ipv6_ok,
        "loopback_tcp_block": tcp_bypass_ok,
        "loopback_udp_block": udp_bypass_ok,
        "ok": ipv4_ok and ipv6_ok and tcp_bypass_ok and udp_bypass_ok,
    }


def verify_firewall(claude_exe: Path | None = None, probe_exe: Path | None = None) -> dict[str, Any]:
    cfg = load_config()
    upstream_port = int(cfg["proxy"].get("v2rayn_port") or 10808)
    real_claude = claude_exe or detect_real_claude_bin()
    probe_bin = probe_exe or probe_exe_path()

    bfe_ok = is_service_running("BFE")
    mpssvc_ok = is_service_running("mpssvc")
    profiles = _read_profile_enabled()
    all_profiles_on = all(profiles.values()) if profiles else False
    rules = _read_guard_rules()

    claude_check = (
        verify_target_rules(rules, real_claude, upstream_port)
        if real_claude and real_claude.is_file()
        else {"exe": str(real_claude or ""), "ok": False, "reason": "未找到真实 claude.exe"}
    )
    probe_check = (
        verify_target_rules(rules, probe_bin, upstream_port)
        if probe_bin.is_file()
        else {"exe": str(probe_bin), "ok": False, "reason": "未找到 guard-probe.exe"}
    )

    reasons: list[str] = []
    if not bfe_ok:
        reasons.append("BFE 服务未运行")
    if not mpssvc_ok:
        reasons.append("Windows 防火墙服务(mpssvc)未运行")
    if not all_profiles_on:
        disabled = [k for k, v in profiles.items() if not v]
        reasons.append(f"防火墙配置文件未全部启用({','.join(disabled)})")
    if not claude_check.get("ok"):
        reasons.append(f"claude.exe 防火墙出站规则不完整({claude_check.get('exe') or '未知路径'})")
    if not probe_check.get("ok"):
        reasons.append(f"guard-probe.exe 防火墙出站规则不完整({probe_check.get('exe') or '未知路径'})")

    return {
        "ok": not reasons,
        "bfe": bfe_ok,
        "mpssvc": mpssvc_ok,
        "profiles": profiles,
        "claude": claude_check,
        "probe": probe_check,
        "total_guard_rules": len(rules),
        "reason": "；".join(reasons),
    }


def run_empirical_probe(probe_exe: Path | None = None, guard_proxy_port: int | None = None, doh_address: str | None = None, doh_port: int | None = None) -> dict[str, Any]:
    """Execute the firewall-locked guard-probe.exe to collect kernel-level block evidence."""
    exe = probe_exe or probe_exe_path()
    if not exe.is_file():
        return {"ok": False, "error": f"probe binary missing: {exe}"}
    cfg = load_config()["proxy"]
    gport = int(guard_proxy_port or cfg.get("guard_proxy_port") or 18960)
    daddr = str(doh_address or cfg.get("doh_address") or "127.0.0.1")
    dport = int(doh_port or cfg.get("doh_port") or 18053)
    upstream_port = int(cfg.get("v2rayn_port") or 10808)
    try:
        out = subprocess.check_output(
            [
                str(exe),
                f"--guard-proxy-port={gport}",
                f"--upstream-port={upstream_port}",
                f"--doh-addr={daddr}",
                f"--doh-port={dport}",
            ],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            text=True,
            creationflags=_CREATE_NO_WINDOW,
        )
        data = json.loads(out)
        if isinstance(data, dict):
            return data
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": False, "error": "invalid probe output"}
