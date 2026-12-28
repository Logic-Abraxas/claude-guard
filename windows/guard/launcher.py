"""Main entry orchestrator for `claude` and `claude-guard` on Windows (Fail-Closed + Job Object)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import browser, firewall, gate, panel, routing
from .config import (
    INSTALL_BASE,
    MANAGED_SETTINGS_PATH,
    OFFICIAL_ANTHROPIC_HOSTS,
    detect_real_claude_bin,
    dump_toml,
    format_toml_value,
    guard_version,
    load_config,
    runtime_dir,
    set_config_value,
    user_state_dir,
)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0)
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _gate_rpc(command: str, timeout: float = 40.0) -> dict[str, Any]:
    port = gate.gate_port()
    with socket.create_connection(("127.0.0.1", port), 1.5) as sock:
        sock.settimeout(timeout)
        sock.sendall((command + "\n").encode("utf-8"))
        line = sock.makefile("rb").readline(65536)
        if not line:
            raise OSError("empty gate reply")
        return json.loads(line.decode("utf-8", "ignore"))


def daemon_alive() -> bool:
    try:
        res = _gate_rpc("ping", timeout=1.5)
        return res.get("ok") is True
    except Exception:
        return False


def start_daemon(wait_sec: float = 6.0) -> bool:
    if daemon_alive():
        return True
    guard_root = Path(__file__).resolve().parent.parent
    daemon_script = guard_root / "run_daemon.py"
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    subprocess.Popen(
        [sys.executable, "-I", str(daemon_script)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
        cwd=str(guard_root),
        creationflags=_CREATE_NO_WINDOW | _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP,
        close_fds=True,
    )
    deadline = time.monotonic() + wait_sec
    while time.monotonic() < deadline:
        if daemon_alive():
            return True
        time.sleep(0.1)
    return False


def stop_daemon() -> tuple[bool, str]:
    if not daemon_alive():
        return True, "守卫后台服务未运行。"
    tok_file = runtime_dir() / "daemon.token"
    if not tok_file.is_file():
        return False, f"找不到控制令牌: {tok_file}"
    token = tok_file.read_text(encoding="utf-8").strip()
    try:
        res = _gate_rpc(f"shutdown {token}", timeout=3.0)
        if res.get("ok"):
            for _ in range(30):
                if not daemon_alive():
                    return True, "守卫后台服务已停止。"
                time.sleep(0.1)
            return True, "已发送停止信号。"
        return False, f"停止被拒绝: {res}"
    except Exception as exc:
        return False, str(exc)


def _create_kill_on_close_job():
    """Create a Windows Job Object so terminating the guard launcher cleans up child processes."""
    if sys.platform != "win32":
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
        info.BasicLimitInformation.LimitFlags = 0x2000
        if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            kernel32.CloseHandle(job)
            return None
        return job
    except Exception:
        return None


def _assign_process_to_job(job, proc_handle) -> None:
    if not job or not proc_handle or sys.platform != "win32":
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject(job, int(proc_handle))
    except Exception:
        pass


def _close_handle(handle) -> None:
    if not handle or sys.platform != "win32":
        return
    try:
        ctypes.WinDLL("kernel32").CloseHandle(handle)
    except Exception:
        pass


def ensure_user_path_front() -> tuple[bool, bool]:
    """Ensure C:\\ProgramData\\ClaudeWindowsGuard\\bin is first in HKCU\\Environment\\Path (no admin needed).

    Returns (ok, changed). Mirrors Linux outer.py's relock_npm_shim() so running the official
    Claude installer during `claude update` can never leave bare claude.exe ahead of the Guard shim.
    """
    if sys.platform != "win32":
        return True, False
    bin_dir = str(INSTALL_BASE / "bin")
    norm_target = bin_dir.rstrip("\\/").lower()
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            "Environment",
            0,
            winreg.KEY_READ | winreg.KEY_SET_VALUE,
        ) as key:
            try:
                cur, reg_type = winreg.QueryValueEx(key, "Path")
                cur = str(cur or "")
            except FileNotFoundError:
                cur, reg_type = "", winreg.REG_EXPAND_SZ
            parts = [p for p in cur.split(";") if p and p.strip()]
            if parts and parts[0].strip().rstrip("\\/").lower() == norm_target:
                return True, False
            filtered = [p for p in parts if p.strip().rstrip("\\/").lower() != norm_target]
            new_val = ";".join([bin_dir, *filtered])
            winreg.SetValueEx(key, "Path", 0, reg_type, new_val)
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            res = ctypes.c_size_t(0)
            user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 2, 3000, ctypes.byref(res))
        except Exception:
            pass
        return True, True
    except OSError:
        return False, False


def _handle_safe_update() -> int:
    cfg = load_config()
    if cfg["proxy"].get("strict_v2rayn", True):
        st = routing.v2rayn_state(refresh=True)
        if not st.get("ok"):
            print(f"已阻断升级：v2rayN 策略未通过（{st.get('reason') or '未知'}）。", file=sys.stderr)
            return 2
    try:
        host, port = routing.active_proxy(refresh=True)
    except OSError as exc:
        print(f"已阻断升级：本地代理不可用（{exc}）。", file=sys.stderr)
        return 2

    # Verify US exit before touching claude.ai
    expected_cc = str(cfg["region"].get("expected_country") or "US").upper()
    target, src = panel.geo("https://api.anthropic.com")
    if not target or f"({expected_cc}" not in src:
        print(f"已阻断升级：未能确认 {expected_cc} 代理出口（当前：{src}）。", file=sys.stderr)
        return 2

    proxy_url = f"http://{host}:{port}"
    env = dict(os.environ)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env[k] = proxy_url
    env.pop("ALL_PROXY", None)
    env.pop("all_proxy", None)

    print(f"正在通过已校验代理 ({proxy_url} · {src}) 执行官方原生升级...", file=sys.stderr)
    res = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "irm https://claude.ai/install.ps1 | iex",
        ],
        env=env,
    )
    if res.returncode != 0:
        return res.returncode

    path_ok, path_relocked = ensure_user_path_front()
    if path_relocked:
        print(f"已自动重新锁定用户 PATH 首位 -> {INSTALL_BASE / 'bin'}。", file=sys.stderr)
    elif not path_ok:
        print(f"提示：未能自动检查 HKCU PATH，请确认 {INSTALL_BASE / 'bin'} 仍在首位。", file=sys.stderr)

    fw = firewall.verify_firewall()
    if fw.get("ok"):
        print("升级完成，Windows 防火墙规则绑定校验通过。", file=sys.stderr)
    else:
        print(f"升级完成，但防火墙校验提示：{fw.get('reason')}（请以管理员身份运行 firewall.ps1 apply）。", file=sys.stderr)
    return 0


def _sanitize_env(cfg: dict[str, dict[str, Any]], meta: dict[str, Any]) -> dict[str, str]:
    guard_proxy_port = int(cfg["proxy"].get("guard_proxy_port") or 18960)
    require_official = bool(cfg["security"].get("require_official_api", True))
    proxy_url = f"http://127.0.0.1:{guard_proxy_port}"

    env = dict(os.environ)
    for k in (
        "ALL_PROXY",
        "all_proxy",
        "CLAUDE_GUARD_HOME",
        "CLAUDE_GUARD_GATE_PORT",
        "CLAUDE_GUARD_PROXY_PORT",
        "CLAUDE_GUARD_ALLOW_CUSTOM_API",
        "CLAUDE_GUARD_BROWSER",
        "CLAUDE_DOH_PROXY_PORT",
    ):
        env.pop(k, None)

    if require_official:
        base_url = env.get("ANTHROPIC_BASE_URL", "").strip()
        if base_url:
            host = (urlsplit(base_url).hostname or "").lower()
            if host not in OFFICIAL_ANTHROPIC_HOSTS:
                raise SystemExit(
                    f"已阻断启动：检测到非官方 ANTHROPIC_BASE_URL={base_url}。"
                    "请清理中转环境变量，或在管理员配置 C:\\ProgramData\\ClaudeWindowsGuard\\config.toml 设置 require_official_api = false。"
                )

    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env[k] = proxy_url
    env["NO_PROXY"] = "127.0.0.1,localhost,::1"
    env["no_proxy"] = "127.0.0.1,localhost,::1"
    env["DISABLE_AUTOUPDATER"] = "1"
    env["CLAUDE_GUARD_ACTIVE"] = "1"

    eg = meta.get("exit_geo") if isinstance(meta, dict) else {}
    tz = str(eg.get("tz") or "") if isinstance(eg, dict) else ""
    if tz:
        env["TZ"] = tz
    cc = str((eg.get("cc") if isinstance(eg, dict) else "") or cfg["region"].get("expected_country") or "US").upper()
    lang_code = panel._COMMON_LANG.get(cc, "en")
    target_locale = f"{lang_code}_{cc}.UTF-8"
    env["LANG"] = target_locale
    env["LC_ALL"] = target_locale
    # Prefer isolated Claude browser wrapper over system default Edge/Chrome when CLI opens OAuth URLs
    for cand in (Path.home() / ".local" / "bin" / "claude-browser.cmd", INSTALL_BASE / "bin" / "claude-browser.cmd"):
        if cand.is_file():
            env["BROWSER"] = str(cand)
            break
    return env


def run_claude(args: list[str]) -> int:
    ensure_user_path_front()
    cfg = load_config()
    if cfg["security"].get("block_bare_flag", True) and "--bare" in args:
        print("此入口要求每条消息执行安全钩子，不支持 --bare。", file=sys.stderr)
        return 2

    if args[:1] == ["update"]:
        return _handle_safe_update()

    real_cli = detect_real_claude_bin()
    if real_cli is None:
        print("找不到真实的官方 Claude Code CLI（claude.exe），请先运行官方安装脚本。", file=sys.stderr)
        return 2

    if args in (["--version"], ["-v"], ["--help"], ["-h"]):
        info_env = dict(os.environ)
        info_env["DISABLE_AUTOUPDATER"] = "1"
        res = subprocess.run([str(real_cli), *args], env=info_env)
        return res.returncode

    if args == ["--session-check"]:
        if not start_daemon():
            print("无法启动 Claude Windows Guard 后台服务。", file=sys.stderr)
            return 2
        reply = _gate_rpc("client-report", timeout=45.0)
        if reply.get("stdout"):
            print(reply["stdout"])
        if reply.get("stderr"):
            print(reply["stderr"], file=sys.stderr)
        return int(reply.get("exit_code", 2))

    # Interactive / automatic one-click alignment of Windows timezone, user locale, and browser region
    is_tty = bool(sys.stdin.isatty() and sys.stdout.isatty())
    if is_tty or cfg["region"].get("auto_sync_timezone", False):
        _aligned, did_change, align_msg = panel.confirm_and_sync_region(cfg, interactive=is_tty)
        if did_change and align_msg:
            print(align_msg, file=sys.stderr)

    # Pre-launch hard gate: verify firewall first, ensure daemon, then run full 13/13 check
    if cfg["security"].get("require_firewall", True):
        fw = firewall.verify_firewall(claude_exe=real_cli)
        if not fw.get("ok"):
            print(
                f"已阻断启动：Windows 防火墙门禁未就绪（{fw.get('reason')}），Claude Code 未启动，未发出任何流量。",
                file=sys.stderr,
            )
            print("请以管理员身份运行 install.ps1 或 firewall.ps1 apply。", file=sys.stderr)
            return 2

    if not start_daemon():
        print("已阻断启动：Claude Windows Guard 后台服务不可用，未发出任何 Claude 流量。", file=sys.stderr)
        return 2

    report_reply = _gate_rpc("report", timeout=45.0)
    items = report_reply.get("items") or gate.empty("未取得检测结果")
    meta = report_reply.get("meta") if isinstance(report_reply.get("meta"), dict) else {}
    if any(items):
        print(
            f"已阻断启动：未通过全部 {len(items)} 项安全门禁，Claude Code 未启动，未发出任何 Claude 流量。",
            file=sys.stderr,
        )
        print(gate.format_report(items, meta), file=sys.stderr)
        return 2

    env = _sanitize_env(cfg, meta)
    job = _create_kill_on_close_job()
    try:
        proc = subprocess.Popen([str(real_cli), *args], env=env)
        _assign_process_to_job(job, getattr(proc, "_handle", None))
        return proc.wait()
    finally:
        _close_handle(job)


def run_guard_cli(args: list[str]) -> int:
    sub = args[0] if args else "status"
    rest = args[1:]

    if sub in ("-h", "--help", "help"):
        print(
            f"claude-guard {guard_version()} (windows)\n"
            "用法: claude-guard <command> [options]\n"
            "  version                          查看 claude-guard 版本号\n"
            "  status [--json]                  查看当前守卫状态摘要（13/13 绿灯/红灯）\n"
            "  check [--json]                   执行完整 13 项合规自检并输出详细报告\n"
            "  doctor                           诊断真实 claude.exe、防火墙、托管策略、代理与后台服务\n"
            "  config show [--json]             查看当前生效配置（System + User 合并）\n"
            "  config path                      查看管理员与用户 config.toml 路径\n"
            "  config get <section.key>         读取单个配置项\n"
            "  config set [--system] <k> <v>    修改用户偏好（或管理员 --system 安全策略）\n"
            "  firewall status                  查看 Windows 防火墙与规则绑定状态\n"
            "  daemon start|stop|status         管理本地守卫代理/DoH/门禁后台服务\n"
            "  sync-region                      一键同步 Windows 系统时区、语言与浏览器区域至当前出口 IP\n"
            "  sync-tz                          同 sync-region（兼容别名）\n"
            "  browser [url] [--cjk] [--local]  启动隔离浏览器访问 claude.ai / OAuth（优先 WSLg 0 分字体隔离）\n"
            "  update                           经守卫代理安全升级官方 Claude Code CLI\n"
        )
        return 0

    if sub in ("version", "--version", "-v"):
        print(f"claude-guard {guard_version()} (windows)")
        return 0

    if sub == "config":
        csub = rest[0] if rest else "show"
        cargs = rest[1:]
        if csub == "path":
            sys_p = INSTALL_BASE / "config.toml"
            usr_p = user_state_dir() / "config.toml"
            print(f"system : {sys_p} ({'exists' if sys_p.is_file() else 'not created'})")
            print(f"user   : {usr_p} ({'exists' if usr_p.is_file() else 'not created'})")
            return 0
        if csub == "show":
            cfg = load_config()
            if "--json" in cargs:
                print(json.dumps(cfg, ensure_ascii=False, indent=2))
            else:
                print(dump_toml(cfg), end="")
            return 0
        if csub == "get":
            if not cargs or "." not in cargs[0]:
                print("Usage: claude-guard config get <section.key>", file=sys.stderr)
                return 2
            sec, key = cargs[0].split(".", 1)
            cfg = load_config()
            if sec not in cfg or key not in cfg[sec]:
                print(f"Unknown key: {sec}.{key}", file=sys.stderr)
                return 2
            val = cfg[sec][key]
            print(json.dumps(val, ensure_ascii=False) if isinstance(val, (list, dict, bool)) else val)
            return 0
        if csub == "set":
            system_flag = False
            filtered = []
            for tok in cargs:
                if tok == "--system":
                    system_flag = True
                else:
                    filtered.append(tok)
            if len(filtered) < 2 or "." not in filtered[0]:
                print("Usage: claude-guard config set [--system] <section.key> <value>", file=sys.stderr)
                return 2
            sec, key = filtered[0].split(".", 1)
            try:
                path, val = set_config_value(sec, key, filtered[1], system=system_flag)
            except (KeyError, ValueError, PermissionError, OSError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            print(f"Updated {sec}.{key} = {format_toml_value(val)} in {path}")
            return 0
        print(f"Unknown config subcommand: {csub}", file=sys.stderr)
        return 2

    if sub == "check":
        if "--json" in rest:
            if not start_daemon():
                print(json.dumps({"ok": False, "error": "daemon unavailable"}, ensure_ascii=False))
                return 2
            reply = _gate_rpc("report", timeout=45.0)
            items = reply.get("items") or gate.empty("未取得检测结果")
            meta = reply.get("meta") if isinstance(reply.get("meta"), dict) else {}
            passed = sum(not reason for reason in items)
            checks = [
                {"index": i, "name": name, "ok": not why, "reason": why}
                for i, (name, why) in enumerate(zip(gate.NAMES, items), 1)
            ]
            print(json.dumps({
                "ok": passed == len(gate.NAMES),
                "passed": passed,
                "total": len(gate.NAMES),
                "summary": gate.summary(items),
                "checks": checks,
                "meta": meta,
            }, ensure_ascii=False, indent=2))
            return 0 if passed == len(gate.NAMES) else 2
        return run_claude(["--session-check"])

    if sub == "status":
        as_json = "--json" in rest
        if not daemon_alive():
            if as_json:
                print(json.dumps({"ok": False, "daemon_running": False, "status": "后台服务未运行"}, ensure_ascii=False))
            else:
                print(gate.format_status_line(gate.empty("后台服务未运行"), {}))
            return 2
        reply = _gate_rpc("client-status", timeout=15.0)
        if as_json:
            print(json.dumps({
                "ok": bool(reply.get("ok")),
                "daemon_running": True,
                "status": (reply.get("stdout") or "").strip(),
            }, ensure_ascii=False, indent=2))
        else:
            print(reply.get("stdout") or "")
        return 0 if reply.get("ok") else 2

    if sub == "browser":
        allow_cjk = any(f in rest for f in ("--cjk", "--allow-cjk-font"))
        local_only = "--local" in rest
        check_only = "--check" in rest
        blank = "--blank" in rest
        urls = [a for a in rest if not a.startswith("-")]
        target_url = urls[0] if urls else ("chrome://newtab" if blank else "https://claude.ai")
        cfg = load_config()
        guard_proxy_port = int(cfg["proxy"].get("guard_proxy_port") or 18960)
        br_state = panel.load_browser_region()
        lang = (br_state["lang"] if (br_state and br_state.get("lang")) else f"{panel._COMMON_LANG.get(str(cfg['region'].get('expected_country') or 'US').upper(), 'en')}-{str(cfg['region'].get('expected_country') or 'US').upper()}")
        use_wsl = (not local_only) and (browser.detect_wsl_isolated_browser() is not None)
        if not use_wsl:
            if not start_daemon():
                print("已阻断启动隔离浏览器：守卫后台服务不可用。", file=sys.stderr)
                return 2
            report_reply = _gate_rpc("report", timeout=45.0)
            items = report_reply.get("items") or gate.empty("未取得检测结果")
            if any(items):
                print("已阻断启动隔离浏览器：未通过全部 13 项安全门禁。", file=sys.stderr)
                print(gate.format_report(items, report_reply.get("meta") or {}), file=sys.stderr)
                return 2
        try:
            ok, msg = browser.launch_isolated_browser(
                target_url,
                proxy_port=guard_proxy_port,
                lang=lang,
                allow_cjk=allow_cjk,
                local_only=local_only,
                check_only=check_only,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 2

    if sub == "update":
        return _handle_safe_update()

    if sub in ("sync-region", "sync-tz"):
        cfg = load_config()
        ok, _changed, msg = panel.confirm_and_sync_region(cfg, interactive=True, force_sync=True)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 2

    if sub == "firewall":
        fw = firewall.verify_firewall()
        print(json.dumps(fw, ensure_ascii=False, indent=2))
        return 0 if fw.get("ok") else 2

    if sub == "daemon":
        action = rest[0] if rest else "status"
        if action == "start":
            ok = start_daemon()
            print("守卫后台服务已运行。" if ok else "守卫后台服务启动失败。", file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
        if action == "stop":
            ok, msg = stop_daemon()
            print(msg, file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
        alive = daemon_alive()
        print("daemon: running" if alive else "daemon: stopped")
        return 0 if alive else 1

    if sub == "doctor":
        real_cli = detect_real_claude_bin()
        path_ok, _ = ensure_user_path_front()
        fw = firewall.verify_firewall(claude_exe=real_cli)
        v2 = routing.v2rayn_state(refresh=True)
        sys_iana, sys_lang, win_tz = panel.windows_system_region()
        info = {
            "install_base": str(INSTALL_BASE),
            "real_claude_bin": str(real_cli) if real_cli else None,
            "user_path_front": path_ok,
            "managed_settings_exists": MANAGED_SETTINGS_PATH.is_file(),
            "daemon_running": daemon_alive(),
            "windows_region": {"win_tz": win_tz, "iana_tz": sys_iana, "locale": sys_lang},
            "firewall": fw,
            "v2rayn": v2,
        }
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0 if (real_cli and fw.get("ok") and v2.get("ok")) else 2

    print(f"未知命令: {sub}（运行 claude-guard --help 查看用法）", file=sys.stderr)
    return 2


def main() -> None:
    _utf8_stdio()
    argv = sys.argv[1:]
    if argv[:1] == ["--guard-cli"]:
        sys.exit(run_guard_cli(argv[1:]))
    sys.exit(run_claude(argv))


if __name__ == "__main__":
    main()
