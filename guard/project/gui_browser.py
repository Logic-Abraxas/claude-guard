#!/usr/bin/python3 -I
"""Fail-Closed sandboxed interactive GUI Chrome launcher for Claude Guard (WSL2 / Linux).

Runs real interactive Google Chrome inside an isolated network namespace + bubblewrap sandbox:
- Network: unshare --net + DoH-resolved CONNECT-only bridge via active Guard proxy (Fail-Closed).
  Strictly permits only HTTPS (:443) to public DNS domains + localhost OAuth callbacks (/callback).
- Fonts: masks host /usr/share/fonts and host $HOME with tmpfs; binds only Liberation & DejaVu
  (optional --allow-cjk-font adds only Noto CJK, never Windows/vendor fonts).
- Locale & Timezone: dynamically aligned to current US exit IP (TZ, /etc/localtime, --lang,
  --accept-lang, and Chrome Default/Preferences intl.accept_languages).
- Policies: mounts enterprise chrome-policy.json (geolocation blocked, WebRTC disable_non_proxied_udp,
  translate/spellcheck/telemetry disabled).
- Single-instance control socket: re-running with a new URL opens a tab in the running sandbox.
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

_THIS_FILE = Path(__file__).resolve()
_THIS_DIR = _THIS_FILE.parent
_SYSTEM_INSTALL_BASE = Path("/usr/local/lib/claude-dns-guard")

for _cand in (_THIS_DIR, _SYSTEM_INSTALL_BASE / "project"):
    if (_cand / "routing.py").is_file() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

INNER_PROXY_PORT = 18970
DEFAULT_URL = "https://claude.ai"
BLANK_URL = "chrome://newtab"
_ALLOWED_BLANK_URLS = frozenset({"about:blank", "chrome://newtab"})
CHROME_BIN = Path("/opt/google/chrome/chrome")
_DEFAULT_STATE_DIR = Path.home() / ".local" / "share" / "claude-guard-browser"

_BLOCKED_LOCAL_PORTS = frozenset({
    53, 80, 123, 443, 853,
    1080, 2080, 2081, 4780, 6960,
    7890, 7891, 7892, 7897, 7898,
    8080, 8889, 9090,
    10808, 10809, 10810, 12334, 17890,
    18053, 18207, 18208, 18411, 18960, 18970,
    20170, 20171, 33210,
})

_OAUTH_PATH_RE = re.compile(rb"^/(?:callback|oauth|auth/callback)(?:[/?]|$)")
_HTTP_LOCAL_RE = re.compile(
    rb"^(GET|HEAD|OPTIONS|POST) http://(localhost|127\.0\.0\.1):(\d{4,5})(/[^\s]*) (HTTP/1\.[01])$"
)
_CONNECT_RE = re.compile(rb"^CONNECT ([a-zA-Z0-9.-]+):443 (HTTP/1\.[01])$")


def _asset_path(rel_project: str, rel_base: str | None = None) -> Path | None:
    candidates: list[Path] = [
        _THIS_DIR / rel_project,
        _SYSTEM_INSTALL_BASE / "project" / rel_project,
    ]
    if rel_base:
        candidates.extend([
            _THIS_DIR.parent / rel_base,
            _SYSTEM_INSTALL_BASE / rel_base,
        ])
    for cand in candidates:
        if cand.exists():
            return cand
    return None


def normalize_url(raw: str | None) -> str:
    url = (raw or "").strip()
    if not url:
        return DEFAULT_URL
    if any(ch in url for ch in ("\r", "\n", "\x00")) or len(url) > 8192:
        raise ValueError("Invalid URL characters or length")
    if url.lower() in _ALLOWED_BLANK_URLS:
        return url.lower()
    if "://" not in url:
        url = "https://" + url
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host or "." not in host:
            raise ValueError(f"Unsupported HTTPS URL: {url}")
        return url
    if scheme == "http" and host in ("localhost", "127.0.0.1"):
        port = parsed.port
        path = (parsed.path or "/").encode("ascii", "ignore")
        if port and 1024 <= port <= 65535 and port not in _BLOCKED_LOCAL_PORTS and _OAUTH_PATH_RE.match(path):
            return url
        raise ValueError(f"Blocked non-OAuth local HTTP URL: {url}")
    raise ValueError(f"Only HTTPS URLs (and localhost OAuth callbacks) are allowed: {url}")


def is_allowed_oauth_callback(request_line: bytes) -> tuple[bytes, int, bytes, bytes] | None:
    """Return (method, port, origin_path, http_ver) if request is a safe localhost OAuth callback."""
    m = _HTTP_LOCAL_RE.match(request_line.strip())
    if not m:
        return None
    method, _host, port_b, path_b, ver = m.groups()
    try:
        port = int(port_b)
    except ValueError:
        return None
    if port < 1024 or port > 65535 or port in _BLOCKED_LOCAL_PORTS:
        return None
    if not _OAUTH_PATH_RE.match(path_b):
        return None
    return method, port, path_b, ver


def accept_languages_for(target_lang: str) -> str:
    tag = (target_lang or "en-US").strip()
    base = tag.split("-", 1)[0].lower() if "-" in tag else tag.lower()
    if base and base != tag.lower():
        return f"{tag},{base}"
    return tag


def ensure_clean_preferences(profile_dir: Path, target_lang: str) -> Path:
    """Persist clean accept_languages & privacy settings in Chrome Default/Preferences."""
    default_dir = profile_dir / "Default"
    default_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    pref_path = default_dir / "Preferences"
    data: dict[str, Any] = {}
    if pref_path.is_file():
        try:
            loaded = json.loads(pref_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, ValueError):
            data = {}

    accept_langs = accept_languages_for(target_lang)
    intl = data.setdefault("intl", {})
    if not isinstance(intl, dict):
        intl = {}
        data["intl"] = intl
    intl["accept_languages"] = accept_langs
    intl["selected_languages"] = accept_langs

    prof = data.setdefault("profile", {})
    if not isinstance(prof, dict):
        prof = {}
        data["profile"] = prof
    cset = prof.setdefault("default_content_setting_values", {})
    if not isinstance(cset, dict):
        cset = {}
        prof["default_content_setting_values"] = cset
    cset["geolocation"] = 2

    trans = data.setdefault("translate", {})
    if isinstance(trans, dict):
        trans["enabled"] = False
    spell = data.setdefault("spellcheck", {})
    if isinstance(spell, dict):
        spell["dictionaries"] = []

    tmp = default_dir / ".Preferences.guard.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, pref_path)
    return pref_path


def ensure_machine_id(state_dir: Path) -> Path:
    mid_path = state_dir / "machine-id"
    if not mid_path.is_file() or len(mid_path.read_text(encoding="ascii", errors="ignore").strip()) != 32:
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        mid_path.write_text(secrets.token_hex(16) + "\n", encoding="ascii")
        os.chmod(mid_path, 0o600)
    return mid_path


def build_fonts_conf(out_path: Path, font_cache_mount: str, allow_cjk: bool = False) -> Path:
    dirs = [
        "/usr/share/fonts/truetype/liberation",
        "/usr/share/fonts/truetype/dejavu",
    ]
    if allow_cjk:
        dirs.append("/usr/share/fonts/opentype/noto")
    dir_xml = "\n".join(f"  <dir>{d}</dir>" for d in dirs)
    cjk_sans = "<family>Noto Sans CJK SC</family>" if allow_cjk else ""
    cjk_serif = "<family>Noto Serif CJK SC</family>" if allow_cjk else ""
    content = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">\n'
        "<fontconfig>\n"
        f"{dir_xml}\n"
        f"  <cachedir>{font_cache_mount}</cachedir>\n"
        "  <alias>\n"
        "    <family>sans-serif</family>\n"
        f"    <prefer><family>Liberation Sans</family><family>DejaVu Sans</family>{cjk_sans}</prefer>\n"
        "  </alias>\n"
        "  <alias>\n"
        "    <family>serif</family>\n"
        f"    <prefer><family>Liberation Serif</family><family>DejaVu Serif</family>{cjk_serif}</prefer>\n"
        "  </alias>\n"
        "  <alias>\n"
        "    <family>monospace</family>\n"
        "    <prefer><family>Liberation Mono</family><family>DejaVu Sans Mono</family></prefer>\n"
        "  </alias>\n"
        "</fontconfig>\n"
    )
    out_path.write_text(content, encoding="utf-8")
    return out_path


def _detect_display() -> dict[str, str]:
    info: dict[str, str] = {}
    if Path("/mnt/wslg/.X11-unix/X0").exists():
        info["x11_dir"] = "/mnt/wslg/.X11-unix"
        info["display"] = os.environ.get("DISPLAY") or ":0"
    elif Path("/tmp/.X11-unix").is_dir() and any(Path("/tmp/.X11-unix").iterdir()):
        info["x11_dir"] = "/tmp/.X11-unix"
        info["display"] = os.environ.get("DISPLAY") or ":0"

    wslg_rt = Path("/mnt/wslg/runtime-dir")
    if (wslg_rt / "wayland-0").exists():
        info["wayland_dir"] = str(wslg_rt)
        info["wayland_display"] = os.environ.get("WAYLAND_DISPLAY") or "wayland-0"
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "")
        wd = os.environ.get("WAYLAND_DISPLAY", "")
        if xdg and wd and (Path(xdg) / wd).exists():
            info["wayland_dir"] = xdg
            info["wayland_display"] = wd
    return info


def build_bwrap_command(
    *,
    runtime_dir: Path,
    state_dir: Path,
    profile_dir: Path,
    downloads_dir: Path,
    fonts_conf: Path,
    machine_id: Path,
    target_tz: str,
    target_lang: str,
    url: str,
    bridge_token: str,
    control_token: str,
    allow_cjk: bool = False,
    headless_probe: bool = False,
    ozone_platform: str = "x11",
) -> tuple[dict[str, str], list[str]]:
    network_helper = _asset_path("network")
    if not network_helper:
        raise FileNotFoundError("Missing guard network helper")
    if not CHROME_BIN.is_file():
        raise FileNotFoundError(f"Google Chrome not found at {CHROME_BIN}")

    uid = os.getuid()
    gid = os.getgid()
    home_str = str(Path.home())
    font_cache_dir = state_dir / ("fontcache-cjk" if allow_cjk else "fontcache")
    font_cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    bwrap: list[str] = [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--uid", str(uid),
        "--gid", str(gid),
        "--cap-drop", "ALL",
        "--new-session",
        "--die-with-parent",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/dev/shm",
        "--tmpfs", "/tmp",
        "--dir", "/run",
        "--dir", "/etc",
        "--dir", "/home",
        "--tmpfs", home_str,
        "--dir", f"{home_str}/.config",
        "--bind", str(profile_dir), f"{home_str}/.config/google-chrome",
        "--bind", str(downloads_dir), f"{home_str}/Downloads",
        "--bind", str(runtime_dir), "/run/claude-gui-browser",
    ]

    for p in ("bin", "sbin", "lib", "lib32", "lib64", "libx32", "libexec", "include", "share"):
        usr_p = "/usr/" + p
        if os.path.isdir(usr_p):
            bwrap.extend(["--ro-bind", usr_p, usr_p])
        if os.path.islink("/" + p):
            bwrap.extend(["--symlink", "usr/" + p, "/" + p])

    bwrap.extend(["--ro-bind", "/opt/google/chrome", "/opt/google/chrome"])
    bwrap.extend(["--dir", "/opt/guard", "--ro-bind", str(_THIS_FILE), "/opt/guard/gui_browser.py"])
    bwrap.extend(["--bind", str(font_cache_dir), "/opt/guard/fontcache"])

    # Strict font isolation: replace /usr/share/fonts with tmpfs and mount ONLY allowed font dirs.
    allowed_font_dirs = [
        d for d in (
            "/usr/share/fonts/truetype/liberation",
            "/usr/share/fonts/truetype/dejavu",
            "/usr/share/fonts/opentype/noto" if allow_cjk else "",
        )
        if d and os.path.isdir(d)
    ]
    bwrap.extend(["--tmpfs", "/usr/share/fonts"])
    for fd in allowed_font_dirs:
        bwrap.extend(["--ro-bind", fd, fd])
    bwrap.extend([
        "--dir", "/etc/fonts",
        "--ro-bind", str(fonts_conf), "/etc/fonts/fonts.conf",
    ])

    policy_file = _asset_path("chrome-policy.json")
    if policy_file:
        bwrap.extend([
            "--dir", "/etc/opt/chrome/policies/managed",
            "--ro-bind", str(policy_file), "/etc/opt/chrome/policies/managed/guard.json",
        ])

    for etc_rel in ("ssl/certs/ca-certificates.crt", "ld.so.cache", "os-release"):
        src = "/etc/" + etc_rel
        if os.path.exists(src):
            bwrap.extend(["--ro-bind", os.path.realpath(src), src])
    bwrap.extend(["--ro-bind", str(machine_id), "/etc/machine-id"])

    tz_file = Path("/usr/share/zoneinfo") / target_tz
    if tz_file.is_file():
        bwrap.extend(["--ro-bind", str(tz_file), "/etc/localtime"])

    for guard_etc, base_etc in (
        ("hosts", None),
        ("passwd", None),
        ("group", None),
        ("resolv.conf", "resolv.conf"),
        ("nsswitch.conf", "nsswitch.conf"),
    ):
        src_p = _asset_path(guard_etc, base_etc)
        if src_p and src_p.is_file():
            bwrap.extend(["--ro-bind", str(src_p), "/etc/" + guard_etc])

    display_info = {} if headless_probe else _detect_display()
    if not headless_probe and not display_info:
        raise RuntimeError("No WSLg X11/Wayland display socket found (/mnt/wslg/.X11-unix or wayland-0)")

    env: dict[str, str] = {
        "HOME": home_str,
        "USER": os.environ.get("USER") or "ubuntu",
        "LOGNAME": os.environ.get("USER") or "ubuntu",
        "PATH": "/usr/bin:/bin",
        "TMPDIR": "/tmp",
        "TZ": target_tz,
        "LANG": f"{target_lang.replace('-', '_')}.UTF-8",
        "LC_ALL": f"{target_lang.replace('-', '_')}.UTF-8",
        "LANGUAGE": f"{target_lang.replace('-', '_')}:{target_lang.split('-', 1)[0]}",
        "FONTCONFIG_FILE": "/etc/fonts/fonts.conf",
        "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
        "CLAUDE_BROWSER_BRIDGE_TOKEN": bridge_token,
        "CLAUDE_BROWSER_CONTROL_TOKEN": control_token,
        "CLAUDE_BROWSER_LANG": target_lang,
        "CLAUDE_BROWSER_ACCEPT_LANG": accept_languages_for(target_lang),
        "CLAUDE_BROWSER_OZONE": ozone_platform,
    }

    if "x11_dir" in display_info:
        bwrap.extend(["--ro-bind", display_info["x11_dir"], "/tmp/.X11-unix"])
        env["DISPLAY"] = display_info["display"]
    if "wayland_dir" in display_info:
        wdir = display_info["wayland_dir"]
        bwrap.extend(["--bind", wdir, "/run/wslg-runtime"])
        env["XDG_RUNTIME_DIR"] = "/run/wslg-runtime"
        env["WAYLAND_DISPLAY"] = display_info["wayland_display"]
    else:
        env["XDG_RUNTIME_DIR"] = "/tmp"

    inner_cmd = ["/usr/bin/python3", "-I", "/opt/guard/gui_browser.py", "--inner"]
    if headless_probe:
        inner_cmd.append("--headless-probe")
    inner_cmd.append(url)

    argv = [
        "/usr/bin/unshare", "--map-root-user", "--net", "--",
        str(network_helper),
        *bwrap,
        "--chdir", home_str,
        "--",
        *inner_cmd,
    ]
    return env, argv


# -------------------- Host-side Fail-Closed Bridge --------------------

async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def _send_403(writer: asyncio.StreamWriter, msg: bytes = b"Forbidden") -> None:
    try:
        writer.write(
            b"HTTP/1.1 403 " + msg + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        await writer.drain()
    except OSError:
        pass


class HostBridge:
    def __init__(self, bridge_token: str, expected_cc: str = "US") -> None:
        self.bridge_token = bridge_token
        self.expected_cc = expected_cc.upper()
        self._last_v2_ok = 0.0

    def _check_proxy_policy(self) -> tuple[str, int]:
        import routing
        now = time.monotonic()
        if now - self._last_v2_ok > 15.0:
            st = routing.v2rayn_state(refresh=True)
            if not st.get("ok"):
                raise OSError(st.get("reason") or "proxy policy failed")
            self._last_v2_ok = now
        return routing.active_proxy()

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        import routing
        upstream: asyncio.StreamWriter | None = None
        try:
            auth_line = await asyncio.wait_for(reader.readuntil(b"\r\n"), 5)
            expected = f"GUARD AUTH {self.bridge_token}\r\n".encode("ascii")
            if not hmac.compare_digest(auth_line, expected):
                await _send_403(writer)
                return

            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 12)
            lines = header.split(b"\r\n")
            first_line = lines[0]

            # 1. HTTPS CONNECT tunnel (public DNS only, resolved via DoH -> active Guard proxy)
            cm = _CONNECT_RE.match(first_line)
            if cm:
                host_b = cm.group(1).lower()
                if (
                    b"." not in host_b
                    or not re.search(rb"[a-z]", host_b.rsplit(b".", 1)[-1])
                    or host_b.endswith((b".localhost", b".local", b".internal", b".home.arpa"))
                ):
                    await _send_403(writer)
                    return
                try:
                    proxy = await asyncio.to_thread(self._check_proxy_policy)
                    dst_ip = (await asyncio.to_thread(routing.destination, host_b)).encode("ascii")
                except Exception:
                    await _send_403(writer, b"Guard Proxy Blocked")
                    return
                try:
                    other, upstream = await asyncio.wait_for(
                        asyncio.open_connection(*proxy), 6
                    )
                except OSError:
                    routing.invalidate_proxy()
                    await _send_403(writer, b"Upstream Unavailable")
                    return
                upstream.write(
                    b"CONNECT " + dst_ip + b":443 HTTP/1.1\r\nHost: " + dst_ip + b":443\r\n\r\n"
                )
                await upstream.drain()
                pumps = [
                    asyncio.create_task(_pipe(reader, upstream)),
                    asyncio.create_task(_pipe(other, writer)),
                ]
                try:
                    await asyncio.gather(*pumps)
                finally:
                    for p in pumps:
                        p.cancel()
                    await asyncio.gather(*pumps, return_exceptions=True)
                return

            # 2. Strictly scoped localhost OAuth callback passthrough (Windows/WSL CLI login)
            cb = is_allowed_oauth_callback(first_line)
            if cb:
                method, port, origin_path, ver = cb
                try:
                    other, upstream = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", port), 3
                    )
                except OSError:
                    writer.write(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                        b"OAuth callback listener not reachable on 127.0.0.1:" + str(port).encode() + b"\n"
                    )
                    await writer.drain()
                    return
                rebuilt = [method + b" " + origin_path + b" " + ver]
                for hline in lines[1:]:
                    if not hline:
                        continue
                    low = hline.lower()
                    if low.startswith((b"proxy-connection:", b"connection:")):
                        continue
                    rebuilt.append(hline)
                rebuilt.append(b"Connection: close")
                upstream.write(b"\r\n".join(rebuilt) + b"\r\n\r\n")
                await upstream.drain()
                pumps = [
                    asyncio.create_task(_pipe(reader, upstream)),
                    asyncio.create_task(_pipe(other, writer)),
                ]
                try:
                    await asyncio.gather(*pumps)
                finally:
                    for p in pumps:
                        p.cancel()
                    await asyncio.gather(*pumps, return_exceptions=True)
                return

            await _send_403(writer)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            if upstream:
                upstream.close()


# -------------------- Inner Sandbox Process --------------------

def _chrome_common_args(profile_dir: str, lang: str, accept_lang: str, ozone: str) -> list[str]:
    args = [
        str(CHROME_BIN),
        f"--user-data-dir={profile_dir}",
        f"--proxy-server=http://127.0.0.1:{INNER_PROXY_PORT}",
        "--proxy-bypass-list=<-loopback>",
        f"--lang={lang}",
        f"--accept-lang={accept_lang}",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--disable-quic",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--disable-translate",
        "--disable-default-apps",
        "--metrics-recording-only",
        "--password-store=basic",
        "--class=ClaudeGuardBrowser",
    ]
    if ozone == "wayland":
        args.append("--ozone-platform=wayland")
    elif ozone == "x11":
        args.append("--ozone-platform=x11")
    elif os.environ.get("WAYLAND_DISPLAY"):
        args.append("--ozone-platform-hint=auto")
    return args


async def _run_inner(url: str, headless_probe: bool = False) -> int:
    bridge_token = os.environ.pop("CLAUDE_BROWSER_BRIDGE_TOKEN", "")
    control_token = os.environ.pop("CLAUDE_BROWSER_CONTROL_TOKEN", "")
    lang = os.environ.pop("CLAUDE_BROWSER_LANG", "en-US")
    accept_lang = os.environ.pop("CLAUDE_BROWSER_ACCEPT_LANG", "en-US,en")
    ozone = os.environ.pop("CLAUDE_BROWSER_OZONE", "x11")

    bridge_sock = "/run/claude-gui-browser/bridge.sock"
    control_sock = "/run/claude-gui-browser/control.sock"
    profile_dir = str(Path.home() / ".config" / "google-chrome")

    async def proxy_relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream: asyncio.StreamWriter | None = None
        try:
            other, upstream = await asyncio.open_unix_connection(bridge_sock)
            upstream.write(f"GUARD AUTH {bridge_token}\r\n".encode("ascii"))
            await upstream.drain()
            pumps = [
                asyncio.create_task(_pipe(reader, upstream)),
                asyncio.create_task(_pipe(other, writer)),
            ]
            try:
                await asyncio.gather(*pumps)
            finally:
                for p in pumps:
                    p.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except OSError:
            pass
        finally:
            writer.close()
            if upstream:
                upstream.close()

    proxy_srv = await asyncio.start_server(proxy_relay, "127.0.0.1", INNER_PROXY_PORT)

    if headless_probe:
        probe_js = (
            "<body><script>(async () => {"
            "const ctx = document.createElement('canvas').getContext('2d');"
            "const m = (f) => { ctx.font = '48px ' + f; return ctx.measureText('测试中文Abc123').width; };"
            "const base = m('sans-serif');"
            "const zh = ['Microsoft YaHei','Microsoft YaHei UI','SimSun','NSimSun','PingFang SC','Hiragino Sans GB','Noto Sans CJK SC','AR PL UMing CN','Droid Sans Fallback']"
            ".filter((f) => m('\"' + f + '\", sans-serif') !== base);"
            "const vendor = ['Alibaba PuHuiTi','FZShuSong-Z01S','FZKai-Z03S','MiSans','HarmonyOS Sans','OPPO Sans']"
            ".filter((f) => m('\"' + f + '\", sans-serif') !== base);"
            "let geo = 'unknown'; try { geo = (await navigator.permissions.query({name:'geolocation'})).state; } catch(e) {}"
            "let cands = [];"
            "try { const pc = new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'}]});"
            "pc.createDataChannel('p'); await new Promise(r => { const t = setTimeout(r, 400);"
            "pc.onicecandidate = e => { if(e.candidate && e.candidate.candidate) cands.push(e.candidate.candidate); else if(!e.candidate){clearTimeout(t);r();} };"
            "pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => {clearTimeout(t);r();}); }); pc.close(); } catch(e) {}"
            "let trace = ''; try { trace = await (await fetch('https://www.cloudflare.com/cdn-cgi/trace')).text(); } catch(e) { trace = 'ERR:' + e; }"
            "document.body.textContent = JSON.stringify({"
            "tz: Intl.DateTimeFormat().resolvedOptions().timeZone,"
            "offset: new Date().getTimezoneOffset(),"
            "intlLocale: Intl.DateTimeFormat().resolvedOptions().locale,"
            "lang: navigator.language,"
            "languages: Array.from(navigator.languages || []),"
            "geo_perm: geo,"
            "zh_fonts: zh,"
            "vendor_fonts: vendor,"
            "webrtc_candidates: cands,"
            "ua: navigator.userAgent,"
            "trace"
            "});"
            "})();</script></body>"
        )
        chrome_args = [
            *_chrome_common_args("/tmp/probe-profile", lang, accept_lang, "x11"),
            "--headless",
            "--disable-software-rasterizer",
            "--virtual-time-budget=3500",
            "--dump-dom",
            "data:text/html," + quote(probe_js),
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *chrome_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                stdin=asyncio.subprocess.DEVNULL,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), 20)
            match = re.search(rb"<body>(\{.*\})</body>", out, re.S)
            if not match:
                print(json.dumps({"ok": False, "error": "probe readback failed"}))
                return 2
            print(match.group(1).decode("utf-8", "ignore"))
            return 0
        finally:
            proxy_srv.close()
            await proxy_srv.wait_closed()

    async def handle_control(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            auth = await asyncio.wait_for(reader.readline(), 2)
            expected = f"CTRL AUTH {control_token}\n".encode("ascii")
            if not hmac.compare_digest(auth, expected):
                writer.write(b"ERR unauthorized\n")
                await writer.drain()
                return
            cmd_line = (await asyncio.wait_for(reader.readline(), 2)).decode("utf-8", "ignore").strip()
            if cmd_line == "PING":
                writer.write(b"OK PONG\n")
                await writer.drain()
                return
            if cmd_line.startswith("OPEN "):
                target = normalize_url(cmd_line[5:].strip())
                opener = await asyncio.create_subprocess_exec(
                    *_chrome_common_args(profile_dir, lang, accept_lang, ozone),
                    target,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                    stdin=asyncio.subprocess.DEVNULL,
                )
                asyncio.create_task(opener.wait())
                writer.write(b"OK OPENED\n")
                await writer.drain()
                return
            writer.write(b"ERR unknown\n")
            await writer.drain()
        except Exception as exc:
            try:
                writer.write(f"ERR {exc}\n".encode("utf-8", "ignore"))
                await writer.drain()
            except OSError:
                pass
        finally:
            writer.close()

    if os.path.exists(control_sock):
        try:
            os.unlink(control_sock)
        except OSError:
            pass
    ctrl_srv = await asyncio.start_unix_server(handle_control, control_sock)
    os.chmod(control_sock, 0o600)

    chrome_args = [*_chrome_common_args(profile_dir, lang, accept_lang, ozone), url]
    proc = await asyncio.create_subprocess_exec(
        *chrome_args,
        stdin=asyncio.subprocess.DEVNULL,
    )
    try:
        return await proc.wait()
    finally:
        ctrl_srv.close()
        proxy_srv.close()
        await asyncio.gather(ctrl_srv.wait_closed(), proxy_srv.wait_closed(), return_exceptions=True)


# -------------------- Outer Launcher & Single-Instance Reuse --------------------

def _try_reuse_instance(state_dir: Path, url: str, allow_cjk: bool) -> bool:
    inst_file = state_dir / "instance.json"
    if not inst_file.is_file():
        return False
    try:
        meta = json.loads(inst_file.read_text(encoding="utf-8"))
        if bool(meta.get("cjk")) != bool(allow_cjk):
            return False
        sock_path = str(meta.get("sock") or "")
        token = str(meta.get("token") or "")
        if not sock_path or not token or not os.path.exists(sock_path):
            return False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect(sock_path)
            s.sendall(f"CTRL AUTH {token}\nOPEN {url}\n".encode("utf-8"))
            resp = s.makefile("rb").readline(256)
            return resp.startswith(b"OK ")
    except (OSError, ValueError):
        return False


def _preflight_check() -> tuple[str, str, str, str]:
    """Verify proxy policy and exit IP country before launching browser. Fail closed."""
    import config
    import panel
    import routing

    cfg = config.load_config()
    expected_cc = str(cfg["region"].get("expected_country") or "US").upper()
    v2 = routing.v2rayn_state(refresh=True)
    if not v2.get("ok"):
        raise RuntimeError(f"已阻断启动隔离浏览器：代理策略未通过（{v2.get('reason') or '未知'}）。")

    target, src = panel.geo("https://api.anthropic.com")
    if not target:
        raise RuntimeError(f"已阻断启动隔离浏览器：无法确认出口 IP 归属地（{src}）。")
    tz, lang = target
    cc_from_lang = lang.split("-", 1)[1].upper() if "-" in lang else ""
    if cc_from_lang != expected_cc and f"({expected_cc}" not in src:
        raise RuntimeError(
            f"已阻断启动隔离浏览器：当前出口 ({src}) 不符合预期地区 {expected_cc}。"
        )
    return tz, lang, expected_cc, src


async def launch_outer(
    url: str,
    *,
    allow_cjk: bool = False,
    headless_probe: bool = False,
    state_dir: Path = _DEFAULT_STATE_DIR,
    ozone_platform: str = "x11",
    preflight_result: tuple[str, str, str, str] | None = None,
) -> int:
    url = normalize_url(url)
    if not headless_probe and _try_reuse_instance(state_dir, url, allow_cjk):
        print(f"已在运行中的 Claude Guard 隔离浏览器打开新标签页: {url}", file=sys.stderr)
        return 0

    tz, lang, expected_cc, src = preflight_result or _preflight_check()

    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    profile_dir = state_dir / "profile"
    downloads_dir = state_dir / "downloads"
    profile_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    downloads_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    ensure_clean_preferences(profile_dir, lang)
    machine_id = ensure_machine_id(state_dir)

    bridge_token = secrets.token_hex(24)
    control_token = secrets.token_hex(24)
    os.umask(0o077)

    with tempfile.TemporaryDirectory(prefix="claude-gui-browser-") as tmp_str:
        runtime_dir = Path(tmp_str)
        os.chmod(runtime_dir, 0o700)
        fonts_conf = build_fonts_conf(runtime_dir / "fonts.conf", "/opt/guard/fontcache", allow_cjk=allow_cjk)
        bridge_sock = runtime_dir / "bridge.sock"
        control_sock = runtime_dir / "control.sock"

        host_bridge = HostBridge(bridge_token, expected_cc=expected_cc)
        bridge_srv = await asyncio.start_unix_server(host_bridge.handle_client, str(bridge_sock))
        os.chmod(bridge_sock, 0o600)

        env, argv = build_bwrap_command(
            runtime_dir=runtime_dir,
            state_dir=state_dir,
            profile_dir=profile_dir,
            downloads_dir=downloads_dir,
            fonts_conf=fonts_conf,
            machine_id=machine_id,
            target_tz=tz,
            target_lang=lang,
            url=url,
            bridge_token=bridge_token,
            control_token=control_token,
            allow_cjk=allow_cjk,
            headless_probe=headless_probe,
            ozone_platform=ozone_platform,
        )

        inst_file = state_dir / "instance.json"
        log_fp = None
        if not headless_probe:
            inst_file.write_text(
                json.dumps({
                    "pid": os.getpid(),
                    "sock": str(control_sock),
                    "token": control_token,
                    "cjk": bool(allow_cjk),
                    "tz": tz,
                    "lang": lang,
                }),
                encoding="utf-8",
            )
            os.chmod(inst_file, 0o600)
            log_path = state_dir / "chrome.log"
            log_fp = open(log_path, "wb")
            os.chmod(log_path, 0o600)
            print(
                f"正在启动 Claude Guard 隔离浏览器 ({tz} / {lang} · 字体隔离={'严格0中文' if not allow_cjk else '仅Noto CJK'} · {src})",
                file=sys.stderr,
            )

        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass

        async with bridge_srv:
            popen_kwargs: dict[str, Any] = {"env": env}
            if log_fp is not None:
                popen_kwargs["stdout"] = log_fp
                popen_kwargs["stderr"] = log_fp
            proc = await asyncio.create_subprocess_exec(*argv, **popen_kwargs)
            wait_task = asyncio.create_task(proc.wait())
            stop_task = asyncio.create_task(stop_event.wait())
            try:
                done, _ = await asyncio.wait(
                    {wait_task, stop_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if stop_task in done and proc.returncode is None:
                    proc.terminate()
                    try:
                        await asyncio.wait_for(wait_task, 3)
                    except asyncio.TimeoutError:
                        proc.kill()
                        await wait_task
                return proc.returncode or 0
            finally:
                for t in (wait_task, stop_task):
                    if not t.done():
                        t.cancel()
                if proc.returncode is None:
                    proc.terminate()
                    try:
                        await asyncio.wait_for(proc.wait(), 3)
                    except asyncio.TimeoutError:
                        proc.kill()
                if log_fp is not None:
                    log_fp.close()
                if not headless_probe:
                    try:
                        if inst_file.is_file():
                            cur = json.loads(inst_file.read_text(encoding="utf-8"))
                            if cur.get("pid") == os.getpid():
                                inst_file.unlink()
                    except (OSError, ValueError):
                        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="claude-guard browser",
        description="Launch a Fail-Closed, font-isolated Chrome window for claude.ai and OAuth.",
    )
    parser.add_argument("url", nargs="?", default=DEFAULT_URL, help="Target HTTPS URL (default: https://claude.ai)")
    parser.add_argument("--blank", action="store_true", help="Open a blank new tab without navigating to claude.ai")
    parser.add_argument("--allow-cjk-font", "--cjk", dest="allow_cjk", action="store_true",
                        help="Allow open-source Noto CJK fonts for readable Chinese UI (still blocks Windows/vendor fonts)")
    parser.add_argument("--check", action="store_true", help="Run a headless self-test of the isolated browser sandbox")
    parser.add_argument("--detach", action="store_true", help="Detach browser process after passing preflight checks")
    parser.add_argument("--foreground", action="store_true", help="Keep launcher attached in the foreground")
    parser.add_argument("--ozone", choices=("auto", "wayland", "x11"), default="x11",
                        help="Display backend for WSLg (default: x11)")
    parser.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--headless-probe", action="store_true", help=argparse.SUPPRESS)

    ns = parser.parse_args(argv)
    if ns.inner:
        return asyncio.run(_run_inner(ns.url, headless_probe=ns.headless_probe))

    try:
        url = normalize_url(BLANK_URL if (ns.blank and ns.url == DEFAULT_URL) else ns.url)
        if not ns.check and _try_reuse_instance(_DEFAULT_STATE_DIR, url, ns.allow_cjk):
            print(f"已在运行中的 Claude Guard 隔离浏览器打开新标签页: {url}", file=sys.stderr)
            return 0
        preflight = _preflight_check()
        if ns.detach and not ns.check:
            cmd = ["/usr/bin/python3", "-I", str(_THIS_FILE), "--ozone", ns.ozone]
            if ns.allow_cjk:
                cmd.append("--allow-cjk-font")
            cmd.append(url)
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
            tz, lang, _cc, src = preflight
            print(
                f"已在后台启动 Claude Guard 隔离浏览器 ({tz} / {lang} · 字体隔离={'严格0中文' if not ns.allow_cjk else '仅Noto CJK'} · {src})",
                file=sys.stderr,
            )
            return 0
        return asyncio.run(
            launch_outer(
                url,
                allow_cjk=ns.allow_cjk,
                headless_probe=ns.check,
                ozone_platform=ns.ozone,
                preflight_result=preflight,
            )
        )
    except (RuntimeError, ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
