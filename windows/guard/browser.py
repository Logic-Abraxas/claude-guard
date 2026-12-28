"""Windows controlled headless Chrome/Edge probe for locale, timezone, geolocation, WebRTC leak, and exit trace."""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import procutil

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
# Keep total browser wall-clock budget strictly below outer gate.py MEASURE_TIMEOUT_SEC (35s).
DEFAULT_BROWSER_TOTAL_BUDGET_SEC = 25.0
MIN_RETRY_REMAINING_SEC = 3.0

WEBRTC_JS = """<body><script>
(() => {
  let finished = false;
  // Keep a lightweight async data: fetch active while Chromium Mojo IPC
  // (permissions.query + RTCPeerConnection) runs so --virtual-time-budget
  // does not fast-forward and dump the DOM before the async probe resolves.
  (async () => {
    for (let i = 0; i < 2000 && !finished; i++) {
      try { await fetch('data:text/plain,' + i); } catch (e) { break; }
    }
  })();
  (async () => {
    const locale = [Intl.DateTimeFormat().resolvedOptions().timeZone, navigator.language];
    const languages = Array.from(navigator.languages || []);
    let geo_perm = 'unknown';
    try {
      const perm = await navigator.permissions.query({name: 'geolocation'});
      geo_perm = perm.state;
    } catch (e) {
      geo_perm = 'error';
    }
    const candidates = [];
    let state = 'init';
    let error = '';
    try {
      const pc = new RTCPeerConnection({
        iceServers: [
          {urls: 'stun:stun.l.google.com:19302'},
          {urls: 'stun:stun.cloudflare.com:3478'}
        ]
      });
      pc.createDataChannel('guard-probe');
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 300);
        pc.onicecandidate = (e) => {
          if (e.candidate && e.candidate.candidate) {
            candidates.push(e.candidate.candidate);
          } else if (!e.candidate) {
            clearTimeout(timer);
            resolve();
          }
        };
        pc.createOffer().then(o => pc.setLocalDescription(o)).catch((err) => {
          error = String(err);
          clearTimeout(timer);
          resolve();
        });
      });
      state = pc.iceGatheringState || 'done';
      pc.close();
    } catch (e) {
      state = 'error';
      error = String(e);
    }
    document.body.textContent = JSON.stringify({locale, languages, geo_perm, webrtc: {done: !error, state, error, candidates}});
    finished = true;
  })();
})();
</script></body>"""

WEBRTC_PROBE_URL = "data:text/html," + quote(WEBRTC_JS)


def find_browser_exe() -> Path | None:
    env_browser = os.environ.get("CLAUDE_GUARD_BROWSER", "").strip()
    candidates: list[Path] = []
    if env_browser:
        candidates.append(Path(env_browser))

    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")

    candidates.extend([
        Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
    ])
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def analyze_webrtc(raw: Any) -> dict[str, Any]:
    cands = raw.get("candidates") if isinstance(raw, dict) else None
    if not isinstance(cands, list):
        raise ValueError("invalid webrtc probe output")
    srflx: list[str] = []
    non_loopback: list[str] = []
    for line in cands:
        if not isinstance(line, str):
            continue
        tokens = line.split()
        for idx, tok in enumerate(tokens):
            if tok == "typ" and idx + 1 < len(tokens) and tokens[idx + 1] in ("srflx", "prflx", "relay"):
                srflx.append(line)
            cleaned = tok.strip("[]")
            try:
                ip = ipaddress.ip_address(cleaned)
            except ValueError:
                continue
            if not ip.is_loopback and not ip.is_unspecified:
                non_loopback.append(str(ip))
    return {
        "done": bool(raw.get("done")),
        "state": str(raw.get("state", "")),
        "error": str(raw.get("error", "")),
        "candidates": cands,
        "srflx": srflx,
        "non_loopback": sorted(set(non_loopback)),
    }


def _is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _browser_args(browser_exe: Path, user_data_dir: str, proxy_port: int, lang: str, url: str, virtual_time_ms: int | None = None) -> list[str]:
    args = [
        str(browser_exe),
        "--headless",
        "--disable-gpu",
        "--disable-software-rasterizer",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-extensions",
        "--disable-component-update",
        "--disable-sync",
        "--disable-translate",
        "--disable-default-apps",
        "--metrics-recording-only",
        "--mute-audio",
        "--blink-settings=imagesEnabled=false",
        "--deny-permission-prompts",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        f"--user-data-dir={user_data_dir}",
        f"--proxy-server=http://127.0.0.1:{proxy_port}",
        "--proxy-bypass-list=<-loopback>",
        f"--lang={lang}",
        f"--accept-lang={lang}",
    ]
    if _is_windows_admin():
        # Chrome's AppContainer/LPAC NetworkServiceSandbox cannot access Admin-owned
        # ephemeral user-data-dir on Windows 11 when launched from an elevated shell.
        args.append("--disable-features=NetworkServiceSandbox")
    if virtual_time_ms:
        args.append(f"--virtual-time-budget={int(virtual_time_ms)}")
    args.extend(["--dump-dom", url])
    return args


def _cleanup_temp_dir(path: str) -> None:
    for _ in range(3):
        try:
            shutil.rmtree(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(0.05)
    shutil.rmtree(path, ignore_errors=True)


def _run_browser_cmd(args: list[str], timeout: float) -> tuple[int, bytes]:
    """Run headless browser bound to a Windows Job Object and terminate the full process tree on timeout/exit."""
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = _CREATE_NO_WINDOW
    else:
        popen_kwargs["start_new_session"] = True

    job = procutil.create_kill_on_close_job()
    proc = subprocess.Popen(args, **popen_kwargs)
    attached = procutil.assign_handle_to_job(job, getattr(proc, "_handle", None))
    if not attached:
        procutil.assign_pid_to_job(job, proc.pid)

    try:
        stdout, _ = proc.communicate(timeout=timeout)
        return proc.returncode, stdout or b""
    except subprocess.TimeoutExpired:
        procutil.kill_process_tree(proc.pid, job=job, force_taskkill=True)
        try:
            proc.communicate(timeout=2)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        raise
    except Exception:
        if proc.poll() is None:
            procutil.kill_process_tree(proc.pid, job=job, force_taskkill=True)
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
        raise
    finally:
        # Reap any lingering Chromium helper children (renderer/network/crashpad) so temp dir unlocks cleanly.
        if job:
            procutil.terminate_job(job, 1)
            procutil.close_handle(job)
        if proc.poll() is None:
            procutil.kill_process_tree(proc.pid, force_taskkill=True)
            try:
                proc.wait(timeout=2)
            except Exception:
                pass


def run_probe(
    proxy_port: int,
    lang: str = "en-US",
    timeout: float = 15.0,
    total_budget: float = DEFAULT_BROWSER_TOTAL_BUDGET_SEC,
) -> dict[str, Any]:
    exe = find_browser_exe()
    if exe is None:
        raise FileNotFoundError("Chrome/Edge not found")
    deadline = time.monotonic() + total_budget
    last_err: Exception | None = None
    for attempt in range(3):
        remaining = deadline - time.monotonic()
        if attempt > 0 and remaining < MIN_RETRY_REMAINING_SEC:
            break
        attempt_timeout = min(timeout, max(1.0, remaining))
        prof = tempfile.mkdtemp(prefix="claude-guard-chrome-")
        try:
            rc, stdout = _run_browser_cmd(
                _browser_args(exe, prof, proxy_port, lang, WEBRTC_PROBE_URL, virtual_time_ms=2500),
                timeout=attempt_timeout,
            )
            if rc != 0 or not stdout:
                raise RuntimeError(f"headless browser failed (rc={rc})")
            match = re.search(rb"<body>(\{.*\})</body>", stdout, re.S)
            if not match:
                raise ValueError("browser probe readback failed")
            payload = json.loads(match.group(1).decode("utf-8", "ignore"))
            return {
                "browser": exe.name,
                "locale": payload.get("locale"),
                "languages": payload.get("languages"),
                "geo_perm": payload.get("geo_perm"),
                "webrtc": analyze_webrtc(payload.get("webrtc")),
            }
        except subprocess.TimeoutExpired:
            # Timeout already killed the full browser process tree; abort retries immediately
            # so cumulative duration stays well below outer gate.py's 35s timeout.
            raise
        except Exception as exc:
            last_err = exc
        finally:
            _cleanup_temp_dir(prof)
    raise last_err or ValueError("browser probe failed")


def fetch_url(
    url: str,
    proxy_port: int,
    lang: str = "en-US",
    timeout: float = 15.0,
    total_budget: float = DEFAULT_BROWSER_TOTAL_BUDGET_SEC,
) -> str:
    exe = find_browser_exe()
    if exe is None:
        raise FileNotFoundError("Chrome/Edge not found")
    deadline = time.monotonic() + total_budget
    last_err: Exception | None = None
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if attempt > 0 and remaining < MIN_RETRY_REMAINING_SEC:
            break
        attempt_timeout = min(timeout, max(1.0, remaining))
        prof = tempfile.mkdtemp(prefix="claude-guard-chrome-")
        try:
            rc, stdout = _run_browser_cmd(
                _browser_args(exe, prof, proxy_port, lang, url),
                timeout=attempt_timeout,
            )
            if rc != 0 or not stdout:
                raise RuntimeError(f"headless browser fetch failed (rc={rc})")
            return stdout.decode("utf-8", "ignore")
        except subprocess.TimeoutExpired:
            raise
        except Exception as exc:
            last_err = exc
        finally:
            _cleanup_temp_dir(prof)
    raise last_err or RuntimeError("headless browser fetch failed")


_BLOCKED_LOCAL_OAUTH_PORTS = frozenset({
    53, 80, 123, 443, 853,
    1080, 2080, 2081, 4780, 6960,
    7890, 7891, 7892, 7897, 7898,
    8080, 8889, 9090,
    10808, 10809, 10810, 12334, 17890,
    18053, 18207, 18208, 18411, 18960, 18970,
    20170, 20171, 33210,
})
_OAUTH_CALLBACK_PATH_RE = re.compile(r"^/(?:callback|oauth|auth/callback)(?:[/?]|$)")


def normalize_browser_url(raw: str | None) -> str:
    """Allow only HTTPS URLs and safe localhost OAuth callback URLs."""
    from urllib.parse import urlsplit

    url = (raw or "").strip()
    if not url:
        return "https://claude.ai"
    if any(ch in url for ch in ("\r", "\n", "\x00")) or len(url) > 8192:
        raise ValueError("Invalid URL characters or length")
    if url.lower() in ("about:blank", "chrome://newtab"):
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
        path = parsed.path or "/"
        if port and 1024 <= port <= 65535 and port not in _BLOCKED_LOCAL_OAUTH_PORTS and _OAUTH_CALLBACK_PATH_RE.match(path):
            return url
        raise ValueError(f"Blocked non-OAuth local HTTP URL: {url}")
    raise ValueError(f"Only HTTPS URLs (and localhost OAuth callbacks) are allowed: {url}")


def accept_languages_for(target_lang: str) -> str:
    tag = (target_lang or "en-US").strip()
    base = tag.split("-", 1)[0].lower() if "-" in tag else tag.lower()
    if base and base != tag.lower():
        return f"{tag},{base}"
    return tag


def ensure_clean_chrome_preferences(profile_dir: Path, target_lang: str = "en-US") -> Path:
    """Enforce clean en-US accept_languages and denied geolocation in isolated Chrome profile."""
    default_dir = profile_dir / "Default"
    default_dir.mkdir(parents=True, exist_ok=True)
    pref_path = default_dir / "Preferences"
    data: dict[str, Any] = {}
    if pref_path.is_file():
        try:
            loaded = json.loads(pref_path.read_text(encoding="utf-8-sig"))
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
    os.replace(tmp, pref_path)
    return pref_path


def find_wslg_exe() -> Path | None:
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    for cand in (
        Path(pf) / "WSL" / "wslg.exe",
        Path(local_app) / "Microsoft" / "WindowsApps" / "wslg.exe",
        Path(sysroot) / "System32" / "wslg.exe",
        Path(sysroot) / "System32" / "wsl.exe",
    ):
        if cand.is_file():
            return cand
    return None


def detect_wsl_isolated_browser() -> tuple[Path, str] | None:
    """Return (launcher_exe, wsl_script_path) if WSL2 has Claude Guard's isolated GUI browser."""
    if sys.platform != "win32":
        return None
    wsl_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wsl.exe"
    if not wsl_exe.is_file():
        return None
    probe_cmd = (
        'for p in /usr/local/lib/claude-dns-guard/project/gui_browser.py /usr/local/bin/claude-browser "$HOME/.local/bin/claude-browser"; do '
        'if [ -x "$p" ]; then printf "%s\n" "$p"; exit 0; fi; done; exit 1'
    )
    try:
        res = subprocess.run(
            [str(wsl_exe), "--", "bash", "-lc", probe_cmd],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=6,
            creationflags=_CREATE_NO_WINDOW,
        )
        if res.returncode == 0 and res.stdout.strip():
            launcher = find_wslg_exe() or wsl_exe
            return launcher, res.stdout.strip().splitlines()[0].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def launch_isolated_browser(
    url: str = "https://claude.ai",
    *,
    proxy_port: int = 18960,
    lang: str = "en-US",
    allow_cjk: bool = False,
    local_only: bool = False,
    check_only: bool = False,
    state_dir: Path | None = None,
) -> tuple[bool, str]:
    """Launch a Fail-Closed isolated browser for claude.ai / OAuth.

    Prefers WSLg font-isolated Chrome (0/100 fingerprint score, shared session with WSL CLI)
    when available; falls back to an isolated local Chrome/Edge profile over the Guard proxy.
    """
    safe_url = normalize_browser_url(url)

    if not local_only:
        wsl_info = detect_wsl_isolated_browser()
        if wsl_info is not None:
            launcher_exe, wsl_script = wsl_info
            wsl_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wsl.exe"
            if check_only:
                args = [str(wsl_exe), "--", wsl_script, "--check"]
                if allow_cjk:
                    args.append("--allow-cjk-font")
                res = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
                return res.returncode == 0, (res.stdout or res.stderr).strip()
            args = [str(launcher_exe), "--", wsl_script]
            if allow_cjk:
                args.append("--allow-cjk-font")
            args.append(safe_url)
            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if sys.platform == "win32":
                popen_kwargs["creationflags"] = _CREATE_NO_WINDOW | getattr(subprocess, "DETACHED_PROCESS", 0)
            subprocess.Popen(args, **popen_kwargs)
            return True, f"已通过 WSLg 启动 0 分字体隔离浏览器: {safe_url}"

    if check_only:
        data = run_probe(proxy_port=proxy_port, lang=lang)
        return True, json.dumps(data, ensure_ascii=False, indent=2)

    exe = find_browser_exe()
    if exe is None:
        return False, "未找到可用的 Chrome/Edge 或 WSLg 隔离浏览器。"

    base_dir = state_dir or (Path(os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")) / "ClaudeWindowsGuard")
    profile_dir = base_dir / "browser-profile"
    ensure_clean_chrome_preferences(profile_dir, lang)
    accept_langs = accept_languages_for(lang)
    args = [
        str(exe),
        f"--user-data-dir={profile_dir}",
        f"--proxy-server=http://127.0.0.1:{proxy_port}",
        "--proxy-bypass-list=<-loopback>",
        f"--lang={lang}",
        f"--accept-lang={accept_langs}",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--disable-quic",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-translate",
        "--disable-sync",
        safe_url,
    ]
    popen_kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0)
    subprocess.Popen(args, **popen_kwargs)
    return True, f"已启动本地隔离 {exe.name} 窗口（经守卫代理 127.0.0.1:{proxy_port} · {lang}）: {safe_url}"
