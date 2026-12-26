import asyncio
import json
import os
import shutil
import signal
import struct
from pathlib import Path

PEER_PORT = 18208
ALLOWED_TOOLS = ("codex", "agy")
MAX_REQ_BYTES = 1024 * 1024
CHUNK_SIZE = 32768


def enabled(base_dir):
    env_val = os.environ.get("CLAUDE_GUARD_ENABLE_PEER_CLI", "").strip().lower()
    if env_val in ("1", "true", "yes", "on"):
        return True
    if env_val in ("0", "false", "no", "off"):
        return False
    try:
        import config
        if config.load_config()["sandbox"].get("peer_cli"):
            return True
    except Exception:
        pass
    cfg = Path(base_dir) / "project/peer-cli.json"
    if cfg.is_file():
        try:
            return bool(json.loads(cfg.read_text()).get("enabled"))
        except (OSError, ValueError):
            return False
    return False


def allowed_tools():
    try:
        import config
        raw = config.load_config()["sandbox"].get("peer_cli_tools")
        if isinstance(raw, list) and raw:
            return tuple(raw)
    except Exception:
        pass
    return ALLOWED_TOOLS


def resolve_tool(tool):
    if tool not in allowed_tools():
        return None
    home = Path.home()
    if tool == "codex":
        candidates = [home / ".npm-global/bin/codex", home / ".local/bin/codex", Path("/usr/local/bin/codex")]
    else:
        candidates = [home / ".local/bin" / tool, home / ".npm-global/bin" / tool, Path("/usr/local/bin") / tool]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    found = shutil.which(tool)
    return found if found and os.access(found, os.X_OK) else None


def resolve_cwd(req_cwd, session_cwd):
    base = Path(session_cwd).resolve()
    if not isinstance(req_cwd, str) or not req_cwd:
        return str(base)
    if req_cwd == "/workspace":
        target = base
    elif req_cwd.startswith("/workspace/"):
        target = (base / req_cwd[len("/workspace/"):]).resolve()
    else:
        target = Path(req_cwd).resolve()
    if target.is_dir():
        return str(target)
    return str(base)


def _host_env():
    home = str(Path.home())
    env = dict(os.environ)
    for key in list(env.keys()):
        if key in ("CLAUDECODE", "CLAUDE_DOH_PROXY_PORT") or key.startswith("CLAUDE_CODE_"):
            env.pop(key, None)
    extra_paths = [f"{home}/.local/bin", f"{home}/.npm-global/bin"]
    cur_path = env.get("PATH", "/usr/bin:/bin")
    parts = [p for p in cur_path.split(":") if p]
    for p in reversed(extra_paths):
        if p not in parts:
            parts.insert(0, p)
    env["PATH"] = ":".join(parts)
    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    # Ensure peer CLIs use the real host proxy, never the sandbox's internal 6960 listener
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        if env.get(k, "").rstrip("/") == "http://127.0.0.1:6960":
            env.pop(k, None)
    if not (env.get("https_proxy") or env.get("HTTPS_PROXY")):
        try:
            from routing import active_proxy
            host, port = active_proxy()
            url = f"http://{host}:{port}"
            for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                env[k] = url
        except Exception:
            pass
    return env


async def _read_frame(reader, timeout=None):
    hdr = await (asyncio.wait_for(reader.readexactly(5), timeout) if timeout else reader.readexactly(5))
    ftype = hdr[:1]
    (length,) = struct.unpack("!I", hdr[1:5])
    if length > MAX_REQ_BYTES:
        raise ValueError("frame too large")
    payload = await (asyncio.wait_for(reader.readexactly(length), timeout) if timeout else reader.readexactly(length)) if length else b""
    return ftype, payload


async def _send_frame(writer, write_lock, ftype, payload):
    async with write_lock:
        writer.write(ftype + struct.pack("!I", len(payload)) + payload)
        await writer.drain()


async def _kill_proc_group(proc):
    if proc is None or proc.returncode is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        await asyncio.wait_for(proc.wait(), 2.0)
        return
    except (asyncio.TimeoutError, OSError):
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        await proc.wait()
    except OSError:
        pass


async def handle_peer(reader, writer, session_cwd):
    write_lock = asyncio.Lock()
    proc = None
    try:
        ftype, payload = await _read_frame(reader, timeout=10)
        if ftype != b"R":
            await _send_frame(writer, write_lock, b"E", b"peer-cli: invalid request frame\n")
            await _send_frame(writer, write_lock, b"X", json.dumps({"rc": 2}).encode())
            return
        req = json.loads(payload.decode("utf-8"))
        tool = req.get("tool")
        args = req.get("args")
        if tool not in allowed_tools() or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            await _send_frame(writer, write_lock, b"E", f"peer-cli: disallowed tool or args ({tool!r})\n".encode("utf-8"))
            await _send_frame(writer, write_lock, b"X", json.dumps({"rc": 2}).encode())
            return
        exe = resolve_tool(tool)
        if not exe:
            await _send_frame(writer, write_lock, b"E", f"peer-cli: '{tool}' is not installed on host\n".encode("utf-8"))
            await _send_frame(writer, write_lock, b"X", json.dumps({"rc": 127}).encode())
            return
        run_cwd = resolve_cwd(req.get("cwd"), session_cwd)
        env = _host_env()
        argv = [exe, *args]
        # Move peer CLI into app.slice so claudedns.slice iptables rules don't interfere with host DNS/gRPC
        if os.path.isdir("/run/systemd/system") and os.access("/usr/bin/systemd-run", os.X_OK):
            argv = ["/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--slice=app.slice", "--", *argv]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=run_cwd,
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )

        client_gone = asyncio.Event()

        async def pump_stdin():
            try:
                while True:
                    ft, data = await _read_frame(reader)
                    if ft != b"I":
                        continue
                    if not data:
                        if proc.stdin and not proc.stdin.is_closing():
                            if proc.stdin.can_write_eof():
                                proc.stdin.write_eof()
                            proc.stdin.close()
                        break
                    if proc.stdin and not proc.stdin.is_closing():
                        proc.stdin.write(data)
                        await proc.stdin.drain()
                # Keep watching client socket so Ctrl+C / timeout kills child immediately
                while await reader.read(1):
                    pass
                if proc.returncode is None:
                    client_gone.set()
                    await _kill_proc_group(proc)
            except (asyncio.IncompleteReadError, OSError, ValueError):
                if proc.returncode is None:
                    client_gone.set()
                    await _kill_proc_group(proc)

        async def pump_out(stream, ftype_out):
            try:
                while chunk := await stream.read(CHUNK_SIZE):
                    await _send_frame(writer, write_lock, ftype_out, chunk)
            except OSError:
                client_gone.set()
                await _kill_proc_group(proc)

        t_in = asyncio.create_task(pump_stdin())
        t_out = asyncio.create_task(pump_out(proc.stdout, b"O"))
        t_err = asyncio.create_task(pump_out(proc.stderr, b"E"))
        try:
            await asyncio.gather(t_out, t_err)
            rc = await proc.wait()
        finally:
            t_in.cancel()
            await asyncio.gather(t_in, return_exceptions=True)

        if not client_gone.is_set():
            await _send_frame(writer, write_lock, b"X", json.dumps({"rc": rc}).encode())
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        await _kill_proc_group(proc)
        try:
            writer.close()
        except Exception:
            pass
