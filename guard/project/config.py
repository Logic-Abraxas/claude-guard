"""Unified tiered TOML configuration for Claude Guard (WSL2 / Ubuntu Linux)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

INSTALL_BASE = Path("/usr/local/lib/claude-dns-guard")
SYSTEM_CONFIG_PATH = Path("/etc/claude-guard/config.toml")

OFFICIAL_ANTHROPIC_HOSTS = frozenset({
    "api.anthropic.com",
    "claude.ai",
    "console.anthropic.com",
    "auth.anthropic.com",
})

DEFAULT_FALLBACK_PORTS = [10808, 7897, 7890, 7891, 6960, 10809, 2080, 12334, 20171, 1080, 8889]
DEFAULT_PEER_CLI_TOOLS = ["codex", "agy"]
_PEER_TOOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_RESERVED_PEER_TOOLS = frozenset({"claude", "claude-browser"})

# Only non-security preferences may be overridden in user-writable ~/.config/claude-guard/config.toml.
# Security policy ([security]), clock skew ceiling, and sandbox.peer_cli_tools belong exclusively to root-owned /etc/claude-guard/config.toml.
USER_OVERRIDABLE_KEYS: dict[str, frozenset[str]] = {
    "proxy": frozenset({"mode", "strict_v2rayn", "v2rayn_port", "v2rayn_dir", "fallback_ports"}),
    "region": frozenset({"expected_country", "auto_sync_region", "confirm_before_sync"}),
    "sandbox": frozenset({"peer_cli", "shared_home", "font_isolation"}),
}

DEFAULT_CONFIG: dict[str, dict[str, Any]] = {
    "proxy": {
        "mode": "auto",  # "auto" | "v2rayn" | "any"
        "strict_v2rayn": True,
        "v2rayn_port": 10808,
        "v2rayn_dir": "",
        "fallback_ports": list(DEFAULT_FALLBACK_PORTS),
    },
    "region": {
        "expected_country": "US",
        "auto_sync_region": True,
        "confirm_before_sync": True,
        "max_clock_skew_sec": 60,
    },
    "sandbox": {
        "peer_cli": False,
        "peer_cli_tools": list(DEFAULT_PEER_CLI_TOOLS),
        "shared_home": True,
        "font_isolation": True,
    },
    "security": {
        "require_official_api": True,
        "block_bare_flag": True,
    },
}


def user_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "claude-guard" / "config.toml"


def guard_version() -> str:
    candidates = [
        Path(__file__).resolve().parent.parent / "VERSION",
        Path(__file__).resolve().parent.parent.parent / "VERSION",
        INSTALL_BASE / "VERSION",
    ]
    for p in candidates:
        if p.is_file():
            try:
                v = p.read_text(encoding="utf-8").strip()
                if v:
                    return v
            except OSError:
                continue
    return "1.1.1"


def _strip_inline_comment(raw: str) -> str:
    in_quote = None
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return raw[:idx].strip()
    return raw.strip()


def _parse_toml_value(raw: str) -> Any:
    val = _strip_inline_comment(raw)
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_value(part) for part in inner.split(",") if part.strip()]
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return bytes(val[1:-1], "utf-8").decode("unicode_escape")
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal stdlib TOML loader compatible with Python 3.9+ (uses tomllib on 3.11+)."""
    try:
        import tomllib  # type: ignore[import-not-found]
        return tomllib.loads(text)
    except Exception:
        pass
    data: dict[str, Any] = {}
    section: dict[str, Any] = data
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        sec_m = re.fullmatch(r"\[([A-Za-z0-9_.-]+)\]", line)
        if sec_m:
            cur = data
            for part in sec_m.group(1).split("."):
                cur = cur.setdefault(part, {})
            section = cur
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip()
            if key:
                section[key] = _parse_toml_value(v)
    return data


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in base.items():
        if isinstance(v, dict):
            out[k] = dict(v)
        elif isinstance(v, list):
            out[k] = list(v)
        else:
            out[k] = v
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        elif isinstance(v, list):
            out[k] = list(v)
        else:
            out[k] = v
    return out


def _filter_user_overrides(parsed: dict[str, Any]) -> dict[str, Any]:
    filtered: dict[str, Any] = {}
    for sec, allowed in USER_OVERRIDABLE_KEYS.items():
        raw_sec = parsed.get(sec)
        if isinstance(raw_sec, dict):
            kept = {k: v for k, v in raw_sec.items() if k in allowed}
            if kept:
                filtered[sec] = kept
    return filtered


def _env_bool(name: str) -> bool | None:
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return None


def _reconcile_proxy_mode(cfg: dict[str, dict[str, Any]], parsed_layers: list[dict[str, Any]]) -> None:
    explicit_mode = None
    explicit_strict = None
    for layer in parsed_layers:
        p = layer.get("proxy")
        if not isinstance(p, dict):
            continue
        if "mode" in p and str(p["mode"]).strip().lower() in ("auto", "v2rayn", "any"):
            explicit_mode = str(p["mode"]).strip().lower()
        if "strict_v2rayn" in p and isinstance(p["strict_v2rayn"], bool):
            explicit_strict = p["strict_v2rayn"]

    if explicit_strict is False:
        cfg["proxy"]["mode"] = "any"
        cfg["proxy"]["strict_v2rayn"] = False
    elif explicit_mode in ("auto", "v2rayn", "any"):
        cfg["proxy"]["mode"] = explicit_mode
        cfg["proxy"]["strict_v2rayn"] = explicit_mode != "any"
    elif explicit_strict is True:
        cfg["proxy"]["mode"] = "v2rayn"
        cfg["proxy"]["strict_v2rayn"] = True
    else:
        cfg["proxy"]["mode"] = "auto"
        cfg["proxy"]["strict_v2rayn"] = True


def load_config(
    system_path: Path | None = None,
    user_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    cfg = _deep_merge(DEFAULT_CONFIG, {})
    parsed_layers: list[dict[str, Any]] = []

    sys_file = system_path if system_path is not None else SYSTEM_CONFIG_PATH
    if sys_file.is_file():
        try:
            parsed = parse_simple_toml(sys_file.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                cfg = _deep_merge(cfg, parsed)
                parsed_layers.append(parsed)
        except OSError:
            pass

    usr_file = user_path if user_path is not None else user_config_path()
    if usr_file.is_file():
        try:
            parsed = parse_simple_toml(usr_file.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                filtered = _filter_user_overrides(parsed)
                cfg = _deep_merge(cfg, filtered)
                parsed_layers.append(filtered)
        except OSError:
            pass

    _reconcile_proxy_mode(cfg, parsed_layers)

    # Safe per-session environment overrides (never weaken [security])
    if os.environ.get("CLAUDE_GUARD_ALLOW_OTHER_PROXY", "").strip() == "1":
        cfg["proxy"]["strict_v2rayn"] = False
        cfg["proxy"]["mode"] = "any"
    env_mode = os.environ.get("CLAUDE_GUARD_PROXY_MODE", "").strip().lower()
    if env_mode in ("auto", "v2rayn", "any"):
        cfg["proxy"]["mode"] = env_mode
        cfg["proxy"]["strict_v2rayn"] = env_mode != "any"
    if os.environ.get("CLAUDE_V2RAYN_DIR", "").strip():
        cfg["proxy"]["v2rayn_dir"] = os.environ["CLAUDE_V2RAYN_DIR"].strip()
    if os.environ.get("CLAUDE_GUARD_EXPECTED_COUNTRY", "").strip():
        cfg["region"]["expected_country"] = os.environ["CLAUDE_GUARD_EXPECTED_COUNTRY"].strip().upper()

    peer_env = _env_bool("CLAUDE_GUARD_ENABLE_PEER_CLI")
    if peer_env is not None:
        cfg["sandbox"]["peer_cli"] = peer_env
    iso_env = _env_bool("CLAUDE_GUARD_ISOLATE_PROJECT_HOMES")
    if iso_env is not None:
        cfg["sandbox"]["shared_home"] = not iso_env
    font_env = _env_bool("CLAUDE_GUARD_FONT_ISOLATION")
    if font_env is not None:
        cfg["sandbox"]["font_isolation"] = font_env

    # Normalize expected_country & fallback_ports
    cc = str(cfg["region"].get("expected_country") or "US").strip().upper()
    cfg["region"]["expected_country"] = cc if re.fullmatch(r"[A-Z]{2}", cc) else "US"
    raw_ports = cfg["proxy"].get("fallback_ports")
    if isinstance(raw_ports, list):
        ports = [int(p) for p in raw_ports if isinstance(p, int) and 1 <= p <= 65535]
        cfg["proxy"]["fallback_ports"] = ports or list(DEFAULT_FALLBACK_PORTS)
    else:
        cfg["proxy"]["fallback_ports"] = list(DEFAULT_FALLBACK_PORTS)
    raw_tools = cfg["sandbox"].get("peer_cli_tools")
    if isinstance(raw_tools, list):
        tools: list[str] = []
        for item in raw_tools:
            if (
                isinstance(item, str)
                and _PEER_TOOL_RE.fullmatch(item)
                and item not in _RESERVED_PEER_TOOLS
                and item not in tools
            ):
                tools.append(item)
        cfg["sandbox"]["peer_cli_tools"] = tools or list(DEFAULT_PEER_CLI_TOOLS)
    else:
        cfg["sandbox"]["peer_cli_tools"] = list(DEFAULT_PEER_CLI_TOOLS)
    return cfg


def format_toml_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, list):
        return "[" + ", ".join(format_toml_value(x) for x in val) + "]"
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def dump_toml(cfg: dict[str, dict[str, Any]]) -> str:
    lines: list[str] = []
    for sec, values in cfg.items():
        if not isinstance(values, dict) or not values:
            continue
        lines.append(f"[{sec}]")
        for k, v in values.items():
            lines.append(f"{k} = {format_toml_value(v)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def coerce_setting(section: str, key: str, raw_value: str) -> Any:
    if section not in DEFAULT_CONFIG or key not in DEFAULT_CONFIG[section]:
        raise KeyError(f"Unknown config key: {section}.{key}")
    default_val = DEFAULT_CONFIG[section][key]
    if isinstance(default_val, bool):
        low = raw_value.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"{section}.{key} expects boolean (true/false)")
    if isinstance(default_val, int):
        val = int(raw_value.strip())
        if "port" in key and not (1 <= val <= 65535):
            raise ValueError(f"{section}.{key} must be between 1 and 65535")
        if val < 0:
            raise ValueError(f"{section}.{key} must be >= 0")
        return val
    if isinstance(default_val, list):
        parts = [p.strip().strip('"').strip("'") for p in raw_value.strip().strip("[]").split(",") if p.strip()]
        if section == "sandbox" and key == "peer_cli_tools":
            tools: list[str] = []
            for tok in parts:
                if not _PEER_TOOL_RE.fullmatch(tok) or tok in _RESERVED_PEER_TOOLS:
                    raise ValueError(f"Invalid peer CLI tool name: {tok!r}")
                if tok not in tools:
                    tools.append(tok)
            if not tools:
                raise ValueError("sandbox.peer_cli_tools requires at least one valid tool name")
            return tools
        ports = [int(p) for p in parts]
        if not ports or any(not (1 <= p <= 65535) for p in ports):
            raise ValueError(f"{section}.{key} expects comma-separated valid ports")
        return ports
    val_str = raw_value.strip()
    if section == "proxy" and key == "mode":
        val_str = val_str.lower()
        if val_str not in ("auto", "v2rayn", "any"):
            raise ValueError("proxy.mode must be one of: auto, v2rayn, any")
    if section == "region" and key == "expected_country":
        val_str = val_str.upper()
        if not re.fullmatch(r"[A-Z]{2}", val_str):
            raise ValueError("region.expected_country must be a 2-letter ISO country code (e.g. US, GB, JP)")
    return val_str


def set_config_value(
    section: str,
    key: str,
    raw_value: str,
    *,
    system: bool = False,
    target_path: Path | None = None,
) -> tuple[Path, Any]:
    val = coerce_setting(section, key, raw_value)
    if not system:
        allowed = USER_OVERRIDABLE_KEYS.get(section, frozenset())
        if key not in allowed:
            raise PermissionError(
                f"{section}.{key} is a root-protected policy setting; use `sudo claude-guard config set --system {section}.{key} {raw_value}`"
            )
    path = target_path if target_path is not None else (SYSTEM_CONFIG_PATH if system else user_config_path())
    current: dict[str, Any] = {}
    if path.is_file():
        try:
            parsed = parse_simple_toml(path.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                current = parsed
        except OSError:
            pass
    current.setdefault(section, {})
    if not isinstance(current[section], dict):
        current[section] = {}
    current[section][key] = val
    if section == "proxy" and key == "strict_v2rayn":
        current[section]["mode"] = "v2rayn" if val else "any"
    elif section == "proxy" and key == "mode":
        current[section].pop("strict_v2rayn", None)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump_toml(current), encoding="utf-8")
    return path, val
