"""Configuration, path discovery, and Windows<->IANA timezone mapping for Claude Windows Guard."""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

def _resolve_install_base() -> Path:
    # Security: derive install base strictly from the code's own location or the
    # admin-protected ProgramData path — never from untrusted CLAUDE_GUARD_HOME env.
    pkg_parent = Path(__file__).resolve().parent.parent
    if (pkg_parent / "install-meta.json").is_file():
        return pkg_parent
    return Path(r"C:\ProgramData\ClaudeWindowsGuard")


INSTALL_BASE = _resolve_install_base()
MANAGED_SETTINGS_PATH = Path(r"C:\Program Files\ClaudeCode\managed-settings.json")
FIREWALL_GROUP = "Claude Windows Guard"

DEFAULT_FALLBACK_PORTS = [10808, 7897, 7890, 7891, 6960, 10809, 2080, 12334, 20171, 1080, 8889]

# Only non-security user preferences may be overridden by user-writable
# %LOCALAPPDATA%\ClaudeWindowsGuard\config.toml. Security policy ([security])
# and local daemon ports belong exclusively to admin-protected ProgramData.
_USER_OVERRIDABLE_KEYS: dict[str, frozenset[str]] = {
    "proxy": frozenset({"mode", "strict_v2rayn", "v2rayn_port", "v2rayn_dir", "fallback_ports"}),
    "region": frozenset({"expected_country", "auto_sync_timezone", "confirm_before_sync"}),
}

DEFAULT_CONFIG: dict[str, dict[str, Any]] = {
    "proxy": {
        "mode": "auto",  # "auto" | "v2rayn" | "any"
        "strict_v2rayn": True,
        "v2rayn_port": 10808,
        "v2rayn_dir": "",
        "fallback_ports": list(DEFAULT_FALLBACK_PORTS),
        "guard_proxy_port": 18960,
        "gate_port": 18411,
        "doh_address": "127.0.0.1",
        "doh_port": 18053,
    },
    "region": {
        "expected_country": "US",
        "auto_sync_timezone": False,
        "confirm_before_sync": True,
        "max_clock_skew_sec": 60,
    },
    "security": {
        "require_official_api": True,
        "block_bare_flag": True,
        "require_firewall": True,
    },
}

# Canonical CLDR Windows TimeZone ID -> primary IANA TimeZone
WINDOWS_TO_IANA: dict[str, str] = {
    "Eastern Standard Time": "America/New_York",
    "US Eastern Standard Time": "America/Indianapolis",
    "Central Standard Time": "America/Chicago",
    "Mountain Standard Time": "America/Denver",
    "US Mountain Standard Time": "America/Phoenix",
    "Pacific Standard Time": "America/Los_Angeles",
    "Alaskan Standard Time": "America/Anchorage",
    "Aleutian Standard Time": "America/Adak",
    "Hawaiian Standard Time": "Pacific/Honolulu",
    "Atlantic Standard Time": "America/Halifax",
    "Newfoundland Standard Time": "America/St_Johns",
    "UTC": "Etc/UTC",
    "GMT Standard Time": "Europe/London",
    "Greenwich Standard Time": "Atlantic/Reykjavik",
    "W. Europe Standard Time": "Europe/Berlin",
    "Romance Standard Time": "Europe/Paris",
    "Central Europe Standard Time": "Europe/Budapest",
    "Central European Standard Time": "Europe/Warsaw",
    "E. Europe Standard Time": "Europe/Chisinau",
    "FLE Standard Time": "Europe/Kiev",
    "GTB Standard Time": "Europe/Bucharest",
    "Tokyo Standard Time": "Asia/Tokyo",
    "Korea Standard Time": "Asia/Seoul",
    "Singapore Standard Time": "Asia/Singapore",
    "China Standard Time": "Asia/Shanghai",
    "Taipei Standard Time": "Asia/Taipei",
    "AUS Eastern Standard Time": "Australia/Sydney",
    "AUS Central Standard Time": "Australia/Darwin",
    "W. Australia Standard Time": "Australia/Perth",
    "New Zealand Standard Time": "Pacific/Auckland",
    "India Standard Time": "Asia/Kolkata",
    "SE Asia Standard Time": "Asia/Bangkok",
    "Israel Standard Time": "Asia/Jerusalem",
    "Arabian Standard Time": "Asia/Dubai",
    "E. South America Standard Time": "America/Sao_Paulo",
    "SA Pacific Standard Time": "America/Bogota",
    "Central Standard Time (Mexico)": "America/Mexico_City",
}

# IANA TimeZone (including US/global aliases) -> Windows TimeZone ID
IANA_TO_WINDOWS: dict[str, str] = {v: k for k, v in WINDOWS_TO_IANA.items()}
IANA_TO_WINDOWS.update({
    # US Eastern aliases
    "America/New_York": "Eastern Standard Time",
    "America/Detroit": "Eastern Standard Time",
    "America/Indiana/Indianapolis": "Eastern Standard Time",
    "America/Indianapolis": "Eastern Standard Time",
    "America/Kentucky/Louisville": "Eastern Standard Time",
    "America/Kentucky/Monticello": "Eastern Standard Time",
    "America/Indiana/Marengo": "Eastern Standard Time",
    "America/Indiana/Petersburg": "Eastern Standard Time",
    "America/Indiana/Vevay": "Eastern Standard Time",
    "America/Indiana/Vincennes": "Eastern Standard Time",
    "America/Indiana/Winamac": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Montreal": "Eastern Standard Time",
    "US/Eastern": "Eastern Standard Time",
    # US Central aliases
    "America/Chicago": "Central Standard Time",
    "America/Indiana/Knox": "Central Standard Time",
    "America/Indiana/Tell_City": "Central Standard Time",
    "America/Menominee": "Central Standard Time",
    "America/North_Dakota/Beulah": "Central Standard Time",
    "America/North_Dakota/Center": "Central Standard Time",
    "America/North_Dakota/New_Salem": "Central Standard Time",
    "America/Winnipeg": "Central Standard Time",
    "US/Central": "Central Standard Time",
    # US Mountain aliases
    "America/Denver": "Mountain Standard Time",
    "America/Boise": "Mountain Standard Time",
    "America/Edmonton": "Mountain Standard Time",
    "US/Mountain": "Mountain Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "US/Arizona": "US Mountain Standard Time",
    # US Pacific aliases
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "US/Pacific": "Pacific Standard Time",
    # US Alaska / Hawaii
    "America/Anchorage": "Alaskan Standard Time",
    "America/Juneau": "Alaskan Standard Time",
    "America/Nome": "Alaskan Standard Time",
    "America/Sitka": "Alaskan Standard Time",
    "America/Yakutat": "Alaskan Standard Time",
    "US/Alaska": "Alaskan Standard Time",
    "Pacific/Honolulu": "Hawaiian Standard Time",
    "US/Hawaii": "Hawaiian Standard Time",
    # Common international aliases
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Chongqing": "China Standard Time",
    "Asia/Macau": "China Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Brussels": "Romance Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Lisbon": "GMT Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "UTC": "UTC",
    "Etc/UTC": "UTC",
    "Etc/GMT": "UTC",
})

OFFICIAL_ANTHROPIC_HOSTS = frozenset({
    "api.anthropic.com",
    "claude.ai",
    "console.anthropic.com",
    "auth.anthropic.com",
})


def runtime_dir() -> Path:
    local_app = os.environ.get("LOCALAPPDATA")
    base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
    return base / "ClaudeWindowsGuard" / "run"


def user_state_dir() -> Path:
    local_app = os.environ.get("LOCALAPPDATA")
    base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
    return base / "ClaudeWindowsGuard"


def _parse_toml_scalar(raw: str) -> Any:
    val = raw.strip()
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_scalar(part) for part in inner.split(",") if part.strip()]
    # Strip trailing inline comment outside quotes
    if val.startswith('"'):
        m = re.match(r'^"((?:\\.|[^"\\])*)"', val)
        if m:
            return bytes(m.group(1), "utf-8").decode("unicode_escape")
    if val.startswith("'"):
        m = re.match(r"^'([^']*)'", val)
        if m:
            return m.group(1)
    if "#" in val:
        val = val.split("#", 1)[0].strip()
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal stdlib TOML loader (works on Python 3.9+ without tomllib)."""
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
                section[key] = _parse_toml_scalar(v)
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
    for sec, allowed in _USER_OVERRIDABLE_KEYS.items():
        raw_sec = parsed.get(sec)
        if isinstance(raw_sec, dict):
            kept = {k: v for k, v in raw_sec.items() if k in allowed}
            if kept:
                filtered[sec] = kept
    return filtered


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


def load_config() -> dict[str, dict[str, Any]]:
    cfg = _deep_merge(DEFAULT_CONFIG, {})
    parsed_layers: list[dict[str, Any]] = []
    # 1. Admin-protected system config (full control over [proxy], [region], [security])
    sys_cfg = INSTALL_BASE / "config.toml"
    if sys_cfg.is_file():
        try:
            parsed = parse_simple_toml(sys_cfg.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                cfg = _deep_merge(cfg, parsed)
                parsed_layers.append(parsed)
        except OSError:
            pass

    # 2. User-level config (restricted to safe preferences; cannot weaken [security] or hijack daemon ports)
    user_cfg = user_state_dir() / "config.toml"
    if user_cfg.is_file():
        try:
            parsed = parse_simple_toml(user_cfg.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                filtered = _filter_user_overrides(parsed)
                cfg = _deep_merge(cfg, filtered)
                parsed_layers.append(filtered)
        except OSError:
            pass

    _reconcile_proxy_mode(cfg, parsed_layers)

    # 3. Safe per-session environment overrides (never weaken [security] or redirect daemon ports)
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
    raw_ports = cfg["proxy"].get("fallback_ports")
    if isinstance(raw_ports, list):
        ports = [int(p) for p in raw_ports if isinstance(p, int) and 1 <= p <= 65535]
        cfg["proxy"]["fallback_ports"] = ports or list(DEFAULT_FALLBACK_PORTS)
    else:
        cfg["proxy"]["fallback_ports"] = list(DEFAULT_FALLBACK_PORTS)
    return cfg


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
    return "1.0.0"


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
        parts = [p.strip() for p in raw_value.strip().strip("[]").split(",") if p.strip()]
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
        allowed = _USER_OVERRIDABLE_KEYS.get(section, frozenset())
        if key not in allowed:
            raise PermissionError(
                f"{section}.{key} is an Admin-protected policy setting; run as Administrator with --system"
            )
    path = target_path if target_path is not None else ((INSTALL_BASE / "config.toml") if system else (user_state_dir() / "config.toml"))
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


def load_install_meta() -> dict[str, Any]:
    meta_path = INSTALL_BASE / "install-meta.json"
    if meta_path.is_file():
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
    return {}


def normalize_win_path(p: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(p)))


def is_guard_shim_path(p: str | Path) -> bool:
    norm = normalize_win_path(p)
    base_norm = normalize_win_path(INSTALL_BASE)
    return norm.startswith(base_norm + os.sep) or norm == base_norm


def detect_real_claude_bin() -> Path | None:
    meta = load_install_meta()
    candidates: list[Path] = []
    if meta.get("real_claude_bin"):
        candidates.append(Path(str(meta["real_claude_bin"])))

    home = Path.home()
    local_app = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
    roaming_app = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))

    candidates.extend([
        home / ".local" / "bin" / "claude.exe",
        local_app / "Programs" / "claude" / "claude.exe",
        local_app / "AnthropicClaude" / "claude.exe",
        roaming_app / "npm" / "node_modules" / "@anthropic-ai" / "claude-code" / "bin" / "claude.exe",
    ])

    found_which = shutil.which("claude.exe")
    if found_which:
        candidates.append(Path(found_which))

    for cand in candidates:
        try:
            if cand.is_file() and not is_guard_shim_path(cand):
                return cand.resolve()
        except OSError:
            continue
    return None


def probe_exe_path() -> Path:
    meta = load_install_meta()
    if meta.get("probe_exe"):
        return Path(str(meta["probe_exe"]))
    return INSTALL_BASE / "bin" / "guard-probe.exe"


def windows_tz_to_iana(win_tz: str) -> str | None:
    key = (win_tz or "").strip()
    if not key:
        return None
    if key in WINDOWS_TO_IANA:
        return WINDOWS_TO_IANA[key]
    low = key.lower()
    for k, v in WINDOWS_TO_IANA.items():
        if k.lower() == low:
            return v
    return None


def iana_to_windows_tz(iana_tz: str) -> str | None:
    key = (iana_tz or "").strip()
    if not key:
        return None
    if key in IANA_TO_WINDOWS:
        return IANA_TO_WINDOWS[key]
    low = key.lower()
    for k, v in IANA_TO_WINDOWS.items():
        if k.lower() == low:
            return v
    return None


def timezones_equivalent(iana_a: str | None, iana_b: str | None) -> bool:
    if not iana_a or not iana_b:
        return False
    a = iana_a.strip()
    b = iana_b.strip()
    if a.lower() == b.lower():
        return True
    wa = iana_to_windows_tz(a)
    wb = iana_to_windows_tz(b)
    if wa and wb and wa.lower() == wb.lower():
        return True
    return False
