# Claude Guard

<p align="center">
  <a href="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml"><img src="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Logic-Abraxas/claude-guard/releases"><img src="https://img.shields.io/github/v/release/Logic-Abraxas/claude-guard?display_name=tag&sort=semver" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-WSL2%20%7C%20Ubuntu%20%7C%20Windows%2010%2F11-brightgreen.svg" alt="Platforms" />
  <img src="https://img.shields.io/badge/deps-zero%20pip%20(Python%20stdlib)-orange.svg" alt="Zero pip dependencies" />
</p>

<p align="center">
  <a href="README.md">简体中文</a> | <strong>English</strong> | <a href="windows/README.md">Windows Native Docs</a> | <a href="SECURITY.md">Security Model</a> | <a href="CHANGELOG.md">Changelog</a>
</p>

A cross-platform **fail-closed network isolation, region/timezone alignment, and 13-point real-time compliance guard** for **Claude Code CLI** on **WSL2 / Ubuntu Linux** and **native Windows 10 / 11**.

Both platforms share the exact same 13-point compliance model, a unified `claude-guard` management CLI, tiered Admin/User `config.toml` configuration, and zero third-party `pip` dependencies (Python standard library only). If any core compliance check fails, Claude Guard blocks launch, blocks prompt submission (`UserPromptSubmit` hook), and blocks outbound HTTPS proxy tunnels (`403 Guard blocked`) — zero direct fallback, zero leaks.

---

## Cross-Platform Architecture

```mermaid
flowchart LR
  User["User / Terminal\nclaude & claude-guard"] --> Entry{"Platform Guard Entry\n(Admin/Root-Locked Shim)"}

  subgraph WSL["WSL2 / Ubuntu Linux"]
    direction TB
    L1["claudedns.slice + iptables-legacy\nBlock non-DoH DNS & IPv6"]
    L2["unshare --net + bwrap + libseccomp\nlo-only netns, zero default route"]
    L3["127.0.0.1:6960 -> UDS Bridge\n192-bit GUARD AUTH + DoH 127.66.0.53:53"]
    L1 --> L2 --> L3
  end

  subgraph WIN["Windows 10 / 11 Native"]
    direction TB
    W1["WFP Firewall Outbound Block\nIPv4 non-loopback + 100% IPv6"]
    W2["ProgramData ACL + Job Object\nOfficial managed-settings.json"]
    W3["127.0.0.1:18960 Authorized Proxy\n+ Local DoH 127.0.0.1:18053"]
    W1 --> W2 --> W3
  end

  Entry --> WSL
  Entry --> WIN

  subgraph GATE["Shared 13-Point Fail-Closed Gate & Tiered config.toml"]
    direction TB
    G1["Pre-Launch Gate (13/13)"]
    G2["UserPromptSubmit Hook (block on fail)"]
    G3["<1ms Proxy authorize() on every CONNECT :443"]
  end

  WSL --> GATE
  WIN --> GATE
  GATE --> Upstream["Upstream Proxy\nv2rayN TUN+Global / Clash / Mihomo / Sing-box"]
  Upstream --> API["Official Anthropic API\n(Aligned Exit IP + DoH + TZ/Locale)"]
```

| Capability | WSL2 / Ubuntu Linux (`.deb` / APT / `install.sh`) | Windows 10 / 11 Native (`bootstrap.ps1` / Release ZIP / Scoop) |
|---|---|---|
| **Kernel-level Isolation** | `claudedns.slice` cgroup + `unshare --net` + `bwrap` + `libseccomp` + `iptables/ip6tables-legacy` | Windows Defender Firewall (WFP) per-executable outbound block (non-loopback IPv4 + 100% IPv6) + `Job Object` lifecycle |
| **Mandatory Entry Lock** | `~/.local/bin/claude` & `~/.npm-global/bin/claude` symlinked to `/usr/local/lib/claude-dns-guard/entry` (self-healing) | Admin-ACL `C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe` prepended to User `PATH` (auto-relocked on update) |
| **Encrypted Local DoH** | `127.66.0.53:53` (`claude-doh.service` + sandbox `/etc/resolv.conf`) | `127.0.0.1:18053` (`ResilientUdpServer` + TCP DoH) |
| **Authorized HTTPS Proxy** | `127.0.0.1:6960` -> UDS `/run/claude-bridge` (192-bit per-session `GUARD AUTH`) | `127.0.0.1:18960` (SSRF filtering, public `:443` only, `<1ms` hot-path gate) |
| **Managed Policy** | Read-only `/etc/claude-code/managed-settings.json` | Admin-ACL `C:\Program Files\ClaudeCode\managed-settings.json` + native `<15ms` `gate-client.exe` |
| **Tiered Configuration** | `/etc/claude-guard/config.toml` + `~/.config/claude-guard/config.toml` | `C:\ProgramData\ClaudeWindowsGuard\config.toml` + `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml` |
| **Unified CLI** | `claude-guard version \| status \| check \| doctor \| config \| firewall \| logs \| update` | Matching `claude-guard` subcommands (`--json`, `daemon`, `sync-tz`) |

---

## 13-Point Real-Time Compliance Checklist

| # | Check | What Is Empirically Verified |
|---|---|---|
| 1 | **Outbound Isolation** | No public route / `lo`-only netns (Linux) or WFP outbound block (Windows); direct `1.1.1.1:443` fails |
| 2 | **Proxy Connectivity** | `https://www.cloudflare.com/cdn-cgi/trace` succeeds through Guard proxy and returns IPv4 |
| 3 | **DNS Leak Protection** | Local DoH resolves cleanly; direct UDP/TCP `53` & `853` to `1.1.1.1`, WSL DNS, and `223.5.5.5` are blocked |
| 4 | **System TZ & Locale** | Host, sandbox/CLI env, system timezone, and locale match exit region; UTC clock skew `<= max_clock_skew_sec` (default `60s`) |
| 5 | **Browser TZ, Locale & Isolation** | Headless Chrome JS `Intl.DateTimeFormat`, `navigator.language(s)`, geolocation (`denied`), and Latin-only font isolation (`CJK=0`) pass |
| 6 | **Host Management Interfaces** | `/init`, `/run/WSL`, `docker.sock`, user D-Bus hidden (Linux) or ACL/managed policy verified (Windows); RFC1918 & `169.254.169.254` blocked |
| 7 | **Proxy Outage Fail-Closed** | Broken proxy returns failure immediately; `outage_check()` verifies zero direct fallback |
| 8 | **Public UDP Block** | UDP probes to public NTP (`123`) and STUN (`3478`, `19302`) are rejected by kernel |
| 9 | **IPv6 Block** | IPv6 disabled / blocked 100%; direct `2606:4700:4700::1111:443` fails |
| 10 | **Exit IP & Country Parity** | Host, CLI `curl`, and headless browser observe the exact same exit IP matching `region.expected_country` (default `US`) |
| 11 | **WebRTC Anti-Leak** | Chrome runs `disable_non_proxied_udp`; live JS `RTCPeerConnection` asserts `srflx=0` and zero non-loopback ICE candidates |
| 12 | **Recursive DNS Exit Geo** | Local DoH queries `o-o.myaddr.l.google.com` / `whoami.ds.akahelp.net` TXT to verify upstream recursive DNS exit country matches target country |
| 13 | **Upstream Proxy Policy** | Strict mode enforces `v2rayN` (`EnableTun=true`, `singbox_tun` up, `Global` routing); flexible mode verifies local loopback proxy readiness |

---

## Installation

### WSL2 / Ubuntu Linux

#### Option 1 (Recommended): APT Repository or `.deb` Package

```bash
# Add the free GitHub Pages APT repository (auto-updates via apt upgrade)
curl -fsSL https://logic-abraxas.github.io/claude-guard/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/claude-guard.gpg
echo "deb [signed-by=/usr/share/keyrings/claude-guard.gpg] https://logic-abraxas.github.io/claude-guard stable main" | sudo tee /etc/apt/sources.list.d/claude-guard.list
sudo apt-get update && sudo apt-get install -y claude-guard
```

Or install a `.deb` package directly from [GitHub Releases](https://github.com/Logic-Abraxas/claude-guard/releases):

```bash
curl -fsSLO https://github.com/Logic-Abraxas/claude-guard/releases/latest/download/claude-guard_1.1.0_all.deb
sudo apt-get install -y ./claude-guard_1.1.0_all.deb
```

#### Option 2: Install from Source

```bash
git clone https://github.com/Logic-Abraxas/claude-guard.git
cd claude-guard
sudo ./install.sh --install-deps
```

Ensure `$HOME/.local/bin` precedes `$HOME/.npm-global/bin` in your `PATH`, then verify:

```bash
which claude
claude-guard version
claude-guard status
claude-guard check
```

### Windows 10 / 11 Native (Administrator PowerShell)

#### Option 1 (Recommended): One-Line Verified Bootstrap

```powershell
irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 | iex
```

`bootstrap.ps1` fetches the latest `claude-guard-windows-v*.zip` from GitHub Releases, verifies its SHA-256 against `SHA256SUMS.txt`, and invokes `install.ps1`.

#### Option 2: Release ZIP, Scoop, or Source Checkout

* **Release ZIP**: Download `claude-guard-windows-v*.zip` from [GitHub Releases](https://github.com/Logic-Abraxas/claude-guard/releases), extract, and run `powershell -ExecutionPolicy Bypass -File .\install.ps1` as Administrator.
* **Scoop**: Use [`packaging/scoop/claude-guard.json`](packaging/scoop/claude-guard.json).
* **From source**: Clone the repo and run `.\windows\install.ps1` in Administrator PowerShell.

Open a **new standard (non-admin)** terminal and verify:

```powershell
where.exe claude
claude-guard version
claude-guard check
claude-guard doctor
```

---

## Unified `claude-guard` CLI

```bash
claude-guard version                         # Print version & platform
claude-guard status [--json]                 # Quick service/daemon, proxy, and config summary
claude-guard check [--json]                  # Full empirical 13-point compliance check
claude-guard doctor [--json]                 # Diagnose entry shims, firewall, services, v2rayN, Chrome, config
claude-guard config show [--json]            # Show effective merged config
claude-guard config path                     # Show system & user config.toml paths
claude-guard config get <section.key>        # Read one config key
claude-guard config set [--system] <k> <v>   # Update user config (or root/Admin --system policy)
claude-guard sync-region                     # Align system TZ, system language & browser region to exit IP
claude-guard firewall status                 # Check cgroup/iptables (Linux) or WFP rules (Windows)
claude-guard logs                            # Inspect recent guard & sandbox logs (Linux)
claude-guard update                          # Safely upgrade Claude Code CLI through the guard proxy
```

---

## Tiered `config.toml`, Zero-Config Proxy Discovery & One-Click Region Sync

* **Zero-Config Multi-Proxy Discovery (`proxy.mode = "auto"`, default)**: Enforces strict `v2rayN` (TUN + Global) automatically when `v2rayN` is installed, and seamlessly auto-discovers **Clash Verge Rev, Mihomo Party, Clash Nyanpasu, FlClash, Hiddify, NekoBox/NekoRay, Sing-box, Stashbox**, and Windows System Proxy ports when `v2rayN` is not installed.
* **One-Click / Press-Enter Region Alignment**: Whenever system timezone, system locale, or browser timezone/language mismatches the exit IP, Claude Guard prompts interactively — pressing **Enter** or clicking **OK** aligns all four settings automatically (using `distro-region` on WSL2 and `tzutil /s` + `Set-Culture` on Windows).

Security-critical settings (`[security]`, `max_clock_skew_sec`, and local daemon ports) can **only** be modified in the root/Administrator-owned system config (`/etc/claude-guard/config.toml` or `C:\ProgramData\ClaudeWindowsGuard\config.toml`). User-level config (`~/.config/claude-guard/config.toml` or `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml`) safely controls proxy mode, ports, country, and sandbox options:

```bash
# Force flexible multi-proxy mode even if v2rayN is installed
claude-guard config set proxy.mode any

# Enable WSL2 sandbox peer-CLI broker for calling host `codex` / `agy`
claude-guard config set sandbox.peer_cli true

# Customize target compliance country (default: US)
claude-guard config set region.expected_country US

# Align system & browser timezone/language on demand
claude-guard sync-region

# Modify root/Admin-protected security settings
sudo claude-guard config set --system security.require_official_api true
```

See [`system/config.example.toml`](system/config.example.toml) and [`windows/config.example.toml`](windows/config.example.toml) for all keys.

---

## Security, Contributing & License

* **Threat Model & Vulnerability Disclosure**: See [SECURITY.md](SECURITY.md).
* **Changelog**: See [CHANGELOG.md](CHANGELOG.md).
* **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md).
* **License**: [MIT](LICENSE).
