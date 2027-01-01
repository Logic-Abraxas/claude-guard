<h1 align="center">Claude Guard</h1>

<p align="center">
  <a href="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml"><img src="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Logic-Abraxas/claude-guard/releases"><img src="https://img.shields.io/github/v/release/Logic-Abraxas/claude-guard?display_name=tag&sort=semver" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20%7C%20WSL2%20%7C%20Ubuntu-brightgreen.svg" alt="Platforms" />
  <img src="https://img.shields.io/badge/deps-zero%20pip%20(Python%20stdlib)-orange.svg" alt="Zero pip dependencies" />
</p>

<p align="center">
  <a href="README.md">简体中文</a> | <strong>English</strong> | <a href="windows/README.md">Windows Native Docs</a> | <a href="SECURITY.md">Security Model</a> | <a href="CHANGELOG.md">Changelog</a>
</p>

A cross-platform **fail-closed network isolation, zero-config multi-proxy auto-discovery, one-click region/language alignment, and 13-point real-time compliance guard** for **Claude Code CLI** on **native Windows 10 / 11** and **WSL2 / Ubuntu Linux** (pure Python stdlib, zero `pip` dependencies).

<p align="center">
  <img src="assets/claude-ojousama-ban.png" width="380" alt="Claude Guard" />
</p>

---

## Quick Install (Windows 10/11 & WSL2 / Ubuntu)

> **Out-of-the-Box Highlights (v1.1.x)**
> * **Zero-Config Multi-Proxy Discovery (`proxy.mode = "auto"`)**: Enforces strict `v2rayN` (TUN + Global) automatically when `v2rayN` is installed, and seamlessly auto-discovers **Clash Verge Rev, Mihomo Party, Clash Nyanpasu, FlClash, Hiddify, NekoBox/NekoRay, Sing-box, Stashbox**, and Windows System Proxy ports otherwise — no manual port lookup needed.
> * **One-Click / Press-Enter Region Alignment**: Whenever system timezone, system language, or browser timezone/language mismatches the exit IP, press **Enter** (or click **OK**) to automatically align all four settings (preserving Windows IME without logout).
> * **Fail-Closed Font-Isolated Interactive Browser (`v1.1.4`)**: Added `claude-guard browser` / `claude-browser` (`--blank`, `--cjk`, `--check`, `--local`) launching real interactive Chrome via WSLg inside `unshare --net` + `bubblewrap` with zero Windows/Chinese vendor fonts, locked `en-US` locale & enterprise WebRTC/geolocation policies, DoH-only HTTPS tunneling, and strictly scoped `localhost` OAuth `/callback` passthrough shared by both Windows and WSL2 CLIs.
> * **Anti-Avalanche, Self-Healing & Long-Session Hardening (`v1.1.5`)**: Multi-provider IP geo failover (`ipinfo.io` + `ipwho.is`) with 6h cache, zero-downgrade transient probe self-healing retry (preventing single proxy blips from aborting concurrent subagents), exponential failure backoff (`15s → 30s → 60s → 120s → 240s → 300s`), WSL2 `D`-state Chrome circuit-breaker + live-upgrade `fontcache` preservation + session-scoped `/etc` snapshots & nested-`bwrap` `//deleted` bind-mount immunity (survives background `unattended-upgrade`/`ldconfig` & live `.deb` upgrades without tripping `#5/#10/#11`), and Windows `Job Object` + `taskkill /T /F` full process-tree cleanup with a `25s` browser timeout budget.

### 1. Windows 10 / 11 Native (Administrator PowerShell)

**Prerequisites**: Official native [Claude Code CLI](https://claude.ai/install.ps1) (`irm https://claude.ai/install.ps1 | iex`), Python 3.9+, Chrome or Edge, and an active proxy.

1. Open **Terminal (Administrator)** / **PowerShell (Administrator)** and run the verified one-liner (downloads the latest Release ZIP and verifies `SHA256SUMS.txt`):
   ```powershell
   irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 | iex
   ```
   *(Offline Release ZIP, Scoop manifest [`packaging/scoop/claude-guard.json`](packaging/scoop/claude-guard.json), and source install instructions are in [`windows/README.md`](windows/README.md).)*

2. Open a **new standard (non-admin)** terminal and verify:
   ```powershell
   where.exe claude          # First line: C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe
   claude-guard version
   claude-guard check        # Should pass 13/13
   ```

### 2. WSL2 / Ubuntu Linux

**Prerequisites**: WSL2 Ubuntu (`networkingMode=mirrored` recommended), official Claude Code CLI (`npm install -g @anthropic-ai/claude-code`), Linux Google Chrome (`/opt/google/chrome/chrome`), and an active proxy.

#### Option A (Recommended): Signed GitHub Pages APT Repository

```bash
curl -fsSL https://logic-abraxas.github.io/claude-guard/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/claude-guard.gpg
echo "deb [signed-by=/usr/share/keyrings/claude-guard.gpg] https://logic-abraxas.github.io/claude-guard stable main" | sudo tee /etc/apt/sources.list.d/claude-guard.list
sudo apt-get update && sudo apt-get install -y claude-guard
```

<details>
<summary>Tip: Fast single-repo APT install/upgrade & scoped local proxy (if <code>sudo apt-get</code> is slow or drops proxy env)</summary>

Because `sudo` resets `http_proxy`/`https_proxy` by default and full `apt-get update` refreshes every Ubuntu/CUDA/PPA repo, you can scope a local proxy to `logic-abraxas.github.io` once and refresh only `claude-guard.list` in ~2 seconds:

```bash
# One-time scoped proxy for claude-guard APT repo only (replace 10808 with your local proxy port if different)
echo 'Acquire::https::Proxy::logic-abraxas.github.io "http://127.0.0.1:10808";' | sudo tee /etc/apt/apt.conf.d/90-claude-guard-proxy

# Refresh only claude-guard.list and install/upgrade (preserves existing /etc/claude-guard/config.toml)
sudo apt-get -o Dir::Etc::sourcelist="sources.list.d/claude-guard.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0" update \
  && sudo apt-get install -y -o Dpkg::Options::="--force-confold" claude-guard
```

</details>

#### Option B: Direct `.deb` or Source Install

```bash
# Direct .deb from GitHub Releases
curl -fsSLO https://github.com/Logic-Abraxas/claude-guard/releases/latest/download/claude-guard_1.1.5_all.deb
sudo apt-get install -y ./claude-guard_1.1.5_all.deb

# Or from source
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

### 3. Upgrading Cheat Sheet

| Target | WSL2 / Ubuntu | Windows 10 / 11 |
|---|---|---|
| **Upgrade Claude Code CLI** (via guard proxy + auto-relock) | `claude update` or `claude-guard update` | `claude update` or `claude-guard update` |
| **Upgrade Claude Guard itself** (keeps `config.toml`) | APT: `sudo apt-get update && sudo apt-get upgrade -y claude-guard` (or fast single-repo tip above)<br>Source: `git pull && sudo ./install.sh` | Re-run in Admin PowerShell:<br>`irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 \| iex` |

---

## Cross-Platform Architecture

```mermaid
flowchart LR
  User["User / Terminal\nclaude & claude-guard"] --> Entry{"Platform Guard Entry\n(Admin/Root-Locked Shim)"}

  subgraph WIN["Windows 10 / 11 Native"]
    direction TB
    W1["WFP Firewall Outbound Block\nIPv4 non-loopback + 100% IPv6"]
    W2["ProgramData ACL + Job Object\nOfficial managed-settings.json"]
    W3["127.0.0.1:18960 Authorized Proxy\n+ Local DoH 127.0.0.1:18053"]
    W1 --> W2 --> W3
  end

  subgraph WSL["WSL2 / Ubuntu Linux"]
    direction TB
    L1["claudedns.slice + iptables-legacy\nBlock non-DoH DNS & IPv6"]
    L2["unshare --net + bwrap + libseccomp\nlo-only netns, zero default route"]
    L3["127.0.0.1:6960 -> UDS Bridge\n192-bit GUARD AUTH + DoH 127.66.0.53:53"]
    L1 --> L2 --> L3
  end

  Entry --> WIN
  Entry --> WSL

  subgraph GATE["Shared 13-Point Fail-Closed Gate & Tiered config.toml"]
    direction TB
    G1["Pre-Launch Gate (13/13) + One-Click Region Sync"]
    G2["UserPromptSubmit Hook (block on fail)"]
    G3["<1ms Proxy authorize() on every CONNECT :443"]
  end

  WIN --> GATE
  WSL --> GATE
  GATE --> Upstream["Auto-Discovered Upstream Proxy\nv2rayN / Clash Verge / Mihomo / FlClash / Hiddify / NekoBox / Sing-box"]
  Upstream --> API["Official Anthropic API\n(Aligned Exit IP + DoH + TZ/Locale)"]
```

| Capability | Windows 10 / 11 Native | WSL2 / Ubuntu Linux |
|---|---|---|
| **Kernel-level Isolation** | Windows Defender Firewall (WFP) per-executable outbound block (non-loopback IPv4 + 100% IPv6) + `Job Object` | `claudedns.slice` cgroup + `unshare --net` + `bwrap` + `libseccomp` + `iptables/ip6tables-legacy` |
| **Mandatory Entry Lock** | Admin-ACL `C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe` prepended to User `PATH` | `~/.local/bin/claude` & `~/.npm-global/bin/claude` symlinked to `/usr/local/lib/claude-dns-guard/entry` |
| **Encrypted Local DoH** | `127.0.0.1:18053` (`ResilientUdpServer` + TCP DoH) | `127.66.0.53:53` (`claude-doh.service` + sandbox `/etc/resolv.conf`) |
| **Authorized HTTPS Proxy** | `127.0.0.1:18960` (SSRF filtering, public `:443` only, `<1ms` hot-path gate) | `127.0.0.1:6960` -> UDS `/run/claude-bridge` (192-bit per-session `GUARD AUTH`) |
| **Managed Policy** | Admin-ACL `C:\Program Files\ClaudeCode\managed-settings.json` + `<15ms` `gate-client.exe` | Read-only `/etc/claude-code/managed-settings.json` |
| **Tiered Configuration** | `C:\ProgramData\ClaudeWindowsGuard\config.toml` + `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml` | `/etc/claude-guard/config.toml` + `~/.config/claude-guard/config.toml` |

---

## Unified `claude-guard` CLI & Tiered `config.toml`

```bash
claude-guard version                         # Print version & platform
claude-guard status [--json]                 # Quick service/daemon, proxy, and config summary
claude-guard check [--json]                  # Full empirical 13-point compliance check
claude-guard doctor [--json]                 # Diagnose entry shims, firewall, services, proxy, Chrome, config
claude-guard sync-region                     # Align system TZ, system language & browser region to exit IP
claude-guard config show [--json]            # Show effective merged config
claude-guard config path                     # Show system & user config.toml paths
claude-guard config get <section.key>        # Read one config key
claude-guard config set [--system] <k> <v>   # Update user config (or root/Admin --system policy)
claude-guard firewall status                 # Check cgroup/iptables (Linux) or WFP rules (Windows)
claude-guard logs                            # Inspect recent guard & sandbox logs (Linux)
claude-guard update                          # Safely upgrade Claude Code CLI through the guard proxy
```

Security-critical settings (`[security]`, `max_clock_skew_sec`, and local daemon ports) can **only** be modified in the root/Administrator-owned system config. User-level config safely controls proxy mode, ports, country, and sandbox options:

```bash
# Force flexible multi-proxy mode even if v2rayN is installed
claude-guard config set proxy.mode any

# Enable WSL2 sandbox peer-CLI broker for calling host `codex` / `agy`
# (Admins can customize the root-protected allowlist via `--system sandbox.peer_cli_tools`)
claude-guard config set sandbox.peer_cli true
sudo claude-guard config set --system sandbox.peer_cli_tools codex,codex2,agy

# Customize target compliance country (default: US)
claude-guard config set region.expected_country US

# Align system & browser timezone/language on demand
claude-guard sync-region

# Modify root/Admin-protected security settings
sudo claude-guard config set --system security.require_official_api true
```

---

## 13-Point Real-Time Compliance Checklist

| # | Check | What Is Empirically Verified |
|---|---|---|
| 1 | **Outbound Isolation** | No public route / `lo`-only netns (Linux) or WFP outbound block (Windows); direct `1.1.1.1:443` fails |
| 2 | **Proxy Connectivity** | `https://www.cloudflare.com/cdn-cgi/trace` succeeds through Guard proxy and returns IPv4 |
| 3 | **DNS Leak Protection** | Local DoH resolves cleanly; direct UDP/TCP `53` & `853` to `1.1.1.1`, WSL DNS, and `223.5.5.5` are blocked |
| 4 | **System TZ & Locale** | System timezone and locale match exit region; UTC clock skew `<= max_clock_skew_sec` (default `60s`) |
| 5 | **Browser TZ, Locale & Isolation** | Headless Chrome JS `Intl.DateTimeFormat`, `navigator.language(s)`, geolocation (`denied`), and Latin-only font isolation (`CJK=0`) pass |
| 6 | **Host Management Interfaces** | `/init`, `/run/WSL`, `docker.sock`, user D-Bus hidden (Linux) or ACL/managed policy verified (Windows); RFC1918 & `169.254.169.254` blocked |
| 7 | **Proxy Outage Fail-Closed** | Broken proxy fails immediately; `outage_check()` verifies zero direct fallback |
| 8 | **Public UDP Block** | UDP probes to public NTP (`123`) and STUN (`3478`, `19302`) are rejected by kernel |
| 9 | **IPv6 Block** | IPv6 disabled / blocked 100%; direct `2606:4700:4700::1111:443` fails |
| 10 | **Exit IP & Country Parity** | Host, CLI `curl`, and headless browser observe the exact same exit IP matching `region.expected_country` (default `US`) |
| 11 | **WebRTC Anti-Leak** | Chrome runs `disable_non_proxied_udp`; live JS `RTCPeerConnection` asserts `srflx=0` and zero non-loopback ICE candidates |
| 12 | **Recursive DNS Exit Geo** | Local DoH queries `o-o.myaddr.l.google.com` / `whoami.ds.akahelp.net` TXT to verify upstream recursive DNS exit country matches target country |
| 13 | **Upstream Proxy Policy** | `v2rayN` mode enforces `EnableTun=true`, `singbox_tun` up, and `Global` routing; `auto`/`any` mode verifies discovered local loopback proxy readiness |

---

## Security, Contributing & License

* **Threat Model & Vulnerability Disclosure**: See [SECURITY.md](SECURITY.md).
* **Changelog**: See [CHANGELOG.md](CHANGELOG.md).
* **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md).
* **License**: [MIT](LICENSE).
