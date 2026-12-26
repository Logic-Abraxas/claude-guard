# Security Policy & Threat Model

## Scope and Design Philosophy

**Claude Guard** is a local **fail-closed network isolation, egress verification, and environment alignment harness** for the official Anthropic Claude Code CLI on **WSL2 / Ubuntu Linux** and **Windows 10 / 11**.

Its core security property is **fail-closed enforcement**: if any required invariant (firewall rules, proxy reachability, encrypted DNS, IPv6/UDP/WebRTC blocking, exit country/IP consistency, timezone/locale alignment, or clock skew) cannot be empirically verified, Claude Guard blocks launch, blocks `UserPromptSubmit` hooks, and returns `403 Guard blocked` on outbound `CONNECT` tunnels rather than falling back to direct internet access.

---

## Trust Boundaries

### WSL2 / Ubuntu Linux
- **Root-owned enforcement layer**: `/usr/local/lib/claude-dns-guard/`, `/etc/claude-guard/config.toml`, `/etc/systemd/system/claude-*.service`, and `/etc/sudoers.d/claude-distro-region` are owned by `root:root`.
- **Network & kernel isolation**: Every Claude session runs inside `claudedns.slice` (cgroup-scoped `iptables-legacy`/`ip6tables-legacy` blocking direct TCP/UDP 53 & 853), a private network namespace (`unshare --net` with only `lo`, no default route, and `disable_ipv6=1`), `bubblewrap` (`--cap-drop ALL`, host sockets `/init`, `/run/WSL`, `/run/docker.sock`, `/run/user/<uid>/bus` hidden), and `libseccomp` (allowing only `AF_INET` and `AF_UNIX`, blocking `AF_INET6`/`AF_NETLINK`/`AF_PACKET`, `ptrace`, `io_uring_setup`, `process_vm_writev`, and `pidfd_getfd`).
- **Cryptographic bridge authentication**: Direct access to `/run/claude-bridge` over `AF_UNIX` is prevented by a per-session 192-bit random `GUARD AUTH` token held solely by `inner.py` and stripped from the environment before executing `/opt/claude/claude`.
- **Admin vs. user config tiering**: `/etc/claude-guard/config.toml` (root-owned) controls security invariants (`[security]`). User-writable `~/.config/claude-guard/config.toml` may only override non-security preferences (proxy selection, expected country, peer CLI toggle, shared home toggle).
- **Opt-in Peer CLI broker (`peer-cli`)**: Disabled by default. When explicitly enabled, only executables on the root-protected `sandbox.peer_cli_tools` allowlist in `/etc/claude-guard/config.toml` (defaults to `["codex", "agy"]`, non-overridable by user-level config) may be invoked on the host inside `app.slice`; host credentials (`~/.codex`, `~/.gemini`, `~/.ssh`) remain unmounted inside the Claude sandbox.

### Windows 10 / 11 Native
- **Admin-protected enforcement layer**: `C:\ProgramData\ClaudeWindowsGuard` and `C:\Program Files\ClaudeCode\managed-settings.json` are locked with hardened NTFS ACLs (`SYSTEM` + `Administrators` Full Control, standard `Users` Read & Execute).
- **Kernel egress enforcement**: Windows Defender Firewall (WFP) rules in group `Claude Windows Guard` block all non-loopback IPv4 and 100% IPv6 outbound protocols (`Protocol=Any`) for the real `claude.exe` and `guard-probe.exe`.
- **Anti-hijack shim & config boundaries**: Native `claude.exe` and `gate-client.exe` resolve their installation root strictly from their own binary directory (ignoring untrusted environment overrides), and `[security]` / local daemon port settings are honored exclusively from `C:\ProgramData\ClaudeWindowsGuard\config.toml`.

---

## Explicit Non-Goals (Important Boundaries)

Claude Guard is an engineering tool for **local network hygiene and fail-closed isolation**. It explicitly does **NOT**:

1. **Guarantee account eligibility, IP reputation, or immunity from third-party risk controls or bans.** Exit IP reputation, ASN type, account history, payment methods, and provider policies are outside the control of any local guard.
2. **Defend against a compromised host `root` / Windows `Administrator` account.** An attacker or user with `root`/`Administrator` privileges can modify firewall rules, config files, or binaries directly.
3. **Protect unrelated applications outside the guarded Claude Code process** (e.g., regular desktop browsers unless you separately configure OS/browser privacy and proxy/TUN rules).
4. **Bypass authentication, rate limits, or terms of service.** Claude Guard enforces official endpoints by default (`require_official_api = true`) and does not ship credentials or proxies.

---

## Reporting a Vulnerability

If you discover a security bypass, SSRF bug, privilege escalation issue (e.g., in `distro-region`, `install.sh`, `install.ps1`, or `bridge.py`), or leak vector:

1. **Do not** disclose sensitive exploit details publicly before a fix is available.
2. Open a GitHub Security Advisory (preferred) on `Logic-Abraxas/claude-guard`, or contact the maintainer privately via GitHub with:
   - Affected platform (WSL2 / Linux / Windows) and version (`claude-guard version`)
   - Minimal reproduction steps and expected vs. actual behavior
   - Impact assessment (e.g., DNS leak, firewall bypass, privilege escalation)
3. We aim to acknowledge reports within 72 hours and publish a patched release with full credit (unless you prefer anonymity).
