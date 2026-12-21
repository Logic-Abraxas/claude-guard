# Changelog

All notable changes to **Claude Guard** are documented in this file.
This project follows [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-21

### Added
- **Unified `claude-guard` Management CLI** across both WSL2/Linux (`/usr/local/bin/claude-guard`) and Windows (`claude-guard.exe`):
  - `version`, `status [--json]`, `check [--json]`, `doctor [--json]`, `config [show|path|get|set]`, `firewall status`, `logs`, `update`, `setup` (Linux), `daemon` / `sync-tz` (Windows).
- **Unified Tiered `config.toml` Configuration** on WSL2/Linux (`/etc/claude-guard/config.toml` + user-scoped `~/.config/claude-guard/config.toml`), matching Windows' admin/user trust boundary and unlocking multi-proxy support (v2rayN, Clash Verge, Mihomo, Sing-box, Stashbox, or custom local HTTP proxy) and configurable `expected_country`.
- **Native Windows 10 / 11 Guard (`windows/`)**:
  - Windows Defender Firewall (WFP) process-level IPv4 non-loopback + 100% IPv6 outbound blocking for `claude.exe` and `guard-probe.exe`.
  - Native compiled .NET shims (`claude.exe`, `claude-guard.exe`, `gate-client.exe`, `guard-probe.exe`) with hardened NTFS ACLs and Job Object lifecycle management.
  - Full 13-point parity with WSL2/Linux, including local DoH (`127.0.0.1:18053`), authorized HTTPS proxy (`127.0.0.1:18960`), headless Chrome/Edge WebRTC + geolocation + exit consistency probes, and `verify-firewall.ps1`.
- **Packaging & Automated Release Pipeline**:
  - Native Debian/Ubuntu `.deb` package builder (`packaging/deb/build-deb.sh`) with `conffiles` preservation and maintainer scripts.
  - Automated GitHub Actions Release workflow (`.github/workflows/release.yml`) publishing `.deb`, Linux tarball, Windows pre-compiled `.zip`, `SHA256SUMS.txt`, Scoop manifest (`packaging/scoop/claude-guard.json`), and a free GPG-signed **GitHub Pages APT repository**.
  - One-line Windows PowerShell bootstrap installer (`windows/bootstrap.ps1`).
- **Open-Source Governance & Bilingual Documentation**:
  - Added `VERSION`, `LICENSE` (MIT), `SECURITY.md` (threat model), `CHANGELOG.md`, `CONTRIBUTING.md`, and full English documentation (`README.en.md`).

### Changed & Hardened (Pre-1.0 Highlights)
- **Performance & Stability**: Keep-Alive DoH connection reuse + cached `SSLContext`, overlapped cold-start DNS/v2rayN prefetch, pre-warmed Latin-only fontconfig cache (88 KB), lean headless Chrome flags (~39% faster startup), Python 3.10 `asyncio.TimeoutError` handling, TUI stderr exception isolation, and 15s fail-state auto-retry.
- **Browser & DNS Isolation**: Zero-CJK Latin-only font isolation (`fonts.conf`), Chrome managed geolocation deny policy (`chrome-policy.json`), `navigator.languages` check, UTC clock skew check (`<= 60s`), and explicit WSL/domestic DNS (`10.255.255.254:53`, `223.5.5.5:53`) fail-closed assertions.
- **Full Claude Code Usability**: Multi-session UDS `Peer address` (`AF_UNIX` + 192-bit per-session `GUARD AUTH` token on `/run/claude-bridge`), unified sandbox home/tmp + shared PID namespace, `claude` process title (`exec -a claude` + `prctl`), 0-byte 2-hop `versions/current` symlink for 0-warning `claude doctor`, self-healing `claude update`, GitHub HTTPS/token support, and opt-in `peer-cli` host broker (`codex` / `agy`).
- **v2rayN 7.25+ Compatibility**: Support `RoutingItem.IsActive` schema in `guiNDB.db`.
