# Changelog

All notable changes to **Claude Guard** are documented in this file.
This project follows [Semantic Versioning](https://semver.org/).

## [1.1.5] - 2027-01-01

### Fixed
- **WSL2 / Linux Long-Session Nested `bwrap` `//deleted` Bind-Mount Immunity (`#5/#10/#11` False-Block Fix)**:
  - Fixed a subtle Linux kernel nested `bubblewrap` failure where background host atomic file replacements — such as `unattended-upgrade` / `apt` running `ldconfig` (replacing `/etc/ld.so.cache`), `update-ca-certificates`, `tzdata`, or live `claude-guard` `.deb` upgrades — turned single-file `--ro-bind` mounts in already-running Claude sessions into `//deleted` mounts. When the 10-minute full-check TTL expired, nested `bwrap` in `guard/project/browser.py` failed in ~2 ms with `ENOENT` (`Unable to mount source on destination`), tripping checks `#5`, `#10`, and `#11` (`10/13`) with no way to self-heal in-session.
  - **Layer 1 (`guard/project/outer.py`)**: Snapshots volatile single-file host `/etc` & `/opt/guard` files (`ld.so.cache`, `ssl/certs/ca-certificates.crt`, `os-release`, `localtime`, `hosts`, `passwd`, `group`, `resolv.conf`, `nsswitch.conf`, `fonts.conf`, `chrome-policy.json`) into the per-session private temp directory (`mode 0444`) before `--ro-bind`ing them into the outer sandbox, eliminating `//deleted` mount points completely and removing the duplicate `/etc/localtime` mount.
  - **Layer 2 (`guard/project/browser.py`)**: Inspects `/proc/self/mountinfo` for any `//deleted` mount targets and automatically stages clean temporary copies before invoking nested `bwrap` (zero extra I/O on the normal path), plus logs bounded tail `stderr` snippets to `/tmp/guard-asyncio.log` (`claude-guard logs`) on probe failures instead of discarding them to `DEVNULL`.
- **Windows & Cross-Platform Parity**:
  - Updated `windows/guard/measure.py` to emit `meta["expected_country"]` matching Linux `measure.py`, ensuring `is_transient_probe_failure()` respects non-`US` `expected_country` configurations on Windows.
  - Synchronized Windows `guard_version()` fallback and `install.ps1` version metadata with `VERSION` (`1.1.5`).
  - Expanded cross-platform offline & real-kernel nested-`bwrap` unit tests to **58 passing tests** (32 Linux/WSL2 + 26 Windows).

## [1.1.4] - 2026-12-28

### Added
- **Fail-Closed Interactive Isolated Browser (`claude-guard browser` / `claude-browser`)** across WSL2/Linux and Windows:
  - Added `guard/project/gui_browser.py` launching real interactive Google Chrome via WSLg inside an isolated network namespace (`unshare --net`) + `bubblewrap` sandbox with preflight proxy/exit-country verification.
  - **Strict Font & Home Isolation**: Masks host `/usr/share/fonts` and `$HOME` with `tmpfs`, binding only `Liberation` & `DejaVu` fonts (`0` Chinese/vendor fonts detected; drops browser fingerprint risk from Medium to Low). Optional `--cjk` / `--allow-cjk-font` mounts only open-source `Noto CJK` for readable Chinese web UI while still hiding Windows/vendor fonts.
  - **Policy, Locale & Single-Instance Control**: Mounts enterprise `chrome-policy.json` (`DefaultGeolocationSetting: 2`, `WebRtcIPHandling: disable_non_proxied_udp`, translate/spellcheck/telemetry disabled), enforces clean `intl.accept_languages = "en-US,en"` in the persistent profile, aligns `TZ` + `/etc/localtime` to the verified exit IP, supports `--blank` (`chrome://newtab`) and `--check` headless self-test, and reuses running sandbox instances via an authenticated Unix control socket.
  - **Strictly Scoped Localhost OAuth Callback Passthrough**: Allows only `GET/HEAD/OPTIONS/POST http://localhost:<ephemeral_port>/(callback|oauth|auth/callback)` through the host bridge (blocking all proxy/guard ports, non-callback paths, RFC1918 LAN, and metadata `169.254.169.254`), enabling seamless OAuth login completion for both WSL2 and Windows `claude.exe` over `networkingMode=mirrored`.
- **Windows Cross-Platform Browser Delegation & Anti-Edge-Leak**:
  - Added `claude-guard browser [url] [--blank] [--cjk] [--local] [--check]` and `windows/bin/claude-browser.cmd`. Automatically delegates to the WSLg font-isolated Chrome when available (sharing a single clean browser profile/session between Windows and WSL2), or falls back to a Fail-Closed 13-point-gated local Chrome/Edge isolated profile routed through Guard proxy `127.0.0.1:18960`.
  - Updated `windows/guard/launcher.py` (`_sanitize_env`) to prefer `claude-browser.cmd` via `BROWSER` when present, reducing accidental fallback to the host default browser.
- **Packaging & Unit Tests**:
  - Updated `install.sh` and `packaging/deb/build-deb.sh` to ship `gui_browser.py` and symlink `claude-browser`.
  - Expanded cross-platform offline unit tests to **53 passing tests** (28 Linux/WSL2 + 25 Windows), covering URL/OAuth callback filtering, host bridge SSRF blocking, fontconfig generation, and Chrome preference hardening.

## [1.1.3] - 2026-12-26

### Fixed
- **Multi-Provider IP Geolocation Failover & Long-Lived Same-IP Cache** (WSL2/Linux & Windows):
  - Upgraded `panel.ip_geo()` on both platforms to query **`ipinfo.io` first with automatic failover to `ipwho.is`** (`timeout=8s`), eliminating false-positive `#4/#5/#10/#12` blocks caused by single-provider `ipwho.is` TLS handshake timeouts.
  - Extended verified IP geo/locate cache TTL from 10 minutes to **6 hours**, with a **24-hour same-IP stale fallback** ONLY when the exit IP has not changed and all upstream geo APIs transiently fail (new/changed exit IPs still strictly fail-closed).
- **Prevent Upstream Timeout from Poisoning Local Proxy Cache** (WSL2/Linux & Windows):
  - Fixed `routing.tunnel()` so `invalidate_proxy()` is only triggered when connecting to the local loopback proxy itself fails, never when a third-party HTTPS endpoint times out during TLS handshake or read.
- **Zero-Downgrade Transient Self-Healing Retry** (WSL2/Linux & Windows):
  - Added `is_transient_probe_failure()` + a single 1.5s automatic self-healing re-probe in `Monitor.check()` when a previously healthy session hits a transient external probe timeout with **zero hard isolation violations** (`#1/#6/#7/#8/#9/#13` all passing, no non-target exit country, no WebRTC leak), preventing single proxy hiccups under heavy multi-subagent concurrency from falsely aborting running subagents. Real violations still fail-closed immediately with zero retry.
  - Added rate-limited passwordless mid-session Ubuntu host timezone self-alignment in `guard/project/hostgate.py` when `region.auto_sync_region = true` and exit remains inside `expected_country`.
- **Safe Live Upgrades Without Breaking Active WSL2 Sessions**:
  - Updated `install.sh` and `.deb` `postinst` to rebuild `/usr/local/lib/claude-dns-guard/project/fontcache` **in-place** instead of `rm -rf`-ing the directory, preventing running Claude `bwrap` sessions from losing their `/opt/guard/fontcache` bind mount during upgrades.
- **Windows PowerShell 5.1 `irm | iex` Bootstrap Compatibility** (included in release):
  - Wrapped `windows/bootstrap.ps1` in an inner function (`Invoke-ClaudeGuardBootstrap`) so PowerShell 5.1 `irm ... | iex` parses cleanly without top-level `[CmdletBinding()]`/`param()` errors.

## [1.1.2] - 2026-12-26

### Fixed
- **Windows Orphan Headless Browser & Process-Tree Hardening** (zero security downgrade; fail-closed blocking unchanged):
  - Added `windows/guard/procutil.py` providing Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`) and `taskkill /PID <pid> /T /F` (POSIX `killpg` fallback) full process-tree cleanup across `windows/guard/browser.py` and `windows/guard/gate.py`, eliminating orphan Chrome/Edge helper processes (`renderer` / `network` / `crashpad`) and leaked `%TEMP%\claude-guard-chrome-*` profile directories.
  - Bounded `windows/guard/browser.py` (`run_probe()` and `fetch_url()`) to a strict `25s` total wall-clock budget (below outer `gate.py`'s `35s` timeout) and aborted retries immediately on `subprocess.TimeoutExpired` after killing the full process tree; transient non-timeout failures still retry within remaining budget.
  - Expanded cross-platform offline unit tests to verify process-tree termination of parent + grandchild processes, timeout retry circuit-breaking, temp directory cleanup, and `status` backoff vs real-time `submit`.

## [1.1.1] - 2026-12-26

### Fixed
- **WSL2 Kernel `rtnl_lock` / D-State Chrome Anti-Avalanche Hardening** (zero security downgrade; fail-closed blocking unchanged):
  - Added exponential backoff on consecutive guard failures (`15s → 30s → 60s → 120s → 240s → 300s`, immediately reset to `0` on recovery; explicit `check` and `submit` hooks remain real-time) across both Linux (`guard/project/gate.py` + `guard/project/inner.py` hot-path `authorize()`) and Windows (`windows/guard/gate.py` + `windows/guard/daemon.py`).
  - Added kernel uninterruptible-sleep (`D`-state) Chrome circuit-breaker in `guard/project/browser.py`: refuses to spawn additional headless Chrome instances once `>= 3` D-state `chrome` processes are observed, launches browser sandboxes in their own session (`start_new_session=True`), cleans up the full process group (`os.killpg(..., SIGKILL)`), and bounds `proc.wait()` to 3 seconds so the broker itself cannot wedge.
  - Hardened `guard/project/routing.py` (`local_networks()`) with bounded `Popen.communicate(timeout=2)` / `wait(timeout=1)` cleanup so a wedged `/usr/sbin/ip -j -4 addr show` call fails closed cleanly with `TimeoutError` instead of stalling proxy worker threads.

### Added
- **Root-Protected Configurable Peer CLI Allowlist (`sandbox.peer_cli_tools`)**:
  - Administrators can now customize host CLIs exposed via the opt-in WSL2 `peer-cli` broker in `/etc/claude-guard/config.toml` (e.g. `sudo claude-guard config set --system sandbox.peer_cli_tools codex,codex2,agy`; defaults to `["codex", "agy"]`). User-level `config.toml` cannot modify this allowlist.
- **Optional WSL2 High-Order Memory Guard Templates (`system/wsl-mem-guard/`)**:
  - Bundled opt-in `99-wsl-memory.conf` sysctl tuning and `wsl-mem-guard.timer`/`.service` reference files to help prevent WSL2 `networkingMode=mirrored` `hv_netvsc` `order:8` allocation failures (not installed automatically by `install.sh` or `.deb`).

## [1.1.0] - 2026-12-21

### Added
- **Zero-Config Multi-Proxy Auto-Discovery (`proxy.mode = "auto"`)** on both WSL2/Linux and Windows:
  - Automatically enforces strict `v2rayN` (TUN + Global) when a `v2rayN` installation is present, and seamlessly auto-discovers **Clash Verge Rev, Mihomo Party, Clash Nyanpasu, FlClash, Hiddify, NekoBox/NekoRay, Sing-box, Stashbox, v2rayA**, and Windows System Proxy ports by reading client config files and probing common loopback ports (`[10808, 7897, 7890, 7891, 6960, 10809, 2080, 12334, 20171, 1080, 8889]`) when `v2rayN` is not installed.
  - Upgraded WSL2 host DoH resolver (`guard/resolver.py`) to dynamically read `/etc/claude-guard/config.toml` and fast-probe active proxy ports under `ProtectHome=yes` / `DynamicUser=yes`.
  - Status bar and 13-point compliance reports now display the exact auto-discovered proxy client name and port (e.g. `Clash Verge (7897)`).
- **One-Click / Press-Enter Region, Timezone & Language Alignment** on both WSL2/Linux and Windows:
  - Whenever system timezone, system language/locale, or browser timezone/language mismatches the exit IP region, interactive launches prompt with a default-YES confirmation (`whiptail` dialog or `[Y/n]` Enter prompt): pressing **Enter** or clicking **确定** automatically aligns all four items (Ubuntu `/etc/localtime` + `/etc/default/locale` + browser `preferences.json` on WSL2; Windows `tzutil /s` with automatic UAC elevation if needed + `Set-Culture`/`LocaleName` preserving IME + controlled browser region state on Windows).
  - Live `HKCU\Control Panel\International\LocaleName` registry read in Windows `panel.py` so the long-running Guard daemon observes newly aligned Windows user locale immediately without restart.
  - Added unified `claude-guard sync-region` command on both Linux and Windows (`sync-tz` kept as alias).

### Fixed
- **Windows `bootstrap.ps1` UX**: Checks Administrator privileges *before* downloading the release archive, shows clear Chinese + English elevation instructions, and uses `return` instead of `exit` so `irm ... | iex` never closes the caller's PowerShell tab.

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
