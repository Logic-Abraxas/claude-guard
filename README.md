# Claude Guard

<p align="center">
  <a href="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml"><img src="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Logic-Abraxas/claude-guard/releases"><img src="https://img.shields.io/github/v/release/Logic-Abraxas/claude-guard?display_name=tag&sort=semver" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-WSL2%20%7C%20Ubuntu%20%7C%20Windows%2010%2F11-brightgreen.svg" alt="Platforms" />
  <img src="https://img.shields.io/badge/deps-zero%20pip%20(Python%20stdlib)-orange.svg" alt="Zero pip dependencies" />
</p>

<p align="center">
  <strong>简体中文</strong> | <a href="README.en.md">English</a> | <a href="windows/README.md">Windows 原生版文档</a> | <a href="SECURITY.md">安全模型 (SECURITY)</a> | <a href="CHANGELOG.md">更新日志</a>
</p>

面向 **WSL2 / Ubuntu Linux** 与 **Windows 10 / 11 原生环境** 的 **Claude Code CLI 跨平台全链路网络隔离、区域对齐与 13 项实时合规门禁系统**（Fail-Closed 设计：双端共用同一套 13 项合规模型、统一 `claude-guard` 管理 CLI 与管理员/用户分级 `config.toml`，任意核心条件不满足即自动阻断启动、阻断发消息与阻断模型 API 出站，杜绝裸连与泄漏）。

<p align="center">
  <img src="assets/claude-ojousama-ban.png" width="380" alt="Claude大小姐-封号信" />
</p>
<p align="center">
  <em>为了尽量少收到大小姐的这封信，于是有了这个项目。</em>
</p>

---

## 双平台架构总览（WSL2/Linux & Windows 原生）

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
  Upstream --> API["Official Anthropic API\n(US Exit + US DoH + TZ/Locale Aligned)"]
```

| 维度 | WSL2 / Ubuntu Linux（根目录 / `.deb` / APT 源） | Windows 10 / 11 原生（[`windows/`](windows/README.md) / Release ZIP / Scoop） |
|---|---|---|
| **内核级隔离与出站封锁** | `claudedns.slice` cgroup + `unshare --net` 无公网路由 + `bwrap` 沙箱 + `libseccomp` + `iptables/ip6tables-legacy` | Windows Defender Firewall (WFP) 进程级出站封锁（真实 `claude.exe` 与 `guard-probe.exe` 阻断全部非回环 IPv4 与 100% IPv6）+ `Job Object` 生命周期托管 |
| **强制入口锁定** | `~/.local/bin/claude` + `~/.npm-global/bin/claude` 双软链至 `/usr/local/lib/claude-dns-guard/entry`（自动自愈重锁） | `C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe`（Admin 只读 ACL）前置用户 `PATH`（升级自动重锁） |
| **本地加密 DoH 解析** | `127.66.0.53:53`（`claude-doh.service` + 沙箱 `/etc/resolv.conf` 覆盖） | `127.0.0.1:18053`（单实例后台 `ResilientUdpServer` + TCP DoH，免疫 WinError 10054） |
| **本地授权 HTTPS 代理** | `127.0.0.1:6960` → UDS `/run/claude-bridge`（192 位随机 `GUARD AUTH` 鉴权） | `127.0.0.1:18960`（SSRF 防护 + 仅允许公网域名 `:443` + `<1ms` 热路径门禁） |
| **托管硬门禁策略** | `/etc/claude-code/managed-settings.json`（只读挂载） | `C:\Program Files\ClaudeCode\managed-settings.json`（Admin 只读 ACL + 原生 `<15ms` `gate-client.exe`） |
| **分级配置文件** | 系统 `/etc/claude-guard/config.toml` + 用户 `~/.config/claude-guard/config.toml` | 系统 `C:\ProgramData\ClaudeWindowsGuard\config.toml` + 用户 `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml` |
| **统一管理 CLI** | `claude-guard version \| status \| check \| doctor \| config \| firewall \| logs \| update` | 同款 `claude-guard` 子命令（含 `--json` 与 `daemon` / `sync-tz`） |
| **13 项合规模型** | 全部 13 项一致（启动前阻断 + 发消息 `UserPromptSubmit` 阻断 + 全域出站阻断） | 全部 13 项一致（含 `guard-probe.exe` 内核封锁实测；详文档见 [`windows/README.md`](windows/README.md)） |
| **安装 / 卸载** | APT 源 / `.deb` / `sudo ./install.sh --install-deps`；卸载 `sudo ./uninstall.sh` | 一键 `bootstrap.ps1` / Release ZIP / Scoop / `.\windows\install.ps1`；卸载 `.\windows\uninstall.ps1` |

> **快速入口**：如果你要在 **Windows 10 / 11 原生 PowerShell / CMD** 中直接使用 Claude Code CLI（不经 WSL2），请直接查看 **[Windows 原生版完整安装与运维文档（`windows/README.md`）](windows/README.md)**。下文详细介绍 WSL2 / Ubuntu 版、跨平台 `claude-guard` 管理 CLI、`config.toml` 与双端共用的 13 项安全门禁。

---

## 实机运行效果演示

### 1. 正常放行状态栏（`允许放行 13/13`）
全部 13 项检查通过时，底部状态栏常驻绿灯展示当前代理策略、美国出口、DNS 出口、WebRTC `0/0` 与 UDP 封锁状态：

![允许放行 13/13](assets/demo-pass-13-13.jpg)

### 2. 环境异常实时标红告警（`不符合 12/13`）
一旦运行中途代理策略、TUN 网卡、路由或出口出现异常，状态栏自动实时转红并提示异常项：

![不符合 12/13 实时标红](assets/demo-warn-12-13.jpg)

### 3. 发消息前硬门禁自动拦截（Fail-Closed）
异常状态下尝试发送消息，`UserPromptSubmit` Hook（`/opt/guard/gate-client submit`）会直接阻断发送并输出精确失败原因，确保零裸连流量发出：

![UserPromptSubmit 硬门禁拦截](assets/demo-hook-block.jpg)

---

## 核心防护能力

1. **cgroup + 独立网络命名空间 + Bubblewrap 沙箱隔离**
   * 启动入口通过 `systemd-run --user --scope --slice=claudedns.slice` 强制落入受控 cgroup，启动前校验 `/proc/self/cgroup` 与 `/run/claude-dns-guard/inode`，防火墙未就绪直接拒绝启动。
   * 每次会话创建全新独立网络命名空间（`unshare --map-root-user --net`）并用 `bwrap` 隔离挂载/用户/IPC/UTS/cgroup 命名空间与宿主接口（`/init`、`/run/WSL`、`/run/docker.sock`、`/run/user/<uid>/bus` 均不可见，丢弃全部特权 `--cap-drop ALL`）。
   * 沙箱内**仅有 `lo` 网卡、无默认路由、无公网网卡**，物理层面无法直连外网；默认使用统一沙箱家目录（`~/.local/share/claude-project-homes/shared`）与 Claude 专属共享 `/tmp`（`~/.local/share/claude-shared-tmp`），并共享 PID 命名空间，让不同终端/目录的 Claude 会话、子会话、`/resume`、`/agents` 与 UDS `Peer address` 互通（如需按项目目录强隔离，可在 `config.toml` 中设置 `sandbox.shared_home = false` 或设 `CLAUDE_GUARD_ISOLATE_PROJECT_HOMES=1`）；默认禁止 `--bare` 绕过安全钩子并校验官方 Anthropic API（阻断非官方中转 `ANTHROPIC_BASE_URL`），且自动设置进程名为 `claude`（VS Code 终端标签直接显示 `claude` 而非 `python3`）。
   * **全入口锁定与无感安全升级**：同时将 `~/.local/bin/claude` 与 `~/.npm-global/bin/claude` 均软链到守卫入口（`entry`/`outer.py` 直指底层 `node_modules/@anthropic-ai/claude-code/bin/claude.exe`），彻底消除 `PATH` 中的裸跑入口；运行 `claude update`（或 `claude-guard update`）时自动通过守卫代理完成 `npm` 升级并免 `sudo` 重新锁定 `~/.npm-global/bin/claude`（即使手动运行 `npm install -g @anthropic-ai/claude-code`，下次执行 `claude` 也会自动免 `sudo` 自愈重新锁定）。
   * **可选多 AI 协作桥接（`sandbox.peer_cli` / `--enable-peer-cli`）**：在不放开 `bwrap` / `seccomp` / `13/13` 门禁、也不暴露宿主机 `~/.codex` 与 `~/.gemini` 凭据的前提下，通过 `/run/claude-bridge` 白名单 Broker 让沙箱内 Claude Code 自由调用宿主 `codex` 与 `agy` CLI（支持指定具体模型与推理强度，如 `agy --model gemini-4-neon-high -p ...`、`codex exec -m ...`；子进程自动放入 `app.slice`，流式回传 stdout/stderr，中断即清理进程组；不调用时 0 CPU/内存开销）。可通过 `claude-guard config set sandbox.peer_cli true|false`、安装参数 `--enable-peer-cli` / `--disable-peer-cli` 或环境变量 `CLAUDE_GUARD_ENABLE_PEER_CLI=1|0` 随时开关。
2. **Seccomp 系统调用封锁与加密桥接鉴权**
   * 对 Claude CLI 子进程加载 `libseccomp` 策略：`socket()` 仅允许 `AF_UNIX`（供 Claude 跨会话 UDS `Peer address` 通信）与 `AF_INET`（供本地代理回环），直接封死 `AF_INET6`、`AF_NETLINK`、`AF_PACKET` 等所有其他协议族；限制 `socketpair()` 仅允许流式 IPC，禁用 `io_uring_setup`、`ptrace`、`process_vm_writev`、`pidfd_getfd`。
   * `/run/claude-bridge` 采用每次会话随机生成的 192 位 `GUARD AUTH` 密钥鉴权（仅 `inner.py` 持有，拉起 Claude 子进程前从环境变量移除），彻底杜绝子进程借 `AF_UNIX` 直连桥接绕过 13/13 门禁。
3. **强制 IPv4-Only、公网 UDP 阻断与 WebRTC 防泄露**
   * 沙箱 netns 关闭 IPv6（`disable_ipv6=1`）+ Seccomp 拒绝 `AF_INET6` + 代理桥接仅解析 DNS `A` 记录并转发公网 IPv4 + 宿主机 `ip6tables-legacy` 兜底拦截。
   * 沙箱内无公网路由且桥接仅支持 HTTP `CONNECT <domain>:443` TCP 隧道，彻底阻断公网 UDP（NTP `123`、Cloudflare STUN `3478`、Google STUN `19302`、QUIC/HTTP3 等）。
   * 无头 Chrome 显式启用 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 与 `--enforce-webrtc-ip-permission-check`，并通过只读托管策略（`chrome-policy.json`）全局拒绝地理位置（`DefaultGeolocationSetting=2`）、关闭自动翻译与云端拼写；同时通过精简 `fonts.conf` + 预建 Latin-only `fontcache` 彻底屏蔽宿主中文字体（`CJK字体=0`），在运行时用 JS `RTCPeerConnection` 与 Canvas 实测断言零 `srflx` 公网 IP、零非回环 ICE 候选、定位 `denied` 且零中文字体泄露。
4. **双层 DNS 防泄漏（强制加密 DoH + 递归出口归属地核验）**
   * 宿主机 `iptables-legacy` / `ip6tables-legacy` 拦截 `claudedns.slice` 全部 TCP/UDP 53 & 853 出站（仅放行 IPv4 `127.66.0.53:53`）。
   * 沙箱内覆盖 `/etc/resolv.conf`（指向 `127.66.0.53`）和 `/etc/nsswitch.conf`（`hosts: files dns`），并运行私有 DoH 解析器（支持 Keep-Alive 长连接复用与全局 SSLContext 缓存）将所有 DNS 查询转为 `POST https://cloudflare-dns.com/dns-query` 经本地代理发出，完全绕过并实测封锁 WSL 默认 DNS（`10.255.255.254:53`）及国内 DNS（`223.5.5.5:53`）。
   * 运行时通过沙箱 `127.66.0.53:53` 向权威反射域名（`o-o.myaddr.l.google.com` TXT / `whoami.ds.akahelp.net` TXT）实测上游递归 DNS 出口 IP，并核验该 DNS 出口 IP 与代理出口 IP 归属地均与目标国家（默认 `US`）一致。
5. **零配置自动识别多代理（v2rayN / Clash Verge / Mihomo / FlClash / Hiddify / NekoBox / Sing-box / Stashbox）、SSRF 防护与故障自动断网（Fail-Closed）**
   * 默认 `proxy.mode = "auto"`：
     * 若本机安装了 **v2rayN**，自动严格锁定 `v2rayN`（自动读取配置端口 + 实测 `EnableTun=true`、`singbox_tun` 已连接且路由为 `全局/Global`）；
     * 若本机未安装 v2rayN，自动读取 **Windows 系统代理** 及 **Clash Verge Rev / Mihomo Party / Clash Nyanpasu / FlClash / Hiddify / NekoBox / Sing-box / Stashbox** 配置文件与常见端口，**安装完即可丝滑使用，无需手动查端口**；
     * 也可随时用 `claude-guard config set proxy.mode any`（或 `v2rayn` / `auto`）手动切换策略，其余 12 项物理隔离、DoH、WebRTC、SSRF 与断网保护始终强制生效。
   * 拒绝纯 IP、非 443 端口、本地域名、内网网段及云元数据地址（如 `169.254.169.254`）；上游代理故障时绝不回退直连。
6. **系统与浏览器时区、语言、出口 IP 三端一键自动对齐**
   * `/etc/wsl.conf` 禁用 Windows 时区自动同步（`useWindowsTimezone=false`），`/etc/profile.d/claude-distro-locale.sh` 防止继承 Windows 终端中文环境。
   * 启动时自动探测出口 IP 归属与 IANA 时区：一旦检测到**系统时区、系统语言、浏览器时区或浏览器语言**任意一项与出口不匹配，会弹出友好确认提示——**直接按回车（Enter）或点「确定」即可一键自动完成系统时区 + 系统语言 + 浏览器时区与语言的全部同步与校验**（也可随时运行 `claude-guard sync-region` 手动一键对齐）。
7. **13 项实时合规检查与三层硬门禁（启动前阻断 + 发消息阻断 + 全域出站阻断）**
   * **启动前硬闸门（Pre-Launch Gate）**：每次运行 `claude`（含 `claude auth`）在拉起真实 CLI 进程前，强制跑完 13 项全检；只要任意一项异常直接打印完整失败报告并拒绝启动 Claude 进程，确保零流量、零本地异常记录。
   * 通过只读挂载 `/etc/claude-code/managed-settings.json`：
     * 状态栏每 30 秒低开销读取实时状态，空闲时仅每 5 分钟后台轻量复检一次；
     * `UserPromptSubmit` Hook（`onFailure: "block"`）每次发送消息前实时校验核心网络/代理/DNS/时区（约 1 秒），若 10 分钟内已通过完整 13/13 且出口 IP 未变则复用本会话的浏览器/WebRTC 证明，**出口 IP 变动或满 10 分钟自动升级为完整 13/13（含双 Chrome）复检**；
     * 沙箱代理层 `authorize()` 对**所有外部出站域名**执行 `<1ms` 热路径门禁校验，任意一项异常立即返回 `403 Guard blocked`。

---

## 13 项实时检查清单

| # | 检查项 | 验证内容 |
|---|---|---|
| 1 | **环境外出站** | 无公网路由、仅 `lo` 网卡、直连 `1.1.1.1:443` 被拒（Windows 为 WFP 进程级出站封锁实测） |
| 2 | **代理连接** | 经守卫代理请求 `https://www.cloudflare.com/cdn-cgi/trace` 成功返回 IPv4 |
| 3 | **DNS** | 本地加密 DoH 解析成功、直连 `1.1.1.1` / WSL `10.255.255.254` / `223.5.5.5` 的 53/853 均被拒 |
| 4 | **系统时区与语言** | 宿主、沙箱进程、`TZ`/`LC_CTYPE`、系统时区与出口归属完全一致，且本机 UTC 时钟与远端 `Date` 头偏差 `<= max_clock_skew_sec`（默认 `60s`） |
| 5 | **浏览器时区与语言** | 无头浏览器实测 JS 时区、`navigator.language`/`languages`、地理位置权限（`denied`）及零 CJK 字体隔离全部通过 |
| 6 | **宿主管理接口** | `/init`、`/run/WSL`、`docker.sock`、user bus 不可见（Windows 核验托管策略与 ACL），且拒绝内网与 `169.254.169.254` |
| 7 | **代理故障断网** | 无效代理直接失败、直连 WSL/国内 DNS 被拒且 `outage_check()` 验证上游不可达时不放行 |
| 8 | **UDP** | 无公网路由（或 WFP 封锁），且向公网 NTP (`1.1.1.1:123`) 及 STUN (`1.1.1.1:3478` / `74.125.250.129:19302`) 发 UDP 均被内核拒绝 |
| 9 | **IPv6** | 沙箱无 IPv6 地址（或 WFP 100% 阻断 IPv6）且连接 `2606:4700:4700::1111:443` 被拒 |
| 10 | **美国出口一致性** | 宿主、终端 `curl`、无头浏览器三者出口 IP 相同且国家码匹配 `region.expected_country`（默认 `US`） |
| 11 | **WebRTC防泄露** | Chrome 启用 `disable_non_proxied_udp` 策略，JS 实测 `RTCPeerConnection` 断言 `srflx=0` 且无任何非回环 ICE 候选 |
| 12 | **DNS出口归属地** | 通过本地 DoH 反射查询 `o-o.myaddr.l.google.com` / `whoami.ds.akahelp.net` TXT 记录，核验上游递归 DNS 出口与代理出口归属地均匹配目标国家 |
| 13 | **v2rayN TUN与全局** | 严格模式锁定 `v2rayN`（端口 + `EnableTun=true` + `singbox_tun` 已连接 + `全局/Global` 路由）；非严格模式验证本地代理就绪 |

---

## 安装方式

### 环境前置要求（WSL2 / Ubuntu）

* **Windows + WSL2 Ubuntu**（推荐在 Windows `C:\Users\<你的用户名>\.wslconfig` 中开启 `networkingMode=mirrored`）
* **WSL2 已开启 systemd**（安装脚本会自动检查并写入 `/etc/wsl.conf`）
* **已运行可用的本地 HTTP 代理**（默认锁定 `v2rayN` `127.0.0.1:10808` TUN + 全局，也支持通过 `config.toml` 使用 Clash/Mihomo/Sing-box/Stashbox）
* **Node.js >= 18** 与官方 **Claude Code CLI**（推荐 `npm install -g @anthropic-ai/claude-code`）
* **Google Chrome for Linux**（位于 `/opt/google/chrome/chrome`，用于第 5 / 10 / 11 项无头浏览器校验）

<details>
<summary>尚未安装 Claude Code CLI 或 Linux 版 Chrome？点此展开准备命令</summary>

```bash
# 1. 安装官方 Claude Code CLI（推荐安装到 ~/.npm-global）
mkdir -p ~/.npm-global
npm config set prefix "$HOME/.npm-global"
npm install -g @anthropic-ai/claude-code

# 2. 安装 Linux 版 Google Chrome
curl -fsSL https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -o /tmp/chrome.deb
sudo apt-get update && sudo apt-get install -y /tmp/chrome.deb
rm -f /tmp/chrome.deb
```

</details>

### 方式 A（推荐）：APT 软件源 / `.deb` 软件包安装（WSL2 / Ubuntu）

**通过免费 GitHub Pages APT 源安装（后续 `sudo apt update && sudo apt upgrade` 自动更新）**：

```bash
curl -fsSL https://logic-abraxas.github.io/claude-guard/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/claude-guard.gpg
echo "deb [signed-by=/usr/share/keyrings/claude-guard.gpg] https://logic-abraxas.github.io/claude-guard stable main" | sudo tee /etc/apt/sources.list.d/claude-guard.list
sudo apt-get update && sudo apt-get install -y claude-guard
```

**或直接下载 GitHub Releases 中的 `.deb` 包安装**：

```bash
curl -fsSLO https://github.com/Logic-Abraxas/claude-guard/releases/latest/download/claude-guard_1.1.0_all.deb
sudo apt-get install -y ./claude-guard_1.1.0_all.deb
```

> `.deb` 安装后会自动预建字体缓存、安装 `/etc/claude-guard/config.toml`（升级时保留你的配置）、绑定当前 `sudo` 用户的 `~/.local/bin/claude` 与 `~/.npm-global/bin/claude` 并启动 systemd 服务。若以纯 `root` 身份安装或后续新建了用户，可执行 `sudo /usr/share/claude-guard/configure-user.sh --user <username>` 完成绑定。

### 方式 B：从源码一键脚本安装（WSL2 / Ubuntu）

```bash
git clone https://github.com/Logic-Abraxas/claude-guard.git
cd claude-guard
sudo ./install.sh --install-deps
```

> **常用可选参数**：
> * `--user <username>`：显式指定目标 WSL 用户名（默认自动取 `$SUDO_USER`）
> * `--claude-bin <path>`：显式指定真实 Claude 二进制路径（默认自动探测）
> * `--enable-peer-cli` / `--disable-peer-cli`：开启或关闭沙箱内调用宿主机 `codex` / `agy` 的多 AI 协作桥接（同步写入 `/etc/claude-guard/config.toml`）
> * `--skip-wsl-conf`：不自动修改 `/etc/wsl.conf`

### 方式 C：Windows 10 / 11 原生安装（管理员 PowerShell）

```powershell
# 一键远程引导安装（自动校验 GitHub Release SHA256SUMS.txt）
irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 | iex
```

也支持直接下载 [GitHub Releases](https://github.com/Logic-Abraxas/claude-guard/releases) 中的 `claude-guard-windows-v*.zip`、使用 Scoop 清单 [`packaging/scoop/claude-guard.json`](packaging/scoop/claude-guard.json)，或克隆仓库后执行 `.\windows\install.ps1`。详见 **[`windows/README.md`](windows/README.md)**。

### 安装后验收（WSL2 / Ubuntu）

确保 `~/.local/bin` 位于 `PATH` 最前（`export PATH="$HOME/.local/bin:$PATH"`）；若 `/etc/wsl.conf` 刚被修改，先在 Windows PowerShell 执行 `wsl --shutdown` 重启 WSL，然后运行：

```bash
which claude                   # 应输出 /home/<user>/.local/bin/claude
claude-guard version           # 查看守卫版本
claude-guard status            # 快速查看服务、代理策略与配置状态
claude-guard check             # 运行完整 13 项实机合规验收（等价于 claude --session-check）
```

看到 `允许放行 13/13` 即表示全部通过。

---

## 统一运维 CLI（`claude-guard`）

WSL2 / Ubuntu 与 Windows 原生版提供一致的 `claude-guard` 管理命令（支持 `--json` 方便脚本/监控集成）：

```bash
claude-guard version                           # 显示版本与当前平台
claude-guard status [--json]                   # 查看服务/守护、代理策略、目标国家与配置状态
claude-guard check [--json]                    # 执行完整 13 项实机合规检测（支持 JSON 输出）
claude-guard doctor [--json]                   # 诊断入口锁定、防火墙、服务、v2rayN、Chrome 与配置
claude-guard config show [--json]              # 查看合并后的生效配置
claude-guard config path                       # 查看系统级与用户级 config.toml 路径
claude-guard config get <section.key>          # 读取单个生效配置项
claude-guard config set [--system] <k> <v>     # 修改用户级配置（安全项须加 --system 与 sudo/管理员权限）
claude-guard sync-region                       # 一键将系统时区、系统语言与浏览器区域同步至当前出口 IP
claude-guard firewall status                   # 检查 cgroup/iptables（Linux）或 WFP 规则（Windows）
claude-guard logs                              # 查看最近守卫与沙箱日志（Linux）
claude-guard update                            # 经守卫代理安全升级 Claude Code CLI 并自动重锁入口
```

---

## 分级配置（`config.toml`）与多代理支持

双端采用统一的**管理员 / 用户双层配置信任边界**（详见 [`SECURITY.md`](SECURITY.md)）：

| 层级 | WSL2 / Ubuntu | Windows 10 / 11 | 权限与可改范围 |
|---|---|---|---|
| **系统级（策略锚点）** | `/etc/claude-guard/config.toml` | `C:\ProgramData\ClaudeWindowsGuard\config.toml` | 仅 `root` / 管理员可写；可控制全部项，含 `[security]`、`max_clock_skew_sec` 与本地守护端口 |
| **用户级（个人偏好）** | `~/.config/claude-guard/config.toml` | `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml` | 当前用户可写；仅可覆写代理类型/端口、目标国家、时区自动同步及沙箱偏好，**无法削弱 `[security]` 或劫持守护端口** |

### 常见自定义场景

```bash
# 1. 多代理模式（默认 auto 已自动识别未装 v2rayN 时的 Clash/Mihomo/FlClash/Hiddify/NekoBox/系统代理；
#    若本机同时装了 v2rayN 但想改用 Clash 等，可显式设为 any）
claude-guard config set proxy.mode any

# 2. 开启 WSL 沙箱内调用宿主机 codex / agy 多 AI 协作桥接
claude-guard config set sandbox.peer_cli true

# 3. 切换目标合规出口国家（默认 US；仅当你的 Claude 账号对应地区需要时修改）
claude-guard config set region.expected_country US

# 4. 跳过区域不匹配时的回车确认、改为静默自动同步（按需）
claude-guard config set region.confirm_before_sync false

# 5. 管理员/root 修改安全策略示例（必须显式 --system + sudo）
sudo claude-guard config set --system security.require_official_api true
```

完整配置项模板见 [`system/config.example.toml`](system/config.example.toml)（Linux）与 [`windows/config.example.toml`](windows/config.example.toml)（Windows）。

---

## 仓库目录结构

```text
claude-guard/
├── VERSION                            # 单一版本号来源（当前 1.0.0）
├── LICENSE                            # MIT 开源许可证
├── README.md / README.en.md           # 中英双语总览文档
├── SECURITY.md                        # 威胁模型、信任边界、非目标与漏洞披露策略
├── CHANGELOG.md                       # 版本变更记录
├── CONTRIBUTING.md                    # 贡献指南与开发验收清单
├── assets/                            # README 展示用梗图与实机运行截图
├── .github/workflows/
│   ├── ci.yml                         # Linux + Windows 双平台 CI（单测、C# 编译、.deb & ZIP 冒烟构建）
│   └── release.yml                    # Tag 触发自动发布 GitHub Release + SHA256SUMS + GitHub Pages APT 源
├── packaging/
│   ├── deb/build-deb.sh               # Debian/Ubuntu .deb 打包脚本
│   ├── windows/build-release.ps1      # Windows 预编译 Release ZIP 打包脚本
│   └── scoop/claude-guard.json        # Windows Scoop 软件包清单
├── tests/test_linux_guard.py          # Linux 核心逻辑与跨平台 13 项一致性单元测试
├── install.sh / uninstall.sh          # WSL2 / Ubuntu 一键安装与完整卸载脚本
├── guard/                             # WSL2 / Ubuntu 守卫源码（安装至 /usr/local/lib/claude-dns-guard/）
│   ├── claude-guard                   # 统一管理 CLI（软链至 /usr/local/bin/claude-guard）
│   ├── entry / launch / rules         # systemd slice 入口、cgroup/inode 校验、iptables-legacy 规则
│   ├── resolver.py                    # 本地加密 DoH 解析器（127.66.0.53:53）
│   └── project/                       # outer/inner/bridge/routing/config/browser/gate/measure/panel/peer
├── system/                            # WSL2 / Ubuntu 系统模板（config.example.toml / sudoers / profile.d / wsl.conf）
└── windows/                           # Windows 10 / 11 原生守卫（详见 windows/README.md）
    ├── bootstrap.ps1                  # 一键远程引导安装器（含 SHA-256 校验）
    ├── install.ps1 / uninstall.ps1    # 管理员一键安装/卸载（NTFS ACL、WFP 防火墙、计划任务）
    ├── firewall.ps1 / verify-firewall.ps1
    ├── config.example.toml / managed-settings.json
    ├── src/                           # 原生 .NET 轻量组件（ClaudeShim.cs / GateClient.cs / GuardProbe.cs）
    ├── bin/                           # CMD / PowerShell / Git Bash 入口包装器
    ├── guard/                         # Windows 守卫 Python 核心模块（纯标准库，零 pip 依赖）
    └── tests/test_guard_unit.py       # Windows 守卫离线单元测试
```

---

## AI Agent 辅助安装提示词

如果你希望让终端里的 AI Agent（如 Codex CLI、Claude Code、Antigravity CLI、Cursor Agent 等）帮你自动完成环境检查、安装、配置与 13 项校验，直接复制下方整段提示词发给它即可：

````markdown
请帮我在当前环境（WSL2 Ubuntu 或 Windows 10/11 原生）中部署并验证开源项目 `https://github.com/Logic-Abraxas/claude-guard.git`（Claude Code CLI 跨平台守卫、隔离、区域对齐与 13 项合规门禁系统，含 WebRTC 防泄露与 DNS 出口归属地检测）。请先判断当前操作系统，再严格按对应平台步骤执行，遇到需要 `sudo` / 管理员权限或重启 WSL 时明确告知我：

- **若为 Windows 10/11 原生 PowerShell**：请完整阅读仓库中的 `windows/README.md`，确认官方原生 `claude.exe`、Python 3.9+、Chrome/Edge 与美国节点代理已就绪后，提示我以管理员身份运行 `windows/install.ps1`（或 `windows/bootstrap.ps1`），并执行 `claude-guard check`、`claude-guard doctor` 与 `windows/verify-firewall.ps1` 完成全部验收。

- **若为 WSL2 Ubuntu**：请按以下步骤执行：

1. **环境预检（先查再装）**
   - 确认当前处于 WSL2 Ubuntu，并检查 `systemd` 是否为 PID 1（`[ -d /run/systemd/system ]`）以及 `/etc/wsl.conf` 中是否包含 `[boot] systemd=true` 和 `[time] useWindowsTimezone=false`。
   - 检查本机代理是否可达（`127.0.0.1:10808` v2rayN TUN+全局，或 Clash/Mihomo/Windows 系统代理），并通过代理探测当前出口 IP 与国家码，确认出口为美国（`US`）；若不是 `US` 或代理未连通，先暂停并提醒我切换代理。
   - 检查真实 Claude Code CLI 是否已安装（不要把 `~/.local/bin/claude` 软链误判为真实二进制）；若尚未安装，按官方方式通过 `npm`（配置 `prefix=~/.npm-global`）安装最新版 `@anthropic-ai/claude-code`。
   - 检查 `/opt/google/chrome/chrome` 是否存在；若不存在，通过代理下载官方 `google-chrome-stable_current_amd64.deb` 并安装。

2. **拉取仓库并执行安装**
   - 将 `https://github.com/Logic-Abraxas/claude-guard.git` 克隆到本地合适目录（如 `~/claude-guard`；若已存在则 `git pull` 更新）。
   - 执行 `sudo ./install.sh --install-deps`（若真实 Claude 路径非默认位置，显式传 `--claude-bin <路径>`；若使用 Clash/Mihomo，安装后执行 `claude-guard config set proxy.strict_v2rayn false`）。
   - 严禁清空我原有的 `iptables` / `ip6tables` 规则，严禁覆盖我的其他 WSL 配置或 Codex CLI 配置。

3. **配置 PATH 并确认服务运行**
   - 检查 `~/.bashrc`（如使用 zsh 则一并检查 `~/.zshrc`），确保 `$HOME/.local/bin` 排在 `~/.npm-global/bin` 之前，使 `which claude` 指向 `~/.local/bin/claude`。
   - 确认 `claude-doh.service` 与 `claude-dns-guard.service` 均为 `active` 且已 `enabled`；如果刚修改了 `/etc/wsl.conf` 导致需要 `wsl --shutdown`，请提醒我重启 WSL 后再继续验收。

4. **全量验收与汇报**
   - 依次执行并贴出关键输出：
     - `which claude && readlink -f "$(which claude)"`
     - `claude-guard version && claude-guard status`
     - `claude --version && claude-guard check`
   - 确认系统时区/语言、无头浏览器时区/语言与当前出口 IP 三端完全一致，WebRTC ICE 零泄露，DNS 递归出口归属一致，且最终输出 **`允许放行 13/13`**。若有任何一项未通过，请结合失败原因帮我逐项定位并修复，直到达到 `13/13`。
````

---

## 安全快捷升级 Claude Code CLI

守卫默认在沙箱内设置 `DISABLE_AUTOUPDATER=1`（避免沙箱反复后台下载 500MB+ 无法被执行的原生副本），并接管了 `claude update`（亦可通过 `claude-guard update` 调用），让你**一条命令、免 `sudo`、全链路走代理**安全升级到最新版本：

```bash
claude update
```

实测效果：

![claude update 守卫代理安全升级](assets/demo-claude-update.png)

### 升级过程做了什么？
1. **升级前先校验代理策略（Fail-Closed）**：先确认代理策略、TUN 与路由全部正常，不满足则直接阻断升级，绝不裸连。
2. **经守卫代理自动安装最新版**：在 `claudedns.slice` 保护下自动执行 `npm install -g @anthropic-ai/claude-code@latest`。
3. **免 `sudo` 自动重新锁定入口**：`npm` 升级后会重置 `~/.npm-global/bin/claude` 软链，守卫会在升级结束瞬间自动把它重新锁回 `/usr/local/lib/claude-dns-guard/entry`（无需再次运行 `sudo ./install.sh`）。
4. **手动 `npm` 升级也具备自愈能力**：即使你手动执行了 `npm install -g @anthropic-ai/claude-code`，下一次任意运行 `claude` 时，`outer.py` 也会自动免 `sudo` 重新锁定 `~/.npm-global/bin/claude`。

---

## 常见问题与排障

* **Q1：运行 `claude` 提示 `Claude DNS guard is unavailable; launch blocked.`**
  * 说明 `claude-dns-guard.service` 未启动，或 `wsl --shutdown` 后未自动拉起。执行：
    ```bash
    sudo systemctl restart claude-doh.service claude-dns-guard.service
    ```
* **Q2：第 10 项提示 `宿主、终端、浏览器未证实同一美国出口`**
  * 本守卫第 10 项默认要求出口国家码为 `US`（可通过 `claude-guard config set region.expected_country <CC>` 调整），且宿主、终端与无头浏览器出口 IP 必须一致。请检查代理是否开启规则分流导致 `cloudflare.com` 与 API 走了不同节点。
* **Q3：切换了不同时区的美国节点（如 Denver → New York）后，第 5 项提示浏览器不匹配**
  * 系统时区会自动更新，但某旧项目若曾在 `~/.local/state/claude-session-regions/<hash>/preferences.json` 固化过旧的 `browser` 时区，可在交互式启动菜单中选择“将本项目的浏览器时区与语言对齐”，或删除对应 `preferences.json` 后重新启动 `claude`。
* **Q4：我用的是 Clash Verge / Mihomo / Sing-box，本地代理端口不是 `10808`**
  * 直接运行 `claude-guard config set proxy.strict_v2rayn false`，按需设置 `claude-guard config set proxy.fallback_ports "7897,7890,10808,6960"` 即可，无需改源码。
* **Q5：`v2rayN` 界面明明开启了 TUN 模式，但第 13 项仍报 `Windows TUN 网卡(singbox_tun)未连接`**
  * 通常说明 `sing-box` 在创建 TUN 网卡时因 IP 冲突静默退出（旧版 `v2rayN` 固定使用 `172.18.0.1/30`，常与 Hyper-V `Default Switch` 随机分配的 `172.16.0.0/12` 网段撞车）。
  * **永久解法（推荐）**：升级至 **`v2rayN >= 7.24`**，在 **设置 → 参数设置 → TUN 模式设置** 中将 **IPv4 地址** 改为 `10.1.0.1/30`（或 `192.168.100.1/30`），并保持 `EnableLegacyProtect` 开启（维持 `singbox_tun` 网卡名）。本守卫已同时兼容旧版 `RoutingIndexId` 与 `v2rayN 7.25+` 的 `RoutingItem.IsActive` 路由格式。
  * **临时解法**：管理员 PowerShell 中运行 `net stop hns && net start hns` 后重新开关一次 v2rayN TUN 模式。

---

## 卸载方式

* **WSL2 / Ubuntu（APT / `.deb` 安装）**：`sudo apt-get remove claude-guard`（彻底清除配置文件请加 `--purge`）
* **WSL2 / Ubuntu（源码脚本安装）**：`sudo ./uninstall.sh`（精准移除 `claude-dns-guard` 防火墙规则、systemd 服务与软链，保留 `/etc/claude-guard/config.toml`）
* **Windows 10 / 11 原生**：管理员 PowerShell 运行 `.\windows\uninstall.ps1`（详见 [`windows/README.md`](windows/README.md)）

---

## 开源协议与安全反馈

* 本项目采用 **[MIT License](LICENSE)** 开源。
* 关于完整威胁模型、信任边界与安全漏洞报告流程，请参阅 **[SECURITY.md](SECURITY.md)**；欢迎通过 **[CONTRIBUTING.md](CONTRIBUTING.md)** 参与改进。
