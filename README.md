<h1 align="center">Claude Guard</h1>

<p align="center">
  <a href="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml"><img src="https://github.com/Logic-Abraxas/claude-guard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Logic-Abraxas/claude-guard/releases"><img src="https://img.shields.io/github/v/release/Logic-Abraxas/claude-guard?display_name=tag&sort=semver" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20%7C%20WSL2%20%7C%20Ubuntu-brightgreen.svg" alt="Platforms" />
  <img src="https://img.shields.io/badge/deps-zero%20pip%20(Python%20stdlib)-orange.svg" alt="Zero pip dependencies" />
</p>

<p align="center">
  <strong>简体中文</strong> | <a href="README.en.md">English</a> | <a href="windows/README.md">Windows 原生版详细文档</a> | <a href="SECURITY.md">安全模型</a> | <a href="CHANGELOG.md">更新日志</a>
</p>

面向 **Windows 10 / 11 原生环境** 与 **WSL2 / Ubuntu Linux** 的 **Claude Code CLI 全链路网络隔离、零配置多代理识别、区域一键对齐与 13 项实时合规门禁系统**（Fail-Closed 设计：任意核心合规项异常即阻断启动、阻断发消息与阻断外联，杜绝裸连与泄漏；纯 Python 标准库，零 `pip` 依赖）。

<p align="center">
  <img src="assets/claude-ojousama-ban.png" width="380" alt="Claude大小姐-封号信" />
</p>
<p align="center">
  <em>为了尽量少收到大小姐的这封信，于是有了这个项目。</em>
</p>

---

## 快速安装（Windows 10/11 & WSL2 / Ubuntu）

> **开箱即用特性（v1.1.0+）**
> * **免查端口、自动识别主流代理**：默认 `proxy.mode = "auto"`。若本机安装了 **v2rayN**，自动严格校验 `v2rayN`（端口 + TUN + 全局路由）；若使用 **Clash Verge Rev / Mihomo Party / Clash Nyanpasu / FlClash / Hiddify / NekoBox / Sing-box / Stashbox** 等其他代理，**自动读取配置文件与系统代理端口**，安装完即可直接运行。
> * **时区与语言一键回车对齐**：启动时若检测到系统时区、系统语言或浏览器时区/语言与当前出口 IP 不一致，会给出明确对比提示——**按一下 `Enter` 或点击「确定」即可自动同步全部四项**（Windows 端保留中文输入法、无需注销）。
> * **双端共享 0 中文字体隔离浏览器（`v1.1.4` 新增）**：新增 `claude-guard browser` / `claude-browser`（支持 `--blank`、`--cjk`、`--check`），通过 WSLg 在 `unshare --net` + `bubblewrap` 沙盒中运行真实交互式 Chrome（严格隐藏宿主机中文字体与国产厂商字体、锁死 `en-US` 与 WebRTC 防泄露、仅放行 DoH HTTPS 与本机 OAuth `/callback` 回调），彻底告别在宿主机 Edge/Chrome 登录 `claude.ai` 或 OAuth 授权时的浏览器指纹泄露。

### 一、Windows 10 / 11 原生安装（PowerShell / CMD）

**前置条件**：已安装官方原生 [Claude Code CLI](https://claude.ai/install.ps1)（`irm https://claude.ai/install.ps1 | iex`）、Python 3.9+、Chrome 或 Edge，以及运行中的合规地区代理。

1. **右键 Windows 开始菜单 → 打开「终端 (管理员)」或「PowerShell (管理员)」**，执行一键安装（自动拉取最新 Release 并核验 `SHA256SUMS.txt`）：
   ```powershell
   irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 | iex
   ```
   <details>
   <summary>其他 Windows 安装方式（离线 ZIP / Scoop / 源码）</summary>

   * **离线 Release ZIP**：从 [GitHub Releases](https://github.com/Logic-Abraxas/claude-guard/releases) 下载 `claude-guard-windows-v*.zip`，解压后以管理员 PowerShell 运行 `powershell -ExecutionPolicy Bypass -File .\install.ps1`。
   * **Scoop 清单**：[`packaging/scoop/claude-guard.json`](packaging/scoop/claude-guard.json)。
   * **从源码安装**：
     ```powershell
     git clone https://github.com/Logic-Abraxas/claude-guard.git
     cd claude-guard\windows
     powershell -ExecutionPolicy Bypass -File .\install.ps1
     ```

   </details>

2. **新开一个普通（非管理员）PowerShell 窗口验收**：
   ```powershell
   where.exe claude          # 首行应为 C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe
   claude-guard version      # 查看守卫版本
   claude-guard check        # 执行完整 13 项实机合规验收（看到“允许放行 13/13”即成功）
   ```

> 完整 Windows WFP 防火墙原理、实机断线验收脚本与卸载方式见 **[`windows/README.md`](windows/README.md)**。

---

### 二、WSL2 / Ubuntu Linux 安装

**前置条件**：WSL2 Ubuntu（推荐 `.wslconfig` 开启 `networkingMode=mirrored`）、已安装官方 Claude Code CLI（推荐 `npm install -g @anthropic-ai/claude-code`）与 Linux 版 Google Chrome（`/opt/google/chrome/chrome`），以及运行中的合规地区代理。

<details>
<summary>尚未安装 Claude Code CLI 或 Linux 版 Chrome？点此展开准备命令</summary>

```bash
# 1. 安装官方 Claude Code CLI（推荐安装到 ~/.npm-global）
mkdir -p ~/.npm-global
npm config set prefix "$HOME/.npm-global"
npm install -g @anthropic-ai/claude-code

# 2. 安装 Linux 版 Google Chrome（用于无头浏览器时区/语言/WebRTC/出口校验）
curl -fsSL https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -o /tmp/chrome.deb
sudo apt-get update && sudo apt-get install -y /tmp/chrome.deb
rm -f /tmp/chrome.deb
```

</details>

#### 方式 A（推荐）：APT 签名软件源安装（支持 `apt upgrade` 自动更新）

```bash
curl -fsSL https://logic-abraxas.github.io/claude-guard/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/claude-guard.gpg
echo "deb [signed-by=/usr/share/keyrings/claude-guard.gpg] https://logic-abraxas.github.io/claude-guard stable main" | sudo tee /etc/apt/sources.list.d/claude-guard.list
sudo apt-get update && sudo apt-get install -y claude-guard
```

<details>
<summary>提示：如果 <code>sudo apt-get</code> 卡在 Ubuntu/CUDA 源或没走本地代理，点此展开 2 秒极速安装/升级命令</summary>

`sudo` 默认会清除 `http_proxy`/`https_proxy` 环境变量，且全量 `apt-get update` 会刷新所有系统源。若希望**仅对 `claude-guard` 源走本地代理**（如 `10808` 或 `7897`）并**只刷新单个源 2 秒完成安装/升级**（不影响其他 `apt` 源）：

```bash
# 仅需执行一次：只为 logic-abraxas.github.io 配置本地代理（按实际端口替换 10808）
echo 'Acquire::https::Proxy::logic-abraxas.github.io "http://127.0.0.1:10808";' | sudo tee /etc/apt/apt.conf.d/90-claude-guard-proxy

# 仅刷新 claude-guard 单源并安装/升级（自动保留已有 /etc/claude-guard/config.toml）
sudo apt-get -o Dir::Etc::sourcelist="sources.list.d/claude-guard.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0" update \
  && sudo apt-get install -y -o Dpkg::Options::="--force-confold" claude-guard
```

</details>

#### 方式 B：直接下载 `.deb` 或从源码一键安装

<details>
<summary>展开查看 .deb 离线包与源码 install.sh 安装命令</summary>

```bash
# 直接下载 GitHub Releases 中的 .deb 包安装
curl -fsSLO https://github.com/Logic-Abraxas/claude-guard/releases/latest/download/claude-guard_1.1.5_all.deb
sudo apt-get install -y ./claude-guard_1.1.5_all.deb
```

或从源码仓库安装（支持 `--enable-peer-cli` 开启沙箱内调用宿主 `codex`/`agy`、`--claude-bin <path>`、`--user <name>` 等参数）：

```bash
git clone https://github.com/Logic-Abraxas/claude-guard.git
cd claude-guard
sudo ./install.sh --install-deps
```

</details>

#### 安装后验收（WSL2 / Ubuntu）

确保 `~/.local/bin` 位于 `PATH` 最前（`export PATH="$HOME/.local/bin:$PATH"`）；若 `/etc/wsl.conf` 刚被首次修改，先在 Windows PowerShell 执行 `wsl --shutdown` 重启 WSL，然后运行：

```bash
which claude              # 应输出 /home/<user>/.local/bin/claude
claude-guard version      # 查看守卫版本
claude-guard status       # 快速查看服务、自动识别的代理与配置状态
claude-guard check        # 执行完整 13 项实机合规验收（看到“允许放行 13/13”即成功）
```

---

### 三、升级速查（升级 Claude 本体 vs 升级守卫系统）

| 升级对象 | WSL2 / Ubuntu 命令 | Windows 10 / 11 命令 |
|---|---|---|
| **升级 Claude Code CLI 本体**（安全走代理 + 自动重锁入口） | `claude update` 或 `claude-guard update`（免 `sudo`） | `claude update` 或 `claude-guard update`（普通终端即可） |
| **升级 Claude Guard 守卫系统**（保留已有 `config.toml`） | APT 常规：`sudo apt-get update && sudo apt-get upgrade -y claude-guard`<br>APT 单源极速（2 秒）：见上方折叠提示<br>源码安装：`git pull && sudo ./install.sh` | 管理员 PowerShell 重跑：<br>`irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 \| iex` |

---

## 实机运行效果演示

### 1. 正常放行状态栏（`允许放行 13/13`）
全部 13 项检查通过时，底部状态栏常驻绿灯展示当前代理策略（`v2rayN TUN·全局` 或自动识别的 `Clash Verge (7897)` 等）、出口 IP、DNS 出口、WebRTC `0/0` 与 UDP 封锁状态：

![允许放行 13/13](assets/demo-pass-13-13.jpg)

### 2. 环境异常实时标红告警（`不符合 12/13`）
一旦运行中途代理、TUN 网卡、路由或出口出现异常，状态栏自动实时转红并提示异常项：

![不符合 12/13 实时标红](assets/demo-warn-12-13.jpg)

### 3. 发消息前硬门禁自动拦截（Fail-Closed）
异常状态下尝试发送消息，`UserPromptSubmit` Hook 会直接阻断发送并输出精确失败原因，确保零裸连流量发出：

![UserPromptSubmit 硬门禁拦截](assets/demo-hook-block.jpg)

### 4. 安全快捷升级 Claude Code CLI（`claude update` / `claude-guard update`）
守卫在沙箱/启动层禁用不可控的后台原生自更新（`DISABLE_AUTOUPDATER=1`），接管 `claude update`：先校验代理与合规出口，再经守卫代理升级官方最新版，并自动免权限重新锁定入口防止绕过：

![claude update 守卫代理安全升级](assets/demo-claude-update.png)

---

## 双平台架构总览（Windows 原生 & WSL2 / Ubuntu）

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

| 维度 | Windows 10 / 11 原生（[`windows/`](windows/README.md)） | WSL2 / Ubuntu Linux（根目录 / APT / `.deb`） |
|---|---|---|
| **内核级隔离与出站封锁** | Windows Defender Firewall (WFP) 进程级出站封锁（阻断非回环 IPv4 与 100% IPv6）+ `Job Object` 生命周期托管 | `claudedns.slice` cgroup + `unshare --net` 无公网路由 + `bwrap` 沙箱 + `libseccomp` + `iptables/ip6tables-legacy` |
| **强制入口锁定** | `C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe`（Admin 只读 ACL）前置用户 `PATH`（升级自动重锁） | `~/.local/bin/claude` + `~/.npm-global/bin/claude` 双软链至 `/usr/local/lib/claude-dns-guard/entry`（自动自愈重锁） |
| **本地加密 DoH 解析** | `127.0.0.1:18053`（单例后台 `ResilientUdpServer` + TCP DoH） | `127.66.0.53:53`（`claude-doh.service` 动态读配置 + 沙箱 `/etc/resolv.conf` 覆盖） |
| **本地授权 HTTPS 代理** | `127.0.0.1:18960`（SSRF 防护 + 仅公网 `:443` + `<1ms` 热路径门禁） | `127.0.0.1:6960` → UDS `/run/claude-bridge`（192 位随机 `GUARD AUTH` 鉴权） |
| **托管硬门禁策略** | `C:\Program Files\ClaudeCode\managed-settings.json`（Admin 只读 ACL + 原生 `<15ms` `gate-client.exe`） | `/etc/claude-code/managed-settings.json`（只读挂载） |
| **自动多代理与一键同步** | `proxy.mode = "auto"` 自动识别主流代理 + 按回车一键同步系统时区（自动 UAC）、区域语言（保输入法）与浏览器 | `proxy.mode = "auto"` 自动识别主流代理 + 弹窗/回车一键同步 Ubuntu 时区/语言与浏览器 |
| **分级配置文件** | 系统 `C:\ProgramData\ClaudeWindowsGuard\config.toml` + 用户 `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml` | 系统 `/etc/claude-guard/config.toml` + 用户 `~/.config/claude-guard/config.toml` |

---

## 统一运维 CLI（`claude-guard`）与分层配置（`config.toml`）

双端提供一致的管理命令（均支持 `--json` 便于脚本/监控集成）：

```bash
claude-guard version                           # 显示版本与当前平台
claude-guard status [--json]                   # 查看服务/守护、自动识别的代理与配置状态
claude-guard check [--json]                    # 执行完整 13 项实机合规检测（支持 JSON）
claude-guard doctor [--json]                   # 诊断入口锁定、防火墙、服务、代理、Chrome 与配置
claude-guard sync-region                       # 一键同步系统时区、系统语言与浏览器区域至当前出口 IP
claude-guard config show [--json]              # 查看系统 + 用户合并后的生效配置
claude-guard config path                       # 查看系统级与用户级 config.toml 路径
claude-guard config get <section.key>          # 读取单个生效配置项
claude-guard config set [--system] <k> <v>     # 修改用户偏好（安全项/端口须加 --system 与 sudo/管理员权限）
claude-guard firewall status                   # 检查 cgroup/iptables（Linux）或 WFP 规则（Windows）
claude-guard logs                              # 查看最近守卫与沙箱日志（Linux）
claude-guard update                            # 经守卫代理安全升级 Claude Code CLI 并自动重锁入口
```

### 管理员 / 用户双层信任边界（详见 [`SECURITY.md`](SECURITY.md)）

* **系统级**（`/etc/claude-guard/config.toml` 或 `C:\ProgramData\ClaudeWindowsGuard\config.toml`）：仅 `root` / 管理员可写，锁死 `[security]`、`max_clock_skew_sec` 与本地守护端口。
* **用户级**（`~/.config/claude-guard/config.toml` 或 `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml`）：普通用户可改代理策略/端口、目标国家、区域同步确认及沙箱选项，**无法削弱安全门禁**。

```bash
# 1. 多代理模式（默认 auto：有 v2rayN 时强锁 v2rayN TUN+全局，无 v2rayN 时自动发现 Clash/Mihomo/FlClash/Hiddify/NekoBox/系统代理）
#    若本机同时装了 v2rayN 但想改用其他代理：
claude-guard config set proxy.mode any

# 2. 开启 WSL2 沙箱内调用宿主机 codex / agy 多 AI 协作桥接（如需追加其他宿主 CLI，如 codex2，需 root 修改 --system 白名单）
claude-guard config set sandbox.peer_cli true
sudo claude-guard config set --system sandbox.peer_cli_tools codex,codex2,agy

# 3. 修改目标合规国家（默认 US；仅当你的账号对应地区需要时调整）
claude-guard config set region.expected_country US

# 4. 跳过区域不匹配时的回车确认、改为静默自动同步（按需）
claude-guard config set region.confirm_before_sync false

# 5. 管理员/root 修改安全策略（必须显式 --system + sudo/管理员）
sudo claude-guard config set --system security.require_official_api true
```

---

## 13 项实时合规检查清单

| # | 检查项 | 验证内容 |
|---|---|---|
| 1 | **环境外出站** | 无公网路由、仅 `lo` 网卡、直连 `1.1.1.1:443` 被拒（Windows 为 WFP 进程级出站封锁实测） |
| 2 | **代理连接** | 经守卫代理请求 `https://www.cloudflare.com/cdn-cgi/trace` 成功返回 IPv4 |
| 3 | **DNS** | 本地加密 DoH 解析成功、直连 `1.1.1.1` / WSL `10.255.255.254` / `223.5.5.5` 的 53/853 均被拒 |
| 4 | **系统时区与语言** | 系统时区、语言环境与出口归属一致，且本机 UTC 时钟与远端 `Date` 头偏差 `<= max_clock_skew_sec`（默认 `60s`） |
| 5 | **浏览器时区与语言** | 无头浏览器实测 JS 时区、`navigator.language`/`languages`、地理位置权限（`denied`）及零 CJK 字体隔离（Linux）全部通过 |
| 6 | **宿主管理接口** | `/init`、`/run/WSL`、`docker.sock`、user bus 不可见（Windows 核验托管策略与 ACL），且拒绝内网、`169.254.169.254` 与非官方 API |
| 7 | **代理故障断网** | 无效代理直接失败、直连 DNS 被拒且 `outage_check()` 证实上游不可达时绝不放行 |
| 8 | **UDP** | 公网 UDP 探测（NTP `123`、Cloudflare STUN `3478`、Google STUN `19302`）均被内核拒绝 |
| 9 | **IPv6** | 沙箱无 IPv6 地址（或 WFP 100% 阻断 IPv6）且直连 `2606:4700:4700::1111:443` 被拒 |
| 10 | **出口一致性** | 宿主、终端 `curl`、无头浏览器三者出口 IP 相同且国家码匹配 `region.expected_country`（默认 `US`） |
| 11 | **WebRTC防泄露** | Chrome 启用 `disable_non_proxied_udp`，JS 实测 `RTCPeerConnection` 断言 `srflx=0` 且无任何非回环 ICE 候选 |
| 12 | **DNS出口归属地** | 通过本地 DoH 反射查询 `o-o.myaddr.l.google.com` / `whoami.ds.akahelp.net` TXT 记录，核验递归 DNS 出口与代理出口归属一致 |
| 13 | **代理策略校验** | `v2rayN` 模式下强制校验端口 + `EnableTun=true` + `singbox_tun` 已连接 + `全局/Global` 路由；自动/多代理模式下核验已发现的本地代理连通 |

---

## 核心防护细节

<details>
<summary>展开查看底层隔离、Seccomp、多 AI 桥接与三层门禁设计细节</summary>

1. **三层硬门禁**：
   * **启动前硬闸门**：每次启动 `claude` 前先核验区域对齐（不匹配时一键回车同步）再跑完 13 项全检，任意异常直接拒绝拉起真实 Claude 进程，确保零流量、零异常日志。
   * **发消息硬门禁（`UserPromptSubmit` Hook，`onFailure: "block"`）**：每次发消息前约 1 秒内实时复检网络/代理/DNS/时区；出口 IP 变动或满 10 分钟自动升级为完整 13/13（含双 Chrome）复检。
   * **全域代理热路径门禁**：每次外联 `CONNECT <公网域名>:443` 执行 `<1ms` 门禁检查，异常直接返回 `403 Guard blocked`。
2. **WSL2 沙箱与多会话/多 AI 协同**：
   * 默认共享统一沙箱家目录（`~/.local/share/claude-project-homes/shared`）、共享 `/tmp` 与 PID 命名空间，确保 `/resume`、`/agents` 和 UDS `Peer address` 跨终端互通（需按目录隔离可设 `sandbox.shared_home = false`）；自动设置进程名为 `claude`（VS Code 标签不再显示 `python3`）。
   * 沙箱内加载 `libseccomp`（仅允许 `AF_UNIX` 与 `AF_INET`，封死 `AF_INET6`/`AF_NETLINK`/`AF_PACKET`/`io_uring`/`ptrace`），`/run/claude-bridge` 采用每次会话随机 192 位 `GUARD AUTH` 密钥防绕过。
   * 开启 `sandbox.peer_cli = true`（或 `--enable-peer-cli`）后，可在不暴露 `~/.codex` / `~/.gemini` 凭据的前提下，由沙箱内 Claude 自由调用宿主 `codex` 与 `agy` CLI（子进程自动落入 `app.slice`）。
3. **Windows 原生零能力阉割与防雪崩加固（v1.1.2+）**：
   * WFP 防火墙精准绑定真实 `claude.exe` 与 `guard-probe.exe`，不做文件系统隔离，原生支持多会话互通及直接调用本机 `codex`、`agy`、`git`、`wsl`。
   * 内置连续失败指数退避（`15s → 30s → 60s → 120s → 240s → 300s`，显式 `check`/`submit` 仍实时执行，退避期持续 Fail-Closed）、Windows `Job Object` + `taskkill /T /F` 进程树强杀以及浏览器 `25s` 总预算与超时立即熔断，彻底杜绝孤儿 Chrome 进程与 `%TEMP%\claude-guard-chrome-*` 临时目录残留。

</details>

---

## AI Agent 辅助安装提示词

想让终端里的 AI Agent（Codex CLI、Claude Code、Antigravity CLI、Cursor Agent 等）帮你全自动完成安装与 13 项验收，直接复制发送下方提示词：

````markdown
请帮我在当前环境（Windows 10/11 原生或 WSL2 Ubuntu）中部署并验证开源项目 `https://github.com/Logic-Abraxas/claude-guard`（Claude Code CLI 跨平台守卫与 13 项合规门禁系统）。请先判断当前操作系统，遇到需要管理员/`sudo` 权限或重启 WSL 时明确提醒我：

- **若为 Windows 10/11 原生 PowerShell**：确认官方 `claude.exe`、Python 3.9+、Chrome/Edge 与合规代理已就绪后，提示我在**管理员 PowerShell** 运行 `irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 | iex`，随后在普通 PowerShell 执行 `claude-guard version`、`claude-guard sync-region`、`claude-guard check`、`claude-guard doctor` 与 `verify-firewall.ps1` 完成验收。
- **若为 WSL2 Ubuntu**：确认 systemd 已启用、官方 Claude Code CLI 与 `/opt/google/chrome/chrome` 已安装、代理出口合规后，按 README 通过 APT 软件源（`https://logic-abraxas.github.io/claude-guard`）或 `sudo ./install.sh --install-deps` 安装（严禁清空我原有 iptables 或其他配置），确保 `~/.local/bin` 位于 PATH 最前，最后运行 `claude-guard version`、`claude-guard status`、`claude-guard check` 确认达到 `允许放行 13/13`。
````

---

## 仓库目录结构

```text
claude-guard/
├── VERSION                            # 单一版本号来源（当前 1.1.5）
├── LICENSE / SECURITY.md / CHANGELOG.md / CONTRIBUTING.md
├── README.md / README.en.md           # 中英双语文档
├── assets/                            # 梗图与实机运行截图
├── .github/workflows/
│   ├── ci.yml                         # Linux + Windows 双平台 CI（58 项单测、C# 编译、.deb & ZIP 构建）
│   └── release.yml                    # Tag 自动发布 GitHub Release + SHA256SUMS + GPG 签名 GitHub Pages APT 源
├── packaging/
│   ├── deb/build-deb.sh               # Debian/Ubuntu .deb 打包脚本
│   ├── windows/build-release.ps1      # Windows 预编译 Release ZIP 打包脚本
│   └── scoop/claude-guard.json        # Windows Scoop 软件包清单
├── tests/test_linux_guard.py          # Linux 核心与跨平台 13 项一致性单元测试
├── install.sh / uninstall.sh          # WSL2 / Ubuntu 一键安装与卸载脚本
├── guard/                             # WSL2 / Ubuntu 守卫源码（claude-guard / entry / resolver.py / project/*）
├── system/                            # WSL2 / Ubuntu 系统配置模板（config.example.toml / sudoers / profile.d）
└── windows/                           # Windows 10 / 11 原生守卫（bootstrap.ps1 / install.ps1 / src/* / guard/* / tests/*）
```

---

## 常见问题与排障

* **Q1：我用的是 Clash Verge / Mihomo / FlClash / Hiddify / NekoBox / Sing-box，需要手动配端口吗？**
  * **不需要**。若本机未安装 v2rayN，默认 `proxy.mode = "auto"` 会自动读取 Windows 系统代理和常见代理软件的配置文件与端口；若本机同时安装了 v2rayN 但你想改用其他代理，只需运行 `claude-guard config set proxy.mode any`。
* **Q2：系统时区、语言或浏览器与出口 IP 不一致怎么办？**
  * 直接运行 `claude` 时会自动弹出/打印对比提示，**按一下 `Enter` 或点击「确定」** 即可自动同步系统时区、系统语言与浏览器时区/语言；也可随时手动运行 `claude-guard sync-region`。
* **Q3：运行 `claude` 提示 `Claude DNS guard is unavailable; launch blocked.`（WSL2）**
  * 执行 `sudo systemctl restart claude-doh.service claude-dns-guard.service` 即可。
* **Q4：`v2rayN` 界面明明开启了 TUN 模式，但第 13 项仍报 `Windows TUN 网卡(singbox_tun)未连接`**
  * 旧版 `v2rayN` 固定 TUN IPv4 为 `172.18.0.1/30`，常与 Windows Hyper-V `Default Switch` 随机网段撞车导致 `sing-box` 静默退出。推荐升级至 **`v2rayN >= 7.24`**，在 **设置 → 参数设置 → TUN 模式设置** 中将 **IPv4 地址** 改为 `10.1.0.1/30`（保持 `EnableLegacyProtect` 开启）；临时解法可在管理员 PowerShell 执行 `net stop hns && net start hns` 后重开 TUN。
* **Q5：长时间断网或高负载下是否会反复拉起 Chrome 或残留孤儿浏览器进程？**
  * 不会。`v1.1.1+` / `v1.1.5` 已在双端内置连续失败指数退避（`15s → 30s → 60s → 120s → 240s → 300s`，显式 `check`/`submit` 保持实时，安全拦截 100% 不降级）、`ipinfo.io` + `ipwho.is` 双源 IP 归属容灾与无硬违例瞬态抖动自动复核自愈：WSL2 侧具备 `D` 状态 Chrome `>= 3` 熔断、进程组清理、热升级不破坏运行中 `fontcache` 挂载，以及会话级 `/etc/ld.so.cache` 等单文件快照 + 嵌套 `bwrap` `//deleted` 挂载自动转存防失效（彻底避免后台 `unattended-upgrade` / `ldconfig` / `apt` 替换文件导致长会话浏览器探针 `#5/#10/#11` 报错；如宿主机仍偶发 `hv_netvsc` `order:8` 内存碎片分配失败，可按需部署 [`system/wsl-mem-guard/`](system/wsl-mem-guard/README.md)）；Windows 侧具备 `Job Object` + `taskkill /T /F` 全进程树强杀、浏览器 `25s` 总预算与超时立即熔断，杜绝孤儿 Chrome 与临时目录残留。

---

## 卸载方式

* **Windows 10 / 11 原生**：管理员 PowerShell 运行 `.\windows\uninstall.ps1`（详见 [`windows/README.md`](windows/README.md)）
* **WSL2 / Ubuntu（APT / `.deb` 安装）**：`sudo apt-get remove claude-guard`（彻底清理配置文件加 `--purge`）
* **WSL2 / Ubuntu（源码脚本安装）**：`sudo ./uninstall.sh`（仅精准移除 `claude-dns-guard` 规则、systemd 服务与软链，保留 `/etc/claude-guard/config.toml`）

---

## 开源协议与安全反馈

* 本项目采用 **[MIT License](LICENSE)** 开源。
* 威胁模型、信任边界与漏洞报告方式见 **[SECURITY.md](SECURITY.md)**；欢迎通过 **[CONTRIBUTING.md](CONTRIBUTING.md)** 参与贡献。
