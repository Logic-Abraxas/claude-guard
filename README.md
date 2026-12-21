# Claude Guard

面向 **WSL2 / Ubuntu Linux** 与 **Windows 10 / 11 原生环境** 的 **Claude Code CLI 跨平台全链路网络隔离、区域对齐与 13 项实时合规门禁系统**（Fail-Closed 设计：双端共用同一套 13 项合规模型，任意核心条件不满足即自动阻断启动、阻断发消息与阻断模型 API 出站，杜绝裸连与泄漏）。

<p align="center">
  <img src="assets/claude-ojousama-ban.png" width="380" alt="Claude大小姐-封号信" />
</p>
<p align="center">
  <em>为了尽量少收到大小姐的这封信，于是有了这个项目。</em>
</p>

---

## 双平台架构总览（WSL2/Linux & Windows 原生）

| 维度 | WSL2 / Ubuntu Linux（根目录 `install.sh`） | Windows 10 / 11 原生（[`windows/`](windows/README.md)） |
|---|---|---|
| **内核级隔离与出站封锁** | `claudedns.slice` cgroup + `unshare --net` 无公网路由 + `bwrap` 沙箱 + `libseccomp` + `iptables/ip6tables-legacy` | Windows Defender Firewall (WFP) 进程级出站封锁（真实 `claude.exe` 与 `guard-probe.exe` 阻断全部非回环 IPv4 与 100% IPv6）+ `Job Object` 生命周期托管 |
| **强制入口锁定** | `~/.local/bin/claude` + `~/.npm-global/bin/claude` 双软链至 `/usr/local/lib/claude-dns-guard/entry`（自动自愈重锁） | `C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe`（Admin 只读 ACL）前置用户 `PATH`（升级自动重锁） |
| **本地加密 DoH 解析** | `127.66.0.53:53`（`claude-doh.service` + 沙箱 `/etc/resolv.conf` 覆盖） | `127.0.0.1:18053`（单实例后台 `ResilientUdpServer` + TCP DoH，免疫 WinError 10054） |
| **本地授权 HTTPS 代理** | `127.0.0.1:6960` → UDS `/run/claude-bridge`（192 位随机 `GUARD AUTH` 鉴权） | `127.0.0.1:18960`（SSRF 防护 + 仅允许公网域名 `:443` + `<1ms` 热路径门禁） |
| **托管硬门禁策略** | `/etc/claude-code/managed-settings.json`（只读挂载） | `C:\Program Files\ClaudeCode\managed-settings.json`（Admin 只读 ACL + 原生 `<15ms` `gate-client.exe`） |
| **13 项合规模型** | 全部 13 项一致（启动前阻断 + 发消息 `UserPromptSubmit` 阻断 + 全域出站阻断） | 全部 13 项一致（含 `guard-probe.exe` 内核封锁实测；详文档见 [`windows/README.md`](windows/README.md)） |
| **一键安装 / 卸载** | `sudo ./install.sh --install-deps` / `sudo ./uninstall.sh` | 管理员 PowerShell：`.\windows\install.ps1` / `.\windows\uninstall.ps1` |

> **快速入口**：如果你要在 **Windows 10 / 11 原生 PowerShell / CMD** 中直接使用 Claude Code CLI（不经 WSL2），请直接查看 **[Windows 原生版完整安装与运维文档（`windows/README.md`）](windows/README.md)**。下文详细介绍 WSL2 / Ubuntu 版与双端共用的 13 项安全门禁。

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
   * 沙箱内**仅有 `lo` 网卡、无默认路由、无公网网卡**，物理层面无法直连外网；默认使用统一沙箱家目录（`~/.local/share/claude-project-homes/shared`）与 Claude 专属共享 `/tmp`（`~/.local/share/claude-shared-tmp`），并共享 PID 命名空间，让不同终端/目录的 Claude 会话、子会话、`/resume`、`/agents` 与 UDS `Peer address` 互通（如需按项目目录强隔离家目录，可设 `CLAUDE_GUARD_ISOLATE_PROJECT_HOMES=1`）；禁止 `--bare` 绕过安全钩子，且自动设置进程名为 `claude`（VS Code 终端标签直接显示 `claude` 而非 `python3`）。
   * **全入口锁定与无感安全升级**：同时将 `~/.local/bin/claude` 与 `~/.npm-global/bin/claude` 均软链到守卫入口（`entry`/`outer.py` 直指底层 `node_modules/@anthropic-ai/claude-code/bin/claude.exe`），彻底消除 `PATH` 中的裸跑入口；运行 `claude update` 时自动通过守卫代理完成 `npm` 升级并免 `sudo` 重新锁定 `~/.npm-global/bin/claude`（即使手动运行 `npm install -g @anthropic-ai/claude-code`，下次执行 `claude` 也会自动免 `sudo` 自愈重新锁定）。
   * **可选多 AI 协作桥接（`--enable-peer-cli`）**：在不放开 `bwrap` / `seccomp` / `13/13` 门禁、也不暴露宿主机 `~/.codex` 与 `~/.gemini` 凭据的前提下，通过 `/run/claude-bridge` 白名单 Broker 让沙箱内 Claude Code 自由调用宿主 `codex` 与 `agy` CLI（支持指定具体模型与推理强度，如 `agy --model gemini-4-neon-high -p ...`、`codex exec -m ...`；子进程自动放入 `app.slice`，流式回传 stdout/stderr，中断即清理进程组；不调用时 0 CPU/内存开销）。可通过安装参数 `--enable-peer-cli` / `--disable-peer-cli` 或环境变量 `CLAUDE_GUARD_ENABLE_PEER_CLI=1|0` 随时开关。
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
   * 运行时通过沙箱 `127.66.0.53:53` 向权威反射域名（`o-o.myaddr.l.google.com` TXT / `whoami.ds.akahelp.net` TXT）实测上游递归 DNS 出口 IP，并核验该 DNS 出口 IP 与代理出口 IP 归属地均为美国（`US`）。
5. **强制 v2rayN（TUN + 全局）代理桥接、SSRF 防护与故障自动断网（Fail-Closed）**
   * 沙箱流量仅经 `127.0.0.1:6960` → UNIX socket `/run/claude-bridge` → **强制锁定走 `v2rayN (127.0.0.1:10808)`**（彻底无视 Windows 系统代理、`Stashbox 6960` 或 shell 环境变量，即使系统正在使用 Stashbox 也不会误走 Stashbox；如需放开其他代理可设置环境变量 `CLAUDE_GUARD_ALLOW_OTHER_PROXY=1`）。
   * 同步校验 `v2rayN` 配置（`TunModeItem.EnableTun=true`）、Windows TUN 网卡（`singbox_tun` 已连接）与当前路由规则（`全局 / Global`），任意一项不满足直接拒绝启动；拒绝纯 IP、非 443 端口、本地域名、内网网段及云元数据地址（如 `169.254.169.254`）；上游代理故障时不会回退直连。
6. **系统与浏览器时区、语言、出口 IP 三端统一**
   * `/etc/wsl.conf` 禁用 Windows 时区自动同步（`useWindowsTimezone=false`），`/etc/profile.d/claude-distro-locale.sh` 防止继承 Windows 终端中文环境。
   * 启动时自动通过代理探测出口 IP 归属与 IANA 时区，免密调用白名单脚本 `distro-region` 自动同步 Ubuntu 全局时区与 locale，并同步注入沙箱进程与受控无头 Chrome（`claude-browser`），通过 JS 实测 `Intl.DateTimeFormat().resolvedOptions().timeZone` 与 `navigator.language` 回读校验。
7. **13 项实时合规检查与三层硬门禁（启动前阻断 + 发消息阻断 + 全域出站阻断）**
   * **启动前硬闸门（Pre-Launch Gate）**：每次运行 `claude`（含 `claude auth`）在拉起真实 CLI 进程前，强制跑完 13 项全检；只要任意一项异常（v2rayN TUN/全局、代理、美国出口、DNS/归属地、UDP/WebRTC、系统/浏览器时区语言等），直接打印完整失败报告并拒绝启动 Claude 进程，确保零流量、零本地异常记录。
   * 通过只读挂载 `/etc/claude-code/managed-settings.json`：
     * 状态栏每 30 秒低开销读取实时状态（如 `允许放行 13/13 | v2rayN TUN·全局 | US <出口IP> | DNS:US | WebRTC:0/0 | UDP:封锁`），空闲时仅每 5 分钟后台轻量复检一次，避免频繁拉起无头 Chrome；
     * `UserPromptSubmit` Hook（`onFailure: "block"`）每次发送消息前实时校验 v2rayN TUN/全局、路由、代理、出口 IP、美国归属、DNS 与 DNS 归属、UDP、IPv6 与系统时区（约 1 秒）；若 10 分钟内已通过完整 13/13 且出口 IP 未变，复用本会话的浏览器/WebRTC 证明以消除重复启动 Chrome 的卡顿，**一旦出口 IP 变动或满 10 分钟自动升级为完整 13/13（含双 Chrome）复检**；
     * 沙箱代理层 `authorize()` 对**所有外部出站域名**执行 `<1ms` 热路径门禁校验（不再仅限 `api.anthropic.com`，涵盖 `claude.ai`、`console.anthropic.com` 及一切外部目标），任意一项异常立即返回 `403 Guard blocked`。

---

## 13 项实时检查清单

| # | 检查项 | 验证内容 |
|---|---|---|
| 1 | **环境外出站** | 无公网路由、仅 `lo` 网卡、直连 `1.1.1.1:443` 被拒 |
| 2 | **代理连接** | 经沙箱代理请求 `https://www.cloudflare.com/cdn-cgi/trace` 成功返回 IPv4 |
| 3 | **DNS** | `127.66.0.53:53` DoH 解析成功、`/etc/resolv.conf` 正确、直连 `1.1.1.1` / WSL `10.255.255.254` / `223.5.5.5` 的 53/853 均被拒 |
| 4 | **系统时区与语言** | 宿主、沙箱进程、`TZ`/`LC_CTYPE`、`/etc/localtime` 与出口归属完全一致，且本机 UTC 时钟与远端 `Date` 头偏差 `<= 60s` |
| 5 | **浏览器时区与语言** | `claude-browser --probe` 实测 JS 时区、`navigator.language`/`languages`、地理位置权限（`denied`）及零 CJK 字体隔离全部通过 |
| 6 | **宿主管理接口** | `/init`、`/run/WSL`、`docker.sock`、user bus 不可见，且拒绝内网与 `169.254.169.254` |
| 7 | **代理故障断网** | 无效代理直接失败（curl rc=7）、直连 WSL/国内 DNS 被拒且宿主 `outage_check()` 验证不放行 |
| 8 | **UDP** | 无公网路由，且向公网 NTP (`1.1.1.1:123`) 及 STUN (`1.1.1.1:3478` / `74.125.250.129:19302`) 发 UDP 均被内核拒绝 |
| 9 | **IPv6** | `/proc/net/if_inet6` 为空且连接 `2606:4700:4700::1111:443` 被拒 |
| 10 | **美国出口一致性** | 宿主、沙箱终端 `curl`、沙箱 `claude-browser` 三者出口 IP 相同且国家码为 `US` |
| 11 | **WebRTC防泄露** | Chrome 启用 `disable_non_proxied_udp` 策略，JS 实测 `RTCPeerConnection`（带 Google/Cloudflare 公网 STUN）断言 `srflx` 为空且无任何非回环 ICE 候选 |
| 12 | **DNS出口归属地** | 通过沙箱 `127.66.0.53:53` 反射查询 `o-o.myaddr.l.google.com` / `whoami.ds.akahelp.net` TXT 记录，核验上游递归 DNS 出口 IP 与代理出口 IP 归属地均为 `US` |
| 13 | **v2rayN TUN与全局** | 强制仅走 `v2rayN (10808)`（忽略 Stashbox 与系统代理），实测 `EnableTun=true`、`singbox_tun` 已连接且当前路由为 `全局/Global` |

---

## 仓库目录结构

```text
claude-guard/
├── README.md                          # 总览文档（双平台架构对比、WSL2/Linux 指南、AI Agent 提示词与排障）
├── assets/                            # README 展示用梗图与实机运行截图
├── .github/workflows/ci.yml           # Linux + Windows 双平台 CI（单元测试、C# 编译与脚本语法检查）
├── tests/                             # Linux / 跨平台 13 项一致性单元测试
│   └── test_linux_guard.py
├── install.sh                         # WSL2 / Ubuntu 一键安装脚本（自动适配用户名/UID/真实 claude 路径）
├── uninstall.sh                       # WSL2 / Ubuntu 完整卸载与规则清理脚本
├── guard/                             # WSL2 / Ubuntu 守卫源码（安装至 /usr/local/lib/claude-dns-guard/）
│   ├── entry                          # ~/.local/bin/claude 指向的入口脚本（systemd-run slice）
│   ├── launch                         # cgroup 与 inode 校验启动器
│   ├── rules                          # iptables-legacy / ip6tables-legacy cgroup 防火墙规则脚本
│   ├── resolver.py                    # 本地 DoH 解析器（监听 127.66.0.53:53）
│   ├── resolv.conf                    # 沙箱专用 /etc/resolv.conf
│   ├── nsswitch.conf                  # 沙箱专用 /etc/nsswitch.conf
│   ├── claude-dns-guard.service       # 宿主机防火墙 systemd 服务
│   ├── claude-doh.service             # 宿主机加固 DoH systemd 服务
│   ├── claudedns.slice                # 用户级 systemd slice
│   └── project/
│       ├── outer.py                   # 宿主侧编排：目录校验、区域对齐、bridge、unshare+bwrap
│       ├── inner.py                   # 沙箱内编排：Seccomp、代理授权、DoH、browser、monitor
│       ├── bridge.py                  # 沙箱内外 UNIX socket 代理桥接与故障断网自检
│       ├── routing.py                 # 代理自动探测、v2rayN 7.10~7.25+ 路由/TUN 校验、DoH A 记录解析
│       ├── browser.py                 # 二级沙箱无头 Chrome broker（字体隔离、定位拒绝、WebRTC/时区语言校验）
│       ├── chrome-policy.json         # 无头 Chrome 托管策略（拒绝定位、禁用非代理 WebRTC UDP、关闭翻译/云拼写）
│       ├── fonts.conf                 # 无头 Chrome 精简 Latin-only Fontconfig 配置（屏蔽宿主 CJK 字体）
│       ├── claude-browser             # 沙箱内无头浏览器客户端
│       ├── distro-region              # 白名单免密脚本：同步 WSL Ubuntu 全局时区与 locale
│       ├── panel.py                   # 出口地理探测（并行预热 DoH 与 v2rayN 状态）、系统同步与交互式对齐菜单
│       ├── hostgate.py                # 宿主快照与 per-project home 最小化初始化
│       ├── gate.py                    # 13 项监测调度、15s 失败快速重试与状态栏格式化
│       ├── gate-client                # 状态栏 / UserPromptSubmit Hook / --session-check 客户端
│       ├── measure.py                 # 13 项合规实测执行器（含时钟偏差与 DNS 断线兜底检测）
│       ├── managed.json               # 挂载至 /etc/claude-code/managed-settings.json 的托管门禁
│       ├── network                    # 沙箱 netns 初始化（启用 lo、禁用 IPv6）
│       ├── peer.py                    # 宿主侧白名单多 AI Broker（受控调度 codex / agy，自动入 app.slice）
│       ├── peer-cli                   # 沙箱内轻量桥接客户端（挂载为 /opt/claude/codex 与 /opt/claude/agy）
│       ├── hosts / passwd / group     # 沙箱最小化系统文件
├── system/                            # WSL2 / Ubuntu 系统集成模板
│   ├── claude-distro-locale.sh        # -> /etc/profile.d/claude-distro-locale.sh
│   ├── claude-distro-region.sudoers   # -> /etc/sudoers.d/claude-distro-region
│   └── wsl.conf.snippet               # -> /etc/wsl.conf 所需配置参考
└── windows/                           # Windows 10 / 11 原生守卫（完整文档见 windows/README.md）
    ├── README.md                      # Windows 原生版架构、安装、运维与卸载文档
    ├── install.ps1 / uninstall.ps1    # 管理员一键安装/卸载脚本（NTFS ACL、WFP 防火墙、计划任务）
    ├── firewall.ps1                   # Windows Defender Firewall (WFP) 进程级出站封锁规则管理
    ├── verify-firewall.ps1            # Windows 全量实机防火墙与断线 Fail-Closed 验收套件
    ├── config.example.toml            # 管理员/用户分级配置模板
    ├── managed-settings.json          # 官方托管策略（-> C:\Program Files\ClaudeCode\managed-settings.json）
    ├── src/                           # 原生 .NET 轻量组件（ClaudeShim.cs / GateClient.cs / GuardProbe.cs）
    ├── bin/                           # CMD / PowerShell / Git Bash 兼容入口包装器
    ├── guard/                         # Windows 守卫 Python 核心模块（纯标准库，零 pip 依赖）
    └── tests/test_guard_unit.py       # Windows 守卫离线单元测试
```

---

## 环境前置要求

* **Windows + WSL2 Ubuntu**（推荐在 Windows `C:\Users\<你的用户名>\.wslconfig` 中开启 `networkingMode=mirrored` 镜像网络，以便 WSL 直接通过 `127.0.0.1` 访问 Windows 本地代理）
* **WSL2 已开启 systemd**（安装脚本会自动检查并写入 `/etc/wsl.conf`）
* **已运行可用的美国节点本地 HTTP 代理**（自动识别 Windows 系统代理、`v2rayN` `127.0.0.1:10808`、`Stashbox` `127.0.0.1:6960`）
* **Node.js >= 18** 与官方 **Claude Code CLI**（推荐 `npm install -g @anthropic-ai/claude-code`）
* **Google Chrome for Linux**（位于 `/opt/google/chrome/chrome`，用于第 5 项和第 10 项浏览器时区/语言/出口一致性校验）

---

## 安装方式

### 第一步：准备基础软件（若尚未安装）

1. **安装官方 Claude Code CLI**（推荐将 npm 全局目录设在 `~/.npm-global`）：
   ```bash
   mkdir -p ~/.npm-global
   npm config set prefix "$HOME/.npm-global"
   npm install -g @anthropic-ai/claude-code
   ```

2. **安装 Linux 版 Google Chrome**（用于沙箱内无头浏览器一致性校验）：
   ```bash
   curl -fsSL https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -o /tmp/chrome.deb
   sudo apt-get update && sudo apt-get install -y /tmp/chrome.deb
   rm -f /tmp/chrome.deb
   ```

### 第二步：克隆并运行一键安装脚本

```bash
git clone https://github.com/Logic-Abraxas/claude-guard.git
cd claude-guard
sudo ./install.sh --install-deps
```

> **常用可选参数**：
> * `--user <username>`：显式指定目标 WSL 用户名（默认自动取 `$SUDO_USER`）
> * `--claude-bin <path>`：显式指定真实 Claude 二进制路径（默认自动探测 `~/.npm-global/bin/claude` 等）
> * `--enable-peer-cli` / `--disable-peer-cli`：开启或关闭沙箱内 Claude 调用宿主机 `codex` / `agy` CLI 的多 AI 协作桥接（也支持会话级环境变量 `CLAUDE_GUARD_ENABLE_PEER_CLI=1|0` 覆盖）
> * `--skip-wsl-conf`：不自动修改 `/etc/wsl.conf`

### 第三步：确保 `~/.local/bin` 位于 `PATH` 最前面

在 `~/.bashrc`（或 `~/.zshrc`）末尾添加并重新加载：

```bash
export PATH="$HOME/.local/bin:$PATH"
```

> 若此前未启用过 systemd 或 `/etc/wsl.conf` 刚刚被修改，请先在 **Windows PowerShell** 中执行：
> ```powershell
> wsl --shutdown
> ```
> 再重新打开 WSL Ubuntu，然后确认服务已启动：
> ```bash
> sudo systemctl status claude-doh.service claude-dns-guard.service --no-pager
> ```

### 第四步：运行 13 项合规自检

请先确保你的代理已开启且出口为**美国节点**，然后执行：

```bash
which claude
# 应输出：/home/<你的用户名>/.local/bin/claude

claude --version
claude --session-check
```

看到类似以下输出即表示安装成功并全部通过：

```text
API 域名 <你的美国出口IP> (US，语言按地区推定)  America/New_York / en-US
系统  America/New_York / en-US  [匹配]
浏览器  America/New_York / en-US  [匹配]
允许放行 13/13
代理策略: v2rayN (10808) · TUN=已连接(singbox_tun) · 路由=V3-全局(Global)
出口归属: <你的美国出口IP> (US · ... · ...)
DNS 出口: <Cloudflare US 递归 DNS IP> (US · ... · Cloudflare, Inc.)
UDP/WebRTC: 公网 UDP(NTP/STUN) 已阻断 · WebRTC ICE srflx=0, 非回环=0, 候选=0
浏览器/时钟: 定位=denied · CJK字体=0 · languages=en-US
   1. 环境外出站: [PASS]
  ...
  13. v2rayN TUN与全局: [PASS]
```

---

## AI Agent 辅助安装提示词

如果你希望让终端里的 AI Agent（如 Codex CLI、Claude Code、Antigravity CLI、Cursor Agent 等）帮你自动完成环境检查、安装、配置与 13 项校验，直接复制下方整段提示词发给它即可：

````markdown
请帮我在当前环境（WSL2 Ubuntu 或 Windows 10/11 原生）中部署并验证开源项目 `https://github.com/Logic-Abraxas/claude-guard.git`（Claude Code CLI 跨平台守卫、隔离、区域对齐与 13 项合规门禁系统，含 WebRTC 防泄露与 DNS 出口归属地检测）。请先判断当前操作系统，再严格按对应平台步骤执行，遇到需要 `sudo` / 管理员权限或重启 WSL 时明确告知我：

- **若为 Windows 10/11 原生 PowerShell**：请完整阅读仓库中的 `windows/README.md`，确认官方原生 `claude.exe`、Python 3.9+、Chrome/Edge 与美国节点代理已就绪后，提示我以管理员身份运行 `windows/install.ps1`，并执行 `claude --session-check`、`claude-guard doctor` 与 `windows/verify-firewall.ps1` 完成全部验收。

- **若为 WSL2 Ubuntu**：请按以下步骤执行：

1. **环境预检（先查再装）**
   - 确认当前处于 WSL2 Ubuntu，并检查 `systemd` 是否为 PID 1（`[ -d /run/systemd/system ]`）以及 `/etc/wsl.conf` 中是否包含 `[boot] systemd=true` 和 `[time] useWindowsTimezone=false`。
   - 检查本机代理是否可达（`127.0.0.1:10808` v2rayN TUN+全局，或 Windows 系统代理 / Stashbox），并通过代理探测当前出口 IP 与国家码，确认出口为美国（`US`）；若不是 `US` 或代理未连通，先暂停并提醒我切换代理。
   - 检查真实 Claude Code CLI 是否已安装（不要把 `~/.local/bin/claude` 软链误判为真实二进制）；若尚未安装，按官方方式通过 `npm`（配置 `prefix=~/.npm-global`）安装最新版 `@anthropic-ai/claude-code`。
   - 检查 `/opt/google/chrome/chrome` 是否存在；若不存在，通过代理下载官方 `google-chrome-stable_current_amd64.deb` 并安装。

2. **拉取仓库并执行安装**
   - 将 `https://github.com/Logic-Abraxas/claude-guard.git` 克隆到本地合适目录（如 `~/claude-guard`；若已存在则 `git pull` 更新）。
   - 执行 `sudo ./install.sh --install-deps`（若真实 Claude 路径非默认位置，显式传 `--claude-bin <路径>`）。
   - 严禁清空我原有的 `iptables` / `ip6tables` 规则，严禁覆盖我的其他 WSL 配置或 Codex CLI 配置。

3. **配置 PATH 并确认服务运行**
   - 检查 `~/.bashrc`（如使用 zsh 则一并检查 `~/.zshrc`），确保 `$HOME/.local/bin` 排在 `~/.npm-global/bin` 之前，使 `which claude` 指向 `~/.local/bin/claude`（软链到 `/usr/local/lib/claude-dns-guard/entry`）。
   - 确认 `claude-doh.service` 与 `claude-dns-guard.service` 均为 `active` 且已 `enabled`；如果刚修改了 `/etc/wsl.conf` 导致需要 `wsl --shutdown`，请提醒我重启 WSL 后再继续验收。

4. **全量验收与汇报**
   - 依次执行并贴出关键输出：
     - `which claude && readlink -f "$(which claude)"`
     - `claude --version`
     - `claude --session-check`
     - `readlink -f /etc/localtime && cat /etc/default/locale`
   - 确认系统时区/语言、无头浏览器时区/语言与当前美国出口 IP 三端完全一致，WebRTC ICE 零泄露，DNS 递归出口归属为 `US`，且最终输出 **`允许放行 13/13`**。若有任何一项未通过，请结合失败原因帮我逐项定位并修复，直到达到 `13/13`。
````

---

## 安全快捷升级 Claude Code CLI

守卫默认在沙箱内设置 `DISABLE_AUTOUPDATER=1`（避免沙箱反复后台下载 500MB+ 无法被执行的原生副本），并接管了 `claude update` 命令，让你**一条命令、免 `sudo`、全链路走代理**安全升级到最新版本：

```bash
claude update
```

实测效果：

![claude update 守卫代理安全升级](assets/demo-claude-update.png)

### 升级过程做了什么？
1. **升级前先校验代理策略（Fail-Closed）**：先确认 `v2rayN` 端口、TUN 与全局路由全部正常，不满足则直接阻断升级，绝不裸连。
2. **经守卫代理自动安装最新版**：在 `claudedns.slice` 保护下自动执行 `npm install -g @anthropic-ai/claude-code@latest`。
3. **免 `sudo` 自动重新锁定入口**：`npm` 升级后会重置 `~/.npm-global/bin/claude` 软链，守卫会在升级结束瞬间自动把它重新锁回 `/usr/local/lib/claude-dns-guard/entry`（因该软链归当前用户所有，无需再次运行 `sudo ./install.sh`）。
4. **手动 `npm` 升级也具备自愈能力**：即使你手动执行了 `npm install -g @anthropic-ai/claude-code`，下一次任意运行 `claude`（哪怕 `claude --version`）时，`outer.py` 也会自动免 `sudo` 重新锁定 `~/.npm-global/bin/claude`。

> 升级完成后重开一个 `claude` 会话即可使用新版本（可顺手运行 `claude --version` 确认）。

---

## 常见问题与排障

* **Q1：运行 `claude` 提示 `Claude DNS guard is unavailable; launch blocked.`**
  * 说明 `claude-dns-guard.service` 未启动，或 `wsl --shutdown` 后未自动拉起。执行：
    ```bash
    sudo systemctl restart claude-doh.service claude-dns-guard.service
    ```
* **Q2：第 10 项提示 `宿主、终端、浏览器未证实同一美国出口`**
  * 本守卫第 10 项默认要求出口国家码为 `US`（位于 `guard/project/measure.py`），且宿主、终端与无头浏览器出口 IP 必须一致。请检查代理是否开启全局/规则分流导致 `cloudflare.com` 与 API 走了不同节点，或当前节点非美国地区。
* **Q3：切换了不同时区的美国节点（如 Denver → New York）后，第 5 项提示浏览器不匹配**
  * 系统时区会自动更新，但某旧项目若曾在 `~/.local/state/claude-session-regions/<hash>/preferences.json` 固化过旧的 `browser` 时区，可在交互式启动菜单中选择“将本项目的浏览器时区与语言对齐”，或删除对应 `preferences.json` 后重新启动 `claude`。
* **Q4：我的本地代理端口不是 `10808` 或 `6960`**
  * 只要你在 Windows 系统中开启了系统代理，`routing.py` 会通过注册表自动发现该本地回环端口；也可按需修改 `/usr/local/lib/claude-dns-guard/project/routing.py` 与 `/usr/local/lib/claude-dns-guard/resolver.py` 中的默认端口列表。
* **Q5：`v2rayN` 界面明明开启了 TUN 模式，但第 13 项仍报 `Windows TUN 网卡(singbox_tun)未连接`**
  * 这通常说明 `sing-box` 在创建 TUN 网卡时崩溃退出了（v2rayN 界面上的 TUN 开关不会自动弹回，可在 `netsh interface show interface` 中确认是否存在 `singbox_tun`）。
  * **最常见根因（IP 冲突）**：旧版 `v2rayN`（如 `7.10.x`）将 TUN IPv4 固定为 `172.18.0.1/30`，而 Windows Hyper-V 的 `vEthernet (Default Switch)` 每次开机都会在 `172.16.0.0/12` 中随机抽签分配网段；一旦抽中 `172.18.0.1/20`，`sing-box` 就会因地址冲突（`The object already exists`）静默退出。
  * **永久解法（推荐）**：升级至 **`v2rayN >= 7.24`**（已支持自定义 TUN IPv4 地址），在 **设置 → 参数设置 → TUN 模式设置** 中将 **IPv4 地址** 改为 `10.1.0.1/30`（或 `192.168.100.1/30`，彻底避开 `172.16–31.x.x`），并保持 `EnableLegacyProtect` 开启（使 TUN 网卡名维持为 `singbox_tun`）。本守卫的 `routing.py` 已同时兼容旧版 `RoutingIndexId` 与 `v2rayN 7.25+` 的 `RoutingItem.IsActive` 路由存储格式。
  * **临时解法**：若暂不升级，可在 Windows 管理员 PowerShell 中重启 HNS（`net stop hns && net start hns`）让 `Default Switch` 重新随机分配网段，确认其不再占用 `172.18.x.x` 后重新开关一次 v2rayN TUN 模式。

---

## 卸载方式

**WSL2 / Ubuntu**：

```bash
cd claude-guard
sudo ./uninstall.sh
```

卸载脚本会停止并禁用 `claude-dns-guard.service` 与 `claude-doh.service`，仅精准移除带有 `claude-dns-guard` 注释的防火墙规则（不影响其他规则），并清理 `/usr/local/lib/claude-dns-guard`、systemd unit、sudoers 白名单、`profile.d` 脚本与 `~/.local/bin/claude` 软链。

**Windows 10 / 11 原生**：在管理员 PowerShell 中运行 `.\windows\uninstall.ps1`（详见 [`windows/README.md`](windows/README.md)）。
