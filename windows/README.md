# Claude Guard — Windows 原生版

> 返回项目总览：[../README.md](../README.md) | [English Overview](../README.en.md) | [安全模型 (SECURITY.md)](../SECURITY.md)

面向 **Windows 10 / 11 原生环境** 的 **Claude Code CLI 全链路网络隔离、防火墙内核锁死、区域对齐与 13 项实时合规门禁系统**（Fail-Closed 设计：与 WSL2/Ubuntu 侧共用同一套 13 项合规模型，任意核心条件不满足即直接阻断启动、阻断发消息与阻断模型 API 出站，杜绝裸连与泄漏）。

---

## 核心防护架构（Windows 原生内核级 Fail-Closed）

1. **Windows Defender Firewall (WFP) 进程级出站封锁**
   * 安装器在独立分组 `Claude Windows Guard` 下为真实 `claude.exe`（及实测探针 `guard-probe.exe`）写入精准出站阻断规则（永不清空或修改你的其他防火墙规则）：
     * **IPv4 非回环全阻断**（`0.0.0.0-127.0.0.0`、`127.0.0.2-255.255.255.255`，`Protocol=Any`）：从 Windows 内核 WFP 层面封死直连 HTTPS、明文 DNS（`53`）、DoT（`853`）、公网 UDP（NTP `123` / STUN `3478` / `19302` / QUIC）、内网 RFC1918 与云元数据（`169.254.169.254`）；
     * **IPv6 全阻断**（`::/1` + `8000::/1`，`Protocol=Any`）：彻底封死 100% IPv6 TCP/UDP/DNS 流量；
     * **回环纵深防御规则**：写入 `127.0.0.1` 常见代理/DNS 端口阻断规则（注：Windows Defender Firewall 的 `mpssvc` 服务按系统设计豁免回环接口，实际由启动器强制注入 `HTTP_PROXY=127.0.0.1:18960` + 官方托管 `UserPromptSubmit` 硬门禁 + 外部全阻断形成闭环）；
     * 即使有人直接双击或按绝对路径运行裸 `claude.exe`，也会被 Windows 内核直接阻断所有外部 TCP/UDP/IPv6/DNS 出站连接，同时触发 `managed-settings.json` 硬门禁拦截消息发送。
2. **三层硬门禁（启动前阻断 + 发消息阻断 + 代理热路径阻断）**
   * **启动前硬闸门**：将 `C:\ProgramData\ClaudeWindowsGuard\bin`（原生编译的 `claude.exe` / `claude-guard.exe` shim，NTFS ACL 仅管理员可写）置于用户 `PATH` 最前。每次启动先核验 `BFE`/`mpssvc` 防火墙服务与规则绑定，再跑完 13 项全检，任意异常直接拒绝拉起 `claude.exe`。
   * **官方企业托管策略（不可绕过）**：安装至官方 Windows 托管路径 `C:\Program Files\ClaudeCode\managed-settings.json`（管理员只读 ACL）：
     * `statusLine` 每 30 秒通过原生 `<15ms` 的 `gate-client.exe status` 刷新底部状态栏（`允许放行 13/13 | v2rayN TUN·全局 | US <IP> | DNS:US | WebRTC:0/0 | UDP:封锁`）；
     * `UserPromptSubmit` Hook（`onFailure: "block"`）每次发送消息前强制调用 `gate-client.exe submit`，守卫后台异常或任意合规项失效立即阻断发送；
     * 入口强制禁止 `--bare` 绕过安全钩子，并默认校验仅允许官方 Anthropic API（阻断非官方中转 `ANTHROPIC_BASE_URL`）。
   * **本地授权 HTTPS 代理网关 + 加密 DoH 解析器**：
     * 单例后台守护服务（支持多终端并行开多个 `claude` 会话）监听 `127.0.0.1:18960`（HTTPS `CONNECT` 代理）、`127.0.0.1:18053`（本地加密 DoH 解析器，避开 `sing-box StrictRoute` 与系统 `Dnscache` 的 53 端口冲突，经 `cloudflare-dns.com` 解析）与 `127.0.0.1:18411`（13 项门禁 RPC）；
     * 仅允许 `CONNECT <公网域名>:443`，拒绝纯 IP、非 443 端口、`.localhost`/`.local`/`.internal`、本机网段与 `169.254.169.254`；每次外部出站执行 `<1ms` 热路径 `authorize()`，异常立即返回 `403 Guard blocked`，上游故障绝不回退直连（`outage_check()` 实测验证）。
   * **强制信任边界与配置分级**：
     * 原生 `claude.exe` shim 与 `gate-client.exe` 均仅从自身所在的管理员受控目录（`C:\ProgramData\ClaudeWindowsGuard`）定位运行脚本和 `install-meta.json`，忽略不可信的 `CLAUDE_GUARD_HOME` / `CLAUDE_GUARD_GATE_PORT` 等环境变量，防止环境变量劫持或伪造门禁端口；
     * `[security]` 策略（防火墙强制、禁用 `--bare`、强制官方 API）与本地守护端口仅允许由管理员受控的 `C:\ProgramData\ClaudeWindowsGuard\config.toml` 控制，用户可写的 `%LOCALAPPDATA%\ClaudeWindowsGuard\config.toml` 无法削弱安全策略或劫持端口；
     * 每次 `claude` 启动及 `claude update` 后自动免管理员重新锁定 `HKCU:\Environment\Path` 首位，防止官方安装器覆盖入口优先级。
3. **零配置多代理自动识别（v2rayN / Clash Verge / Mihomo / FlClash / Hiddify / NekoBox / Sing-box / Stashbox）**
   * 默认 `proxy.mode = "auto"`：若本机安装了 `v2rayN`，自动严格校验 `v2rayN`（本地端口 + `TunModeItem.EnableTun=true` + Windows `singbox_tun` 已连接 + `guiNDB.db` 当前路由为 `全局/Global`，兼容 `v2rayN 7.25+` 的 `IsActive` 存储格式）；若未安装 `v2rayN`，自动读取 Windows 系统代理及 **Clash Verge Rev / Mihomo Party / Clash Nyanpasu / FlClash / Hiddify / NekoBox** 配置文件与常见回环端口，**无需手动查看和填写代理端口**；
   * 若本机同时装了 `v2rayN` 但想改用其他代理，可运行 `claude-guard config set proxy.mode any`；
   * 若遇 v2rayN TUN 开关开启但 `singbox_tun` 未连接，建议升级至 `v2rayN >= 7.24` 并将 TUN IPv4 改为 `10.1.0.1/30`，以永久避开 Windows Hyper-V `Default Switch` 随机占用 `172.18.0.1/20` 的冲突。
4. **Windows 系统时区/语言/浏览器一键回车对齐、WebRTC 防泄露与 DNS 出口归属核验**
   * 启动时检测到 **Windows 系统时区、Windows 用户区域语言（`LocaleName`）或受控浏览器时区/语言** 与出口 IP 不一致，会给出明确对比提示——**直接按 Enter 即可一键自动同步**（`tzutil /s` 若非管理员自动弹 UAC 授权、`Set-Culture` 免管理员且不删除中文输入法、同步更新受控浏览器区域状态，且后台服务直读注册表即时生效）；
   * 通过无头 Chrome/Edge（`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`、`--enforce-webrtc-ip-permission-check`、`--proxy-server=http://127.0.0.1:18960`）实测 JS 时区、`navigator.language`/`languages`、定位权限 `denied`、WebRTC ICE `srflx=0` & `non_loopback=0` 以及宿主/终端/浏览器三端出口 IP 一致性；
   * 通过 `127.0.0.1:18053` 查询 `o-o.myaddr.l.google.com` / `whoami.ds.akahelp.net` TXT 记录，核验上游递归 DNS 出口与代理出口归属地均匹配目标国家；
   * **防雪崩与零孤儿进程加固（`v1.1.2+`）**：连续检测失败自动执行指数退避（`15s → 30s → 60s → 120s → 240s → 300s`，全通过即时清零，显式 `check`/`submit` 仍实时执行，退避期持续 Fail-Closed 拦截）；`browser.py` 与 `gate.py` 统一通过 Windows `Job Object`（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`）与 `taskkill /PID /T /F` 清理整棵进程树，并限制无头浏览器总时间预算为 `25s`（严格小于外层 `35s`）、遇超时立即熔断不重试，彻底杜绝孤儿 Chrome 与 `%TEMP%\claude-guard-chrome-*` 临时目录残留。
5. **零额外能力阉割（原生跨会话与多 AI CLI 协同）**
   * Windows Defender Firewall 规则仅精确绑定真实 `claude.exe` 与 `guard-probe.exe`，不做文件系统/PID 隔离；
   * `claude` 原生共用 `%USERPROFILE%\.claude` 与本地进程空间（可直接 `/resume`、`/agents` 查看/协作其他 Windows 会话），并可直接调用本机已安装的 `codex`、`agy`、`git`、`wsl` 等 CLI 工具（无需 WSL 版的 `peer-cli` 桥接）。

---

## 前置条件

1. **Windows 10 (1809+) / Windows 11**（内置 `.NET Framework 4.x csc.exe`）
2. **官方原生 Claude Code CLI**（在 PowerShell 中按官方文档安装）：
   ```powershell
   irm https://claude.ai/install.ps1 | iex
   ```
3. **Python 3.9+**（仅使用 Python 标准库，零第三方 `pip` 依赖）
4. **Google Chrome**（或系统自带 Microsoft Edge，用于浏览器时区/语言/WebRTC/出口一致性校验）
5. **v2rayN（开启 TUN 模式与全局路由，美国出口节点）**（或通过 `config.toml` 配置其他代理）

---

## 安装与验收

### 方式 1（推荐）：一键远程引导安装（含 SHA-256 校验）

在 **管理员 PowerShell** 中直接运行：

```powershell
irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 | iex
```

脚本完全兼容 **Windows PowerShell 5.1 与 PowerShell 7**，会自动从 [GitHub Releases](https://github.com/Logic-Abraxas/claude-guard/releases) 下载最新 `claude-guard-windows-v*.zip`，核验 `SHA256SUMS.txt` 并调用内置 `install.ps1`（如需指定版本，可先执行 `$env:CLAUDE_GUARD_VERSION = "1.1.5"` 再运行一键命令）。

> 也支持直接下载 Release 中的 `claude-guard-windows-v*.zip` 离线解压安装，或使用 Scoop 清单 [`packaging/scoop/claude-guard.json`](../packaging/scoop/claude-guard.json)。

### 方式 2：从源码克隆运行安装脚本

在 **管理员 PowerShell** 中执行：

```powershell
git clone https://github.com/Logic-Abraxas/claude-guard.git
cd claude-guard\windows
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

> 常用可选参数：
> * `-ClaudeBin <path>`：显式指定真实 `claude.exe` 路径（默认自动探测 `%USERPROFILE%\.local\bin\claude.exe`）
> * `-PythonExe <path>`：显式指定 Python 路径
> * `-UpstreamPort <port>`：上游代理端口（默认 `10808`）
> * `-SkipTask`：不注册开机登录自启计划任务（守卫后台仍会在首次运行 `claude` 时按需拉起）

### 2. 打开新**普通（非管理员）**终端执行 13 项实机验收

```powershell
where.exe claude
# 第一行应为：C:\ProgramData\ClaudeWindowsGuard\bin\claude.exe

claude --version
claude --session-check
claude-guard doctor
```

### 3. 运行全量防火墙与断线保护实机测试（普通 PowerShell）

```powershell
powershell -ExecutionPolicy Bypass -File .\verify-firewall.ps1
```

---

## 常用运维命令（`claude-guard`）

```powershell
claude-guard version                           # 查看守卫版本与平台
claude-guard status [--json]                   # 查看 13/13 状态摘要（支持 JSON）
claude-guard check [--json]                    # 运行完整 13 项合规检测并打印详细报告
claude-guard doctor                            # 诊断真实 claude.exe、防火墙规则、managed-settings 与 v2rayN
claude-guard config show [--json]              # 查看系统+用户合并后的生效配置
claude-guard config path                       # 查看系统级与用户级 config.toml 路径
claude-guard config get <section.key>          # 读取单个生效配置项
claude-guard config set [--system] <k> <v>     # 修改用户偏好（安全项/端口须管理员加 --system）
claude-guard firewall status                   # 查看防火墙服务、配置文件与规则绑定
claude-guard daemon start|stop|status
claude-guard sync-region                       # 一键同步 Windows 系统时区、区域语言与浏览器区域至当前出口 IP
claude-guard sync-tz                           # 同 sync-region（兼容别名）
claude-guard browser [url] [--blank] [--cjk]   # 启动隔离浏览器访问 claude.ai / OAuth（优先 WSLg 0 中文字体隔离）
claude update                                  # 校验代理与出口后安全升级官方 Claude Code CLI
```

### 切换多代理（Clash Verge / Mihomo / FlClash / Hiddify / Sing-box）说明

若本机未安装 v2rayN，默认 `proxy.mode = "auto"` 已会自动读取 Windows 系统代理及常见代理软件配置端口，**无需额外配置**。若同时装了 v2rayN 但想强制改用其他代理：

```powershell
claude-guard config set proxy.mode any
```

其余 12 项 WFP 防火墙、DoH、WebRTC 与 SSRF 防护保持强制开启。

---

## 卸载方式

在 **管理员 PowerShell** 中执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

卸载脚本仅精准移除 `Claude Windows Guard` 防火墙规则组、计划任务、PATH 前置项、托管策略与 `C:\ProgramData\ClaudeWindowsGuard`，不影响你的其他防火墙规则、官方 `claude.exe` 或 `%USERPROFILE%\.claude` 数据。
