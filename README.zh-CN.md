<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="Ephem Logo" />
</p>

<h1 align="center">Ephem</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.ar.md">العربية</a> ·
  <strong>简体中文</strong> ·
  <a href="README.zh-TW.md">繁體中文</a>
</p>

<p align="center">
  <strong>Windows AI 智能体监控器、安全审计工具与紧急熔断开关。</strong><br />
  实时看清 AI 编程智能体（Claude Code、Codex、Aider、Antigravity 及自定义 Python/Node 智能体）在电脑上的真实行为——进程树、文件读写删除、网络连接——并一键冻结、终止或断网隔离。
</p>

<p align="center">
  <a href="https://github.com/ZainYoussef/Ephem/releases/latest"><img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?logo=windows" alt="Platform" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/built%20with-Rust-orange?logo=rust" alt="Rust" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License" /></a>
</p>

<p align="center">
  <strong><a href="https://github.com/ZainYoussef/Ephem/releases/latest">⬇ 下载最新版本 (<code>ephem.exe</code>)</a></strong> · 无需安装 · 以管理员身份运行 · <code>v0.1.1</code>
</p>

> **说明：** Ephem 是基于 ETW 与动态 WFP 的用户态监控与响应工具，并非内核微过滤驱动、杀毒软件/EDR 或 TLS 解密代理。它在 Windows 发出事件后进行观测，并帮助你快速阻止后续风险操作。

<p align="center">
  <img src="assets/demo.gif" width="900" alt="Ephem Timeline Viewer Demo" /><br />
  <sub>模拟界面演示：<code>self_test_agent.py</code> &rarr; <code>.env</code> 告警 &rarr; <code>Ctrl+Alt+Shift+K</code> 冻结 &rarr; 动态 WFP 断网与恢复</sub>
</p>

---

## 为什么选择 Ephem？

AI 编程智能体会自动启动 Shell、安装包、修改配置并请求外部 API。Ephem 静默驻留在 Windows 系统托盘中，仅占用约 **~22–32 MB RAM**，为你提供：

- **完整进程树追踪：** 通过 `Kernel-Process`、`Kernel-File`、`Kernel-Network` 与 `DNS-Client` ETW 提供程序追踪已配置智能体及其所有子进程——即使父进程提前退出也能保持关联。
- **清晰时间线与实时规则：** 实时查看文件访问、子命令、出站连接与告警。可直接在 **Rules & Network Cuts** 选项卡中编辑匹配器和规则，即时热重载无需重启。
- **一键隔离与紧急熔断：** 支持**冻结 (Freeze)**、**恢复 (Resume)** 或**终止 (Kill)** 整个智能体进程树（全局快捷键 `Ctrl+Alt+Shift+K`），或通过**崩溃安全的动态 Windows 筛选平台 (WFP)** 切断出站网络（Ephem 退出或崩溃后由 Windows 自动移除）。
- **零空闲 GPU 占用：** 时间线界面作为独立的按需 `--viewer` 进程运行——关闭窗口即可立即释放约 **~88–122 MB** 图形与界面内存，后台守护进程继续监控。
- **本地 JSONL 审计日志：** 支持按需导出或持续轮转记录，并对进程启动命令行中可识别的敏感值执行基于模式的脱敏。

## 架构

```mermaid
flowchart LR
    ETW["Windows ETW<br/>(Process / File / Net / DNS)"] --> PF["Lock-free PidFilter"]
    PF --> TDH["TDH Decoder"]
    TDH --> R["Router & Rules Engine<br/>(ArcSwap hot reload)"]
    R --> S["Bounded Ring Store<br/>+ JSONL Exporter"]
    R --> CTRL["Process Control<br/>& Dynamic WFP"]
    S <-->|"Hardened Named Pipe<br/>(ACL + client PID check)"| UI["On-demand --viewer<br/>(egui, exits on close)"]
```

- **加固进程间通信 (IPC)：** 单实例重叠命名管道 (`\\.\pipe\Ephem.IPC.v1`) 仅允许 `SYSTEM` 与 `Administrators` 访问，并校验客户端 PID 是否与守护进程拉起的查看器一致。
- **安全护栏：** 在追踪阶段与实际操作句柄上双重保护关键系统进程及 `ephem.exe` 自身。恢复操作仅作用于 Ephem 自己成功冻结过的精确 `ProcessKey`。

---

## 快速开始

1. **下载：** 从**[最新发布页面](https://github.com/ZainYoussef/Ephem/releases/latest)**获取 `ephem.exe`（以及可选的 `rules.toml`）。无需安装。
2. **启动：** 运行 `ephem.exe` 并同意 UAC 提权提示（实时 ETW 与 WFP 需要管理员权限）。
   - 默认启动会直接打开 **Timeline** 查看器。
   - 若要静默驻留托盘，请使用 `.\ephem.exe --tray`（别名：`--minimized`）。
3. **配置查找顺序：** `--rules <PATH>` → `ephem.exe` 同目录的 `rules.toml` → `.\rules.toml` → 内置默认规则。

### 系统托盘

| 徽标 | 含义 |
|---|---|
| 🟢 绿色对勾 | 正在监控（空闲） |
| 🟡 琥珀色圆点 | 正在监控（存在活跃智能体会话） |
| 🔴 红色 `!` | 存在已冻结会话（`右键恢复`）或动态 WFP 断网已生效 |
| ⚪ 灰色暂停 | 已暂停监控 |

- **左键单击** 打开或前置 **Timeline** 查看器。
- **右键单击** 可快速操作：**恢复所有已冻结会话 (Resume All Frozen (N))**（存在冻结会话时显示）、**全部冻结 (Freeze All)**、**全部终止 (Kill All)**、**恢复所有网络 (Restore All Networks)**、**暂停/恢复 (Pause / Resume)**、**合成输入钩子 (Synthetic Input Hook (Opt-In))**、**重载规则 (Reload rules)**、**导出 JSONL (Export JSONL)**、**运行安全自检 (Run Safe Self-Test)** 以及**退出 (Exit Ephem)**。
- 当仍有智能体处于冻结状态时退出，Ephem 会提示：**Yes**（先全部恢复再退出）、**No**（保持冻结直接退出——重启后的 Ephem 不会记住此前冻结的 PID）或 **Cancel**。

---

## 内置匹配器与默认规则

[rules.toml](rules.toml) 中的预设匹配器：

| 匹配器 | 可执行文件 | `cmdline_contains` |
|---|---|---|
| **Claude Code** | `claude.exe`, `node.exe` | `claude`, `@anthropic-ai/claude-code` |
| **OpenAI Skydive / Codex** | `codex.exe`, `chatgpt.exe`, `node.exe` | `codex`, `skydive` |
| **Python Coding Agent** | `python.exe`, `python3.exe` | `aider`, `langchain`, `autogpt`, `crewai`, `self_test_agent.py` |
| **Antigravity** | `agy.exe`, `Antigravity IDE.exe` | *(排除 crashpad、utility、gpu-process、renderer)* |

默认规则涵盖敏感文件读写删除（`.env`、`.ssh`、`*.pem`、凭据 JSON、`.aws/credentials`、`.npmrc`、`.pypirc`、Startup 目录、`.git/config`）、可疑下载器（`curl`、`certutil`、`bitsadmin`、PowerShell、`mshta`）、持久化命令（`schtasks`、`reg`、`sc`）、异常出站端口（`4444`、`5555`、`6667`、`9001`）以及拆分的关机检测规则（`system-shutdown-cli`、`powershell-shutdown-command`）。

所有随附默认规则均为非破坏性的 **`alert`** 或 **`log`**。自动 **`suspend_tree`**、**`kill_tree`** 和 **`cut_network_and_alert`** 需用户主动开启。

> **规则编辑提示：** 点击界面中的**保存并应用 (Save & Apply)** 会校验配置、在首次覆盖前生成一次性 `.bak` 备份、原子写入文件并热重载路由器。重写时会丢弃行内 TOML `#` 注释（保留在 `.bak` 备份中）。

---

## 配置与审计导出

[rules.toml](rules.toml) 中的主要 `[general]` 选项：

| 选项 | 默认值 | 用途 |
|---|---|---|
| `max_events` / `max_memory_mb` | `50000` / `64` | 内存事件环形缓冲区上限 |
| `panic_hotkey` / `panic_action` | `"Ctrl+Alt+Shift+K"` / `"freeze_all"` | 全局紧急快捷键（`freeze_all` 或 `kill_all`；保存即热重载） |
| `export_dir` / `auto_export_jsonl` | `"./logs"` / `false` | 将 `ephem-audit.jsonl` 写入 `export_dir`（`./logs/ephem-audit.jsonl`） |
| `export_max_mb` / `export_keep_files` | `50` / `5` | 按大小轮转日志文件 |
| `redact_sensitive_values` | `true` | 对启动命令行中的已识别秘密进行脱敏 |
| `enable_mouse_hook` | `false` | 可选全局 `WH_MOUSE_LL` 合成鼠标输入检测钩子 |
| `track_file_info_ops` | `false` | 包含高噪声的 `file_query_info` / `file_set_info` 事件 |
| `parent_exit_grace_ms` | `5000` | 父进程退出后子进程继承关联的宽限窗口 |

持续导出在触发 `Critical` 告警时会立即刷新并同步到磁盘。脱敏基于模式匹配（Bearer 令牌、常见 `--api-key`/`--token`/`--secret`/`--password` 参数及 `KEY`/`TOKEN`/`SECRET`/`PASSWORD=...`），且仅作用于进程启动命令行——分享日志前请人工核查。

---

## 安全自检与命令行

Ephem **内置 Rust 安全自检**（仅离线 `127.0.0.1` 回环 + 临时 `%TEMP%` 沙箱）。可在界面/托盘中点击 **Run Safe Self-Test**，或在终端直接运行*（带清单的发布版会触发 UAC）*：

```powershell
.\ephem.exe --self-test
```

> **提示：** 默认 `Ephem Self-Test` 匹配器检查 `exe = ["ephem.exe"]` 与 `cmdline_contains = ["--self-test"]`。若重命名可执行文件，请同步修改 `rules.toml`。由于 Ephem 拒绝冻结、终止或阻断自身路径，内置自检用于验证**遥测与告警**。

| 参数 | 用途 |
|---|---|
| `--tray` / `--minimized` | 仅在系统托盘静默启动 |
| `--open` | 启动时打开 Timeline（默认） |
| `--rules <PATH>` | 指定自定义 `rules.toml` |
| `--export <PATH>` | 持续记录 JSONL 到指定路径 |
| `--cli` / `--hide-unresolved` | 终端无界面追踪（需 `--features console` 构建） |
| `--enable-mouse-hook` | 本次运行启用合成鼠标输入检测 |
| `--validate-rules`, `--dump-schema`, `--replay <PATH>`, `--help`, `--version` | 工具命令*（使用 `--features no-manifest` 构建可免提权运行）* |

---

## 实测性能

以下数据在 Windows 10/11 发布版监控活跃 Antigravity 会话期间测得（仅供参考，不构成保证）：

| 指标 | 观测值 |
|---|---|
| Release 可执行文件体积 | ~9.2 MB |
| 托盘守护进程内存 | ~22–32 MB |
| 按需 Timeline 查看器内存 | ~88–122 MB *（随显卡驱动有所波动）* |
| ETW `EventsLost` / `RealTimeBuffersLost` | `0` / `0` |
| 通道丢弃 / 解码错误 | `0` / `0` |

---

## 安全与局限性

- **用户态事后观测：** ETW 在 Windows 派发操作后触发；Ephem 负责检测与响应，无法在读取发生前同步拦截。
- **不检查文件内容或解密 TLS：** 仅记录文件路径与网络元数据，不读取文件内容或 HTTPS 载荷。
- **WFP 断网为可执行文件级：** 阻断 `node.exe` 或 `python.exe` 会影响所有使用该路径的进程。活跃套接字重置辅助仅针对已跟踪 PID 的 **IPv4 TCP** 连接（不含 IPv6/UDP）。
- **DNS 关联与进程覆盖为尽力而为：** DNS 基于短时缓存；受保护进程、丢事件或极短生命周期竞态可能造成缺口。
- **暂停 vs 退出：** 暂停仅抑制事件发布和规则评估，仍保持追踪与缓存更新。彻底停止 ETW 会话请使用 **Exit Ephem**。
- **未签名二进制：** 当前发布版尚未进行代码签名，可能会触发 Windows SmartScreen 提示。

---

## 从源码构建

需要 Windows 10/11、Rust stable（`x86_64-pc-windows-msvc`）以及 Visual Studio Build Tools（C++ 工作负载 + Windows SDK）。

```powershell
# 运行工作区单元测试（免提权）
cargo test --workspace --features agent-ui/no-manifest

# 构建发布版 -> target\release\ephem.exe
cargo build --release

# 校验默认规则
cargo run -p agent-ui --features no-manifest -- --validate-rules --rules rules.toml

# 终端无界面追踪模式
cargo run -p agent-ui --features "console,no-manifest" -- --cli --rules rules.toml
```

### 开发与测试辅助脚本

仓库中保留的 `scripts/self_test_agent.py`（及 `.ps1`）仅供开发者在独立的 `python.exe` 进程上测试 **Freeze / Resume / Kill Tree**、`--spawn-storm` 与 **WFP 断网/恢复**。

## 代码签名策略 (Code Signing Policy)

**状态：** 正在等待 [SignPath Foundation](https://signpath.org/) 审核；当前版本（`v0.1.1`）尚未签名。获批后将由 [SignPath.io](https://signpath.io/) 提供免费代码签名（证书由 [SignPath Foundation](https://signpath.org/) 签发）。

- **构建与发布：** 发布二进制文件由 GitHub Actions（`windows-latest`）基于 `ZainYoussef/Ephem` 的标签提交自动构建。
- **审批：** 唯一维护者（[ZainYoussef](https://github.com/ZainYoussef)，已在 GitHub 与 SignPath 启用 MFA）在打标签前审查更改并手动批准签名请求。
- **隐私：** Ephem 完全在本地运行，不收集或传输任何用户数据或遥测信息。

## 许可证

采用 **MIT OR Apache-2.0** 双重许可。详见 [LICENSE-MIT](LICENSE-MIT) 与 [LICENSE-APACHE](LICENSE-APACHE)。

