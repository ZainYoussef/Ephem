<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="Ephem Logo" />
</p>

<h1 align="center">Ephem</h1>

<p align="center">
  <strong>English</strong> ·
  <a href="README.ar.md">العربية</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.zh-TW.md">繁體中文</a>
</p>

<p align="center">
  <strong>Windows AI Agent Monitor, Auditor &amp; Panic Switch.</strong><br />
  See what AI coding agents (Claude Code, Codex, Aider, Antigravity, custom Python/Node agents) actually do on your machine—process trees, file reads/writes/deletes, network connections—and freeze, kill, or isolate them in one click.
</p>

<p align="center">
  <a href="https://github.com/ZainYoussef/Ephem/releases/latest"><img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?logo=windows" alt="Platform" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/built%20with-Rust-orange?logo=rust" alt="Rust" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License" /></a>
</p>

<p align="center">
  <strong><a href="https://github.com/ZainYoussef/Ephem/releases/latest">⬇ Download Latest Release (<code>ephem.exe</code>)</a></strong> · No installer required · Run as Administrator · <code>v0.1.1</code>
</p>

> **Scope:** Ephem is a user-space monitor and response tool built on ETW and dynamic WFP—not a kernel minifilter, antivirus/EDR, or TLS proxy. It observes events after Windows emits them and lets you stop follow-up damage fast.

<p align="center">
  <img src="assets/demo.gif" width="900" alt="Ephem Timeline Viewer Demo" /><br />
  <sub>Simulated UI walkthrough: <code>self_test_agent.py</code> &rarr; <code>.env</code> alert &rarr; <code>Ctrl+Alt+Shift+K</code> freeze &rarr; dynamic WFP cut &amp; restore</sub>
</p>

---

## Why Ephem?

AI coding agents spawn shells, install packages, edit configs, and hit external APIs autonomously. Ephem sits quietly in your Windows system tray at **~22–32 MB RAM** and gives you:

- **Full process-tree tracking:** Matches configured agents (and their descendants) across `Kernel-Process`, `Kernel-File`, `Kernel-Network`, and `DNS-Client` ETW providers—even when a parent exits early.
- **Plain-English timeline & live rules:** Watch file access, child commands, outbound connections, and rule alerts in real time. Edit matchers and rules inside the **Rules & Network Cuts** tab with instant reload (no restart).
- **One-click containment & panic switch:** **Freeze**, **Resume**, or **Kill** an entire agent tree (`Ctrl+Alt+Shift+K` globally), or cut outbound network access via **crash-safe dynamic Windows Filtering Platform (WFP)** filters (auto-removed when Ephem exits or crashes).
- **Zero idle GPU bloat:** The Timeline viewer runs as a separate on-demand `--viewer` process—closing the window immediately frees **~88–122 MB** of graphics/UI memory while the tray daemon keeps watching.
- **Local JSONL audit logs:** Export on demand or enable continuous rotated recording with pattern-based secret redaction on recognized process-start command lines.

## Architecture

```mermaid
flowchart LR
    ETW["Windows ETW<br/>(Process / File / Net / DNS)"] --> PF["Lock-free PidFilter"]
    PF --> TDH["TDH Decoder"]
    TDH --> R["Router & Rules Engine<br/>(ArcSwap hot reload)"]
    R --> S["Bounded Ring Store<br/>+ JSONL Exporter"]
    R --> CTRL["Process Control<br/>& Dynamic WFP"]
    S <-->|"Hardened Named Pipe<br/>(ACL + client PID check)"| UI["On-demand --viewer<br/>(egui, exits on close)"]
```

- **Hardened IPC:** Single-instance overlapped named pipe (`\\.\pipe\Ephem.IPC.v1`) restricted to `SYSTEM` and `Administrators`, verifying the client PID matches the daemon-spawned viewer.
- **Safety guardrails:** Enforces critical-OS and self-executable denylists both at tracking time and on the verified open handle before suspend/terminate. Resume tracks the exact `ProcessKey`s Ephem itself suspended.

---

## Quick Start

1. **Download:** Grab `ephem.exe` (and optional `rules.toml`) from the **[Latest Release](https://github.com/ZainYoussef/Ephem/releases/latest)**. No installer required.
2. **Launch:** Run `ephem.exe` and accept the UAC prompt (Administrator is required for live ETW and WFP).
   - Default launch opens the **Timeline** viewer immediately.
   - Start hidden in the system tray with `.\ephem.exe --tray` (alias: `--minimized`).
3. **Config lookup order:** `--rules <PATH>` → `rules.toml` beside `ephem.exe` → `.\rules.toml` → embedded defaults.

### System Tray

| Badge | Meaning |
|---|---|
| 🟢 Green check | Monitoring (idle) |
| 🟡 Amber dot | Monitoring (1+ active agent sessions) |
| 🔴 Red `!` | Agent session frozen (`Right-click to resume`) or dynamic WFP network cut active |
| ⚪ Gray pause | Monitoring paused |

- **Left-click** opens or focuses the Timeline viewer.
- **Right-click** gives quick access to **Resume All Frozen (N)** (when frozen), **Freeze All**, **Kill All**, **Restore All Networks**, **Pause / Resume**, **Synthetic Input Hook (Opt-In)**, **Reload rules**, **Export JSONL**, **Safe Self-Test**, and **Exit Ephem**.
- Exiting while an agent is frozen prompts **Yes** (resume all then exit), **No** (exit leaving frozen—restarting Ephem will *not* remember previously frozen PIDs), or **Cancel**.

---

## Built-in Matchers & Default Rules

Starter matchers in [rules.toml](rules.toml):

| Matcher | Executables | `cmdline_contains` |
|---|---|---|
| **Claude Code** | `claude.exe`, `node.exe` | `claude`, `@anthropic-ai/claude-code` |
| **OpenAI Skydive / Codex** | `codex.exe`, `chatgpt.exe`, `node.exe` | `codex`, `skydive` |
| **Python Coding Agent** | `python.exe`, `python3.exe` | `aider`, `langchain`, `autogpt`, `crewai`, `self_test_agent.py` |
| **Antigravity** | `agy.exe`, `Antigravity IDE.exe` | *(excludes crashpad, utility, gpu-process, renderer)* |

Default rules cover sensitive file reads/writes/deletes (`.env`, `.ssh`, `*.pem`, credentials JSON, `.aws/credentials`, `.npmrc`, `.pypirc`, Startup folder, `.git/config`), suspicious downloaders (`curl`, `certutil`, `bitsadmin`, PowerShell, `mshta`), persistence commands (`schtasks`, `reg`, `sc`), unusual outbound ports (`4444`, `5555`, `6667`, `9001`), and split shutdown rules (`system-shutdown-cli`, `powershell-shutdown-command`).

All shipped defaults use non-destructive **`alert`** or **`log`** actions. Auto **`suspend_tree`**, **`kill_tree`**, and **`cut_network_and_alert`** are opt-in.

> **Rules editing note:** Clicking **Save & Apply** in the UI validates, creates a one-time `.bak` backup on first overwrite, writes atomically, and hot-reloads the router. Inline TOML `# comments` are dropped on rewrite (preserved in the `.bak`).

---

## Configuration & Audit Export

Key `[general]` settings in [rules.toml](rules.toml):

| Setting | Default | Purpose |
|---|---|---|
| `max_events` / `max_memory_mb` | `50000` / `64` | Bounded in-memory event store cap |
| `panic_hotkey` / `panic_action` | `"Ctrl+Alt+Shift+K"` / `"freeze_all"` | Global hotkey (`freeze_all` or `kill_all`; hot-reloads on save) |
| `export_dir` / `auto_export_jsonl` | `"./logs"` / `false` | Writes `ephem-audit.jsonl` inside `export_dir` (`./logs/ephem-audit.jsonl`) |
| `export_max_mb` / `export_keep_files` | `50` / `5` | Size-based log rotation |
| `redact_sensitive_values` | `true` | Redacts recognized inline secrets in process-start command lines |
| `enable_mouse_hook` | `false` | Opt-in global `WH_MOUSE_LL` synthetic input hook |
| `track_file_info_ops` | `false` | Include higher-volume `file_query_info` / `file_set_info` events |
| `parent_exit_grace_ms` | `5000` | Grace window for inheriting descendants of exited parents |

Continuous export flushes and syncs on `Critical` alerts. Redaction is pattern-based (Bearer tokens, common `--api-key`/`--token`/`--secret`/`--password` flags, and `KEY`/`TOKEN`/`SECRET`/`PASSWORD=...` tokens) and limited to process-start command lines—review logs before sharing.

---

## Safe Self-Test & CLI

Ephem includes a **built-in Rust self-test** (offline `127.0.0.1` loopback + temporary `%TEMP%` sandbox). Trigger it from **Run Safe Self-Test** in the viewer/tray or directly from a terminal *(manifested release builds prompt UAC)*:

```powershell
.\ephem.exe --self-test
```

> **Note:** The default `Ephem Self-Test` matcher checks `exe = ["ephem.exe"]` with `cmdline_contains = ["--self-test"]`. If you rename `ephem.exe`, update that matcher in `rules.toml`. Because Ephem refuses to freeze, kill, or WFP-block its own executable path, the built-in self-test verifies **telemetry and alerts**.

Common flags:

| Flag | Purpose |
|---|---|
| `--tray` / `--minimized` | Start hidden in the system tray |
| `--open` | Open Timeline at startup (default) |
| `--rules <PATH>` | Use a custom `rules.toml` |
| `--export <PATH>` | Continuous JSONL recording to `<PATH>` |
| `--cli` / `--hide-unresolved` | Headless terminal tracer (build with `--features console`) |
| `--enable-mouse-hook` | Opt in to synthetic mouse-input detection for this run |
| `--validate-rules`, `--dump-schema`, `--replay <PATH>`, `--help`, `--version` | Utility commands *(run unelevated with `--features no-manifest` builds; manifested release builds prompt UAC before `main()` runs)* |

---

## Observed Performance

Measured on Windows 10/11 release builds during active Antigravity sessions (reference observations, not guarantees):

| Metric | Observed |
|---|---|
| Release binary size | ~9.2 MB |
| Headless tray daemon RAM | ~22–32 MB |
| On-demand Timeline viewer RAM | ~88–122 MB *(varies with GPU driver)* |
| ETW `EventsLost` / `RealTimeBuffersLost` | `0` / `0` |
| Channel dropped / decode errors | `0` / `0` |

---

## Security & Limitations

- **Reactive user-space monitoring:** ETW fires after Windows dispatches an operation; Ephem detects and reacts rather than intercepting reads before they occur.
- **No content or TLS inspection:** Records file paths and network metadata only—never file contents or HTTPS payloads.
- **Exe-wide WFP network cuts:** Blocking `node.exe` or `python.exe` blocks outbound connections for *all* processes using that executable path. The active socket-reset helper targets established/connecting **IPv4 TCP** sockets for tracked PIDs (not IPv6 or UDP).
- **Best-effort DNS & process coverage:** DNS correlation uses a short-lived cache; protected processes, lost events, or very short-lived races can leave gaps.
- **Pause vs. Exit:** Pausing suppresses event publication and rule evaluation while keeping tracking/caches warm. Use **Exit Ephem** to stop the ETW session.
- **Unsigned binary:** Release builds are currently unsigned and may trigger Windows SmartScreen warnings.

---

## Build from Source

Requires Windows 10/11, Rust stable (`x86_64-pc-windows-msvc`), and Visual Studio Build Tools (C++ workload + Windows SDK).

```powershell
# Run workspace tests (unelevated)
cargo test --workspace --features agent-ui/no-manifest

# Build release binary -> target\release\ephem.exe
cargo build --release

# Validate starter rules (unelevated)
cargo run -p agent-ui --features no-manifest -- --validate-rules --rules rules.toml

# Headless CLI tracer attached to PowerShell
cargo run -p agent-ui --features "console,no-manifest" -- --cli --rules rules.toml
```

### Dev / QA Helpers

`scripts/self_test_agent.py` (and `.ps1`) remain in the repo strictly for developer testing of **Freeze / Resume / Kill Tree**, `--spawn-storm`, and **WFP network cut / restore** against a disposable `python.exe` process.

## Code Signing Policy

**Status:** Pending [SignPath Foundation](https://signpath.org/) approval; current releases (`v0.1.1`) are unsigned. Once approved, free code signing will be provided by [SignPath.io](https://signpath.io/) with a certificate from [SignPath Foundation](https://signpath.org/).

- **Build & release:** Release binaries are built automatically on GitHub Actions (`windows-latest`) from tagged commits on `ZainYoussef/Ephem`.
- **Approval:** Sole maintainer ([ZainYoussef](https://github.com/ZainYoussef), with MFA enabled on GitHub and SignPath) reviews changes before tagging and manually approves signing requests.
- **Privacy:** Ephem operates locally on your machine and does not collect or transmit any user data or telemetry.

## License

Dual-licensed under **MIT OR Apache-2.0**. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
