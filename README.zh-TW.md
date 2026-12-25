<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="Ephem Logo" />
</p>

<h1 align="center">Ephem</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.ar.md">العربية</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <strong>繁體中文</strong>
</p>

<p align="center">
  <strong>Windows AI 代理監控器、安全稽核工具與緊急停止開關。</strong><br />
  即時檢視 AI 程式設計代理（Claude Code、Codex、Aider、Antigravity 及自訂 Python/Node 代理）在電腦上的實際行為——處理程序樹、檔案讀寫刪除、網路連線——並一鍵凍結、終止或斷網隔離。
</p>

<p align="center">
  <a href="https://github.com/ZainYoussef/Ephem/releases/latest"><img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?logo=windows" alt="Platform" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/built%20with-Rust-orange?logo=rust" alt="Rust" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License" /></a>
</p>

<p align="center">
  <strong><a href="https://github.com/ZainYoussef/Ephem/releases/latest">⬇ 下載最新版本 (<code>ephem.exe</code>)</a></strong> · 無需安裝 · 以系統管理員身分執行 · <code>v0.1.1</code>
</p>

> **說明：** Ephem 是基於 ETW 與動態 WFP 的使用者模式監控與回應工具，並非核心微篩選驅動程式、防毒軟體/EDR 或 TLS 解密 Proxy。它在 Windows 發出事件後進行觀測，並協助你快速阻斷後續風險操作。

<p align="center">
  <img src="assets/demo.gif" width="900" alt="Ephem Timeline Viewer Demo" /><br />
  <sub>模擬介面示範：<code>self_test_agent.py</code> &rarr; <code>.env</code> 警示 &rarr; <code>Ctrl+Alt+Shift+K</code> 凍結 &rarr; 動態 WFP 斷網與恢復</sub>
</p>

---

## 為什麼選擇 Ephem？

AI 程式設計代理會自動啟動 Shell、安裝套件、修改設定並呼叫外部 API。Ephem 靜默常駐於 Windows 系統匣中，僅佔用約 **~22–32 MB RAM**，為你提供：

- **完整處理程序樹追蹤：** 透過 `Kernel-Process`、`Kernel-File`、`Kernel-Network` 與 `DNS-Client` ETW 提供者追蹤已設定代理及其所有子處理程序——即使父處理程序提早結束也能維持關聯。
- **清晰時間軸與即時規則：** 即時檢視檔案存取、子命令、對外連線與警示。可直接於 **Rules & Network Cuts** 分頁編輯比對器與規則，即時熱重載無需重啟。
- **一鍵隔離與緊急停止開關：** 支援**凍結 (Freeze)**、**恢復 (Resume)** 或**終止 (Kill)** 整個代理處理程序樹（全域快捷鍵 `Ctrl+Alt+Shift+K`），或透過**當機安全的動態 Windows 篩選平台 (WFP)** 切斷對外網路（Ephem 結束或當機後由 Windows 自動移除）。
- **零閒置 GPU 佔用：** 時間軸介面以獨立的按需 `--viewer` 處理程序執行——關閉視窗即可立即釋放約 **~88–122 MB** 繪圖與介面記憶體，背景守護程式持續監控。
- **本機 JSONL 稽核日誌：** 支援按需匯出或持續輪替記錄，並針對處理程序啟動命令列中可辨識的機密值執行模式遮罩。

## 架構

```mermaid
flowchart LR
    ETW["Windows ETW<br/>(Process / File / Net / DNS)"] --> PF["Lock-free PidFilter"]
    PF --> TDH["TDH Decoder"]
    TDH --> R["Router & Rules Engine<br/>(ArcSwap hot reload)"]
    R --> S["Bounded Ring Store<br/>+ JSONL Exporter"]
    R --> CTRL["Process Control<br/>& Dynamic WFP"]
    S <-->|"Hardened Named Pipe<br/>(ACL + client PID check)"| UI["On-demand --viewer<br/>(egui, exits on close)"]
```

- **強化跨處理程序通訊 (IPC)：** 單一執行個體重疊具名管道 (`\\.\pipe\Ephem.IPC.v1`) 僅允許 `SYSTEM` 與 `Administrators` 存取，並驗證用戶端 PID 是否與守護程式啟動的檢視器相符。
- **安全防護：** 在追蹤階段與實際控制控制碼上雙重保護關鍵系統處理程序及 `ephem.exe` 本身。恢復操作僅作用於 Ephem 自己成功凍結過的精確 `ProcessKey`。

---

## 快速開始

1. **下載：** 從**[最新發佈頁面](https://github.com/ZainYoussef/Ephem/releases/latest)**取得 `ephem.exe`（以及選用的 `rules.toml`）。無需安裝。
2. **啟動：** 執行 `ephem.exe` 並同意 UAC 提權提示（即時 ETW 與 WFP 需要系統管理員權限）。
   - 預設啟動會直接開啟 **Timeline** 檢視器。
   - 若要靜默常駐系統匣，請使用 `.\ephem.exe --tray`（別名：`--minimized`）。
3. **設定檔搜尋順序：** `--rules <PATH>` → `ephem.exe` 同資料夾的 `rules.toml` → `.\rules.toml` → 內建預設規則。

### 系統匣

| 徽章 | 含義 |
|---|---|
| 🟢 綠色勾號 | 監控中（閒置） |
| 🟡 琥珀色圓點 | 監控中（存在使用中代理工作階段） |
| 🔴 紅色 `!` | 存在已凍結工作階段（`按右鍵恢復`）或動態 WFP 斷網已啟用 |
| ⚪ 灰色暫停 | 已暫停監控 |

- **按一下左鍵** 開啟或將 **Timeline** 檢視器帶至最前景。
- **按一下右鍵** 可快速操作：**恢復所有已凍結工作階段 (Resume All Frozen (N))**（有凍結工作階段時顯示）、**全部凍結 (Freeze All)**、**全部終止 (Kill All)**、**恢復所有網路 (Restore All Networks)**、**暫停/恢復 (Pause / Resume)**、**合成輸入勾點 (Synthetic Input Hook (Opt-In))**、**重載規則 (Reload rules)**、**匯出 JSONL (Export JSONL)**、**執行安全自我測試 (Run Safe Self-Test)** 及**結束 (Exit Ephem)**。
- 當仍有代理處於凍結狀態時結束，Ephem 會提示：**Yes**（先全部恢復再結束）、**No**（保持凍結直接結束——重啟後的 Ephem 不會記住先前凍結的 PID）或 **Cancel**。

---

## 內建比對器與預設規則

[rules.toml](rules.toml) 中的預設比對器：

| 比對器 | 執行檔 | `cmdline_contains` |
|---|---|---|
| **Claude Code** | `claude.exe`, `node.exe` | `claude`, `@anthropic-ai/claude-code` |
| **OpenAI Skydive / Codex** | `codex.exe`, `chatgpt.exe`, `node.exe` | `codex`, `skydive` |
| **Python Coding Agent** | `python.exe`, `python3.exe` | `aider`, `langchain`, `autogpt`, `crewai`, `self_test_agent.py` |
| **Antigravity** | `agy.exe`, `Antigravity IDE.exe` | *(排除 crashpad、utility、gpu-process、renderer)* |

預設規則涵蓋敏感檔案讀寫刪除（`.env`、`.ssh`、`*.pem`、認證 JSON、`.aws/credentials`、`.npmrc`、`.pypirc`、Startup 資料夾、`.git/config`）、可疑下載工具（`curl`、`certutil`、`bitsadmin`、PowerShell、`mshta`）、持續化命令（`schtasks`、`reg`、`sc`）、異常對外連接埠（`4444`、`5555`、`6667`、`9001`）以及拆分的關機偵測規則（`system-shutdown-cli`、`powershell-shutdown-command`）。

所有隨附預設規則皆為非破壞性的 **`alert`** 或 **`log`**。自動 **`suspend_tree`**、**`kill_tree`** 與 **`cut_network_and_alert`** 需由使用者主動開啟。

> **規則編輯提示：** 點擊介面中的**儲存並套用 (Save & Apply)** 會驗證設定、在首次覆寫前建立一次性 `.bak` 備份、原子寫入檔案並熱重載路由器。重寫時會移除行內 TOML `#` 註解（保留於 `.bak` 備份中）。

---

## 設定與稽核匯出

[rules.toml](rules.toml) 中的主要 `[general]` 設定：

| 設定 | 預設值 | 用途 |
|---|---|---|
| `max_events` / `max_memory_mb` | `50000` / `64` | 記憶體事件環形緩衝區上限 |
| `panic_hotkey` / `panic_action` | `"Ctrl+Alt+Shift+K"` / `"freeze_all"` | 全域緊急快捷鍵（`freeze_all` 或 `kill_all`；儲存即熱重載） |
| `export_dir` / `auto_export_jsonl` | `"./logs"` / `false` | 將 `ephem-audit.jsonl` 寫入 `export_dir`（`./logs/ephem-audit.jsonl`） |
| `export_max_mb` / `export_keep_files` | `50` / `5` | 依大小輪替記錄檔 |
| `redact_sensitive_values` | `true` | 對啟動命令列中已辨識的機密值進行遮罩 |
| `enable_mouse_hook` | `false` | 選用全域 `WH_MOUSE_LL` 合成滑鼠輸入偵測勾點 |
| `track_file_info_ops` | `false` | 包含高流量的 `file_query_info` / `file_set_info` 事件 |
| `parent_exit_grace_ms` | `5000` | 父處理程序結束後子處理程序繼承關聯的寬限時間 |

持續匯出在觸發 `Critical` 警示時會立即重新整理並同步至磁碟。遮罩基於模式比對（Bearer 權杖、常見 `--api-key`/`--token`/`--secret`/`--password` 參數及 `KEY`/`TOKEN`/`SECRET`/`PASSWORD=...`），且僅適用於處理程序啟動命令列——分享記錄前請人工檢視。

---

## 安全自我測試與命令列

Ephem **內建 Rust 安全自我測試**（僅離線 `127.0.0.1` 迴路 + 暫存 `%TEMP%` 沙箱）。可於介面/系統匣點擊 **Run Safe Self-Test**，或在終端機直接執行*（含資訊清單的發佈版會觸發 UAC）*：

```powershell
.\ephem.exe --self-test
```

> **提示：** 預設 `Ephem Self-Test` 比對器檢查 `exe = ["ephem.exe"]` 與 `cmdline_contains = ["--self-test"]`。若重新命名執行檔，請同步更新 `rules.toml`。由於 Ephem 拒絕凍結、終止或阻斷自身路徑，內建自我測試用於驗證**遙測與警示**。

| 參數 | 用途 |
|---|---|
| `--tray` / `--minimized` | 僅於系統匣靜默啟動 |
| `--open` | 啟動時開啟 Timeline（預設） |
| `--rules <PATH>` | 指定自訂 `rules.toml` |
| `--export <PATH>` | 持續記錄 JSONL 至指定路徑 |
| `--cli` / `--hide-unresolved` | 終端機無介面追蹤（需 `--features console` 建置） |
| `--enable-mouse-hook` | 本次執行啟用合成滑鼠輸入偵測 |
| `--validate-rules`, `--dump-schema`, `--replay <PATH>`, `--help`, `--version` | 工具命令*（使用 `--features no-manifest` 建置可免提權執行）* |

---

## 實測效能

以下數據於 Windows 10/11 發佈版監控使用中 Antigravity 工作階段期間測得（僅供參考，不構成保證）：

| 指標 | 觀測值 |
|---|---|
| Release 執行檔大小 | ~9.2 MB |
| 系統匣守護程式記憶體 | ~22–32 MB |
| 按需 Timeline 檢視器記憶體 | ~88–122 MB *（隨顯示卡驅動程式有所浮動）* |
| ETW `EventsLost` / `RealTimeBuffersLost` | `0` / `0` |
| 通道遺失 / 解碼錯誤 | `0` / `0` |

---

## 安全性與限制

- **使用者模式事後觀測：** ETW 於 Windows 派發操作後觸發；Ephem 負責偵測與回應，無法在讀取發生前同步攔截。
- **不檢查檔案內容或解密 TLS：** 僅記錄檔案路徑與網路中繼資料，不讀取檔案內容或 HTTPS 酬載。
- **WFP 斷網為執行檔層級：** 阻斷 `node.exe` 或 `python.exe` 會影響所有使用該路徑的處理程序。作用中 Socket 重設輔助僅針對已追蹤 PID 的 **IPv4 TCP** 連線（不含 IPv6/UDP）。
- **DNS 關聯與處理程序涵蓋為盡力而為：** DNS 基於短時快取；受保護處理程序、事件遺失或極短生命週期競爭可能造成缺口。
- **暫停 vs 結束：** 暫停僅抑制事件發佈與規則評估，仍維持追蹤與快取更新。徹底停止 ETW 工作階段請使用 **Exit Ephem**。
- **未簽署執行檔：** 目前發佈版尚未進行程式碼簽署，可能會觸發 Windows SmartScreen 警告。

---

## 從原始碼建置

需要 Windows 10/11、Rust stable（`x86_64-pc-windows-msvc`）以及 Visual Studio Build Tools（C++ 工作負載 + Windows SDK）。

```powershell
# 執行工作區單元測試（免提權）
cargo test --workspace --features agent-ui/no-manifest

# 建置發佈版 -> target\release\ephem.exe
cargo build --release

# 驗證預設規則
cargo run -p agent-ui --features no-manifest -- --validate-rules --rules rules.toml

# 終端機無介面追蹤模式
cargo run -p agent-ui --features "console,no-manifest" -- --cli --rules rules.toml
```

### 開發與測試輔助指令碼

儲存庫中保留的 `scripts/self_test_agent.py`（及 `.ps1`）僅供開發者於獨立的 `python.exe` 處理程序上測試 **Freeze / Resume / Kill Tree**、`--spawn-storm` 與 **WFP 斷網/恢復**。

## 程式碼簽署政策 (Code Signing Policy)

**狀態：** 正在等待 [SignPath Foundation](https://signpath.org/) 審核；目前版本（`v0.1.1`）尚未簽署。核准後將由 [SignPath.io](https://signpath.io/) 提供免費程式碼簽署（憑證由 [SignPath Foundation](https://signpath.org/) 簽發）。

- **建置與發佈：** 發佈執行檔由 GitHub Actions（`windows-latest`）依據 `ZainYoussef/Ephem` 的標籤提交自動建置。
- **核准：** 唯一維護者（[ZainYoussef](https://github.com/ZainYoussef)，已於 GitHub 與 SignPath 啟用 MFA）於建立標籤前審查變更並手動核准簽署請求。
- **隱私：** Ephem 完全於本機執行，不會蒐集或傳送任何使用者資料或遙測資訊。

## 授權條款

採用 **MIT OR Apache-2.0** 雙重授權。詳見 [LICENSE-MIT](LICENSE-MIT) 與 [LICENSE-APACHE](LICENSE-APACHE)。

