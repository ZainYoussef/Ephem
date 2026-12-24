use crate::event::Severity;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const CRITICAL_OS_EXES: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "fontdrvhost.exe",
    "dwm.exe",
];

/// Returns `true` if the executable filename is a critical Windows OS process
/// that must never be tracked for control or targeted by suspend/kill/WFP-block.
pub fn is_critical_os_exe(exe_name: &str) -> bool {
    let lower = exe_name.to_lowercase();
    CRITICAL_OS_EXES.iter().any(|&c| c == lower)
}

pub const VALID_EVENT_NAMES: &[&str] = &[
    "file_read",
    "file_write",
    "file_create",
    "file_delete",
    "file_rename",
    "file_query_info",
    "file_set_info",
    "process_start",
    "net_connect",
    "synthetic_input",
];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("config validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanicAction {
    FreezeAll,
    KillAll,
}

impl Default for PanicAction {
    fn default() -> Self {
        PanicAction::FreezeAll
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Log,
    Alert,
    SuspendTree,
    KillTree,
    CutNetworkAndAlert,
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleAction::Log => "log",
            RuleAction::Alert => "alert",
            RuleAction::SuspendTree => "suspend_tree",
            RuleAction::KillTree => "kill_tree",
            RuleAction::CutNetworkAndAlert => "cut_network_and_alert",
        }
    }

    pub fn is_destructive(&self) -> bool {
        matches!(
            self,
            RuleAction::SuspendTree | RuleAction::KillTree | RuleAction::CutNetworkAndAlert
        )
    }
}

impl Default for RuleAction {
    fn default() -> Self {
        RuleAction::Alert
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub max_events: usize,
    pub max_memory_mb: usize,
    pub panic_hotkey: String,
    pub panic_action: PanicAction,
    pub export_dir: String,
    pub auto_export_jsonl: bool,
    pub export_max_mb: u64,
    pub export_keep_files: usize,
    pub redact_sensitive_values: bool,
    pub enable_mouse_hook: bool,
    pub track_file_info_ops: bool,
    pub parent_exit_grace_ms: u64,
    pub dns_cache_ttl_secs: u64,
    pub dns_cache_max_entries: usize,
    pub file_cache_max_entries: usize,
    pub alert_cooldown_secs: u64,
    pub udp_aggregate_window_ms: u64,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            max_events: 50_000,
            max_memory_mb: 64,
            panic_hotkey: "Ctrl+Alt+Shift+K".to_string(),
            panic_action: PanicAction::FreezeAll,
            export_dir: "./logs".to_string(),
            auto_export_jsonl: false,
            export_max_mb: 50,
            export_keep_files: 5,
            redact_sensitive_values: true,
            enable_mouse_hook: false,
            track_file_info_ops: false,
            parent_exit_grace_ms: 5_000,
            dns_cache_ttl_secs: 120,
            dns_cache_max_entries: 8_192,
            file_cache_max_entries: 65_536,
            alert_cooldown_secs: 5,
            udp_aggregate_window_ms: 2_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMatcher {
    pub name: String,
    pub exe: Vec<String>,
    #[serde(default)]
    pub cmdline_contains: Vec<String>,
    #[serde(default)]
    pub exclude_cmdline_contains: Vec<String>,
    #[serde(default = "default_true")]
    pub track_descendants: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub events: Vec<String>,
    #[serde(default)]
    pub agents: Vec<String>,
    #[serde(default)]
    pub match_globs: Vec<String>,
    #[serde(default)]
    pub child_exe: Vec<String>,
    #[serde(default)]
    pub cmdline_contains: Vec<String>,
    #[serde(default)]
    pub remote_ports: Vec<u16>,
    #[serde(default)]
    pub alert_if_cmdline_unavailable: bool,
    #[serde(default = "default_medium")]
    pub severity: Severity,
    #[serde(default)]
    pub action: RuleAction,
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
}

fn default_medium() -> Severity {
    Severity::Medium
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub general: GeneralConfig,
    #[serde(default)]
    pub agents: Vec<AgentMatcher>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl AppConfig {
    /// Parses and validates a TOML config string WITHOUT expanding env vars,
    /// preserving portable placeholders (`%USERPROFILE%`, `~/`, `./logs`) for safe saving.
    pub fn parse_raw_and_validate(raw: &str) -> Result<Self, ConfigError> {
        let cfg: AppConfig = toml::from_str(raw)?;
        let mut expanded = cfg.clone();
        expanded.expand_env_vars();
        expanded.validate()?;
        Ok(cfg)
    }

    pub fn load_raw_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_raw_and_validate(&raw)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_and_validate(&raw)
    }

    pub fn parse_and_validate(raw: &str) -> Result<Self, ConfigError> {
        let mut cfg: AppConfig = toml::from_str(raw)?;
        cfg.expand_env_vars();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Returns a validated clone with Windows env vars expanded for runtime matching.
    pub fn expanded_clone(&self) -> Result<Self, ConfigError> {
        let mut cfg = self.clone();
        cfg.expand_env_vars();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates and atomically writes `self` (expected to contain raw unexpanded placeholders)
    /// to `path` via temp file + `sync_all()` + rename. Creates a one-time `.bak` backup before
    /// the first overwrite so users never lose original annotated comments.
    pub fn save_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        use std::ffi::OsString;
        use std::io::Write;

        let _ = self.expanded_clone()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }

        let toml_text = toml::to_string_pretty(self)
            .map_err(|e| ConfigError::Validation(format!("failed to serialize TOML: {e}")))?;

        // One-time backup preserving annotated default comments on first overwrite.
        if path.exists() {
            let mut bak_os: OsString = path.as_os_str().to_os_string();
            bak_os.push(".bak");
            let bak_path = PathBuf::from(bak_os);
            if !bak_path.exists() {
                let _ = std::fs::copy(path, &bak_path);
            }
        }

        let mut tmp_os: OsString = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);

        {
            let mut file = std::fs::File::create(&tmp_path).map_err(|source| ConfigError::Io {
                path: tmp_path.clone(),
                source,
            })?;
            file.write_all(toml_text.as_bytes())
                .map_err(|source| ConfigError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
            file.sync_all().map_err(|source| ConfigError::Io {
                path: tmp_path.clone(),
                source,
            })?;
        }

        // Rename with one short retry for transient OneDrive/Desktop sharing locks.
        let mut rename_res = std::fs::rename(&tmp_path, path);
        if rename_res.is_err() {
            std::thread::sleep(std::time::Duration::from_millis(50));
            rename_res = std::fs::rename(&tmp_path, path);
        }
        if let Err(source) = rename_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }

    fn expand_env_vars(&mut self) {
        self.general.export_dir = expand_windows_env(&self.general.export_dir);
        for rule in &mut self.rules {
            for g in &mut rule.match_globs {
                *g = expand_windows_env(g);
            }
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let g = &self.general;
        if !(100..=1_000_000).contains(&g.max_events) {
            return Err(ConfigError::Validation(format!(
                "general.max_events ({}) must be in 100..=1_000_000",
                g.max_events
            )));
        }
        if g.max_memory_mb == 0 {
            return Err(ConfigError::Validation(
                "general.max_memory_mb must be > 0".into(),
            ));
        }
        if g.dns_cache_ttl_secs == 0 {
            return Err(ConfigError::Validation(
                "general.dns_cache_ttl_secs must be > 0".into(),
            ));
        }
        validate_hotkey_not_reserved(&g.panic_hotkey)?;

        for agent in &self.agents {
            if agent.name.trim().is_empty() {
                return Err(ConfigError::Validation("agent matcher has empty name".into()));
            }
            if agent.exe.is_empty() || agent.exe.iter().any(|e| e.trim().is_empty()) {
                return Err(ConfigError::Validation(format!(
                    "agent '{}' must declare a non-empty `exe` list",
                    agent.name
                )));
            }
        }

        let mut seen_ids = HashSet::new();
        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                return Err(ConfigError::Validation("rule has empty id".into()));
            }
            if !seen_ids.insert(rule.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate rule id '{}'",
                    rule.id
                )));
            }
            if rule.events.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "rule '{}' must declare a non-empty `events` list",
                    rule.id
                )));
            }
            for ev in &rule.events {
                if !VALID_EVENT_NAMES.contains(&ev.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "rule '{}' references unknown event '{}'",
                        rule.id, ev
                    )));
                }
            }
            if !rule.match_globs.is_empty() {
                let _ = compile_normalized_globs(&rule.match_globs).map_err(|e| {
                    ConfigError::Validation(format!("rule '{}' has invalid glob: {e}", rule.id))
                })?;
            }
        }
        Ok(())
    }

    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for rule in &self.rules {
            if rule.enabled && rule.action.is_destructive() {
                out.push(format!(
                    "Rule '{}' uses destructive auto-action '{}'",
                    rule.id,
                    rule.action.as_str()
                ));
            }
        }
        if self.general.enable_mouse_hook {
            out.push(
                "general.enable_mouse_hook is enabled (global WH_MOUSE_LL may add stutter or AV heuristics)".into(),
            );
        }
        out
    }
}

/// Validates that a panic hotkey string is non-empty and not reserved by Windows.
pub fn validate_hotkey_not_reserved(spec: &str) -> Result<(), ConfigError> {
    let normalized = spec.trim().to_lowercase().replace(' ', "");
    if normalized.is_empty() {
        return Err(ConfigError::Validation(
            "general.panic_hotkey must not be empty".into(),
        ));
    }
    let reserved = ["ctrl+shift+esc", "ctrl+alt+del", "ctrl+alt+delete", "win+l"];
    if reserved.contains(&normalized.as_str()) {
        return Err(ConfigError::Validation(format!(
            "panic_hotkey '{spec}' is reserved by Windows; try 'Ctrl+Alt+Shift+K' or 'Ctrl+Alt+F12'"
        )));
    }
    Ok(())
}

/// Expands common Windows environment variables (`%USERPROFILE%`, `%APPDATA%`,
/// `%LOCALAPPDATA%`, `%TEMP%`) and leading `~/`.
pub fn expand_windows_env(input: &str) -> String {
    let mut s = input.to_string();
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix(r"~\")) {
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            s = format!("{home}/{rest}");
        }
    }
    for var in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"] {
        let token = format!("%{var}%");
        let Ok(val) = std::env::var(var) else {
            continue;
        };
        let mut cursor = 0usize;
        while cursor < s.len() {
            let lower = s[cursor..].to_ascii_uppercase();
            let Some(rel_pos) = lower.find(&token) else {
                break;
            };
            let abs_pos = cursor + rel_pos;
            s.replace_range(abs_pos..abs_pos + token.len(), &val);
            // Advance past the inserted value so a value containing `%VAR%` cannot loop forever.
            cursor = abs_pos + val.len();
        }
    }
    s
}

/// Compiles Windows glob patterns normalized to lowercase forward-slash form.
pub fn compile_normalized_globs(patterns: &[String]) -> Result<GlobSet, globset::Error> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let norm = pat.replace('\\', "/").to_lowercase();
        let glob = GlobBuilder::new(&norm).case_insensitive(true).build()?;
        builder.add(glob);
    }
    builder.build()
}

/// Returns `true` if the given process matches an agent matcher, excluding Ephem's own PID.
pub fn match_agent_exe_and_cmdline(
    matcher: &AgentMatcher,
    exe_path: &str,
    exe_name: &str,
    cmdline: Option<&str>,
) -> bool {
    let exe_name_lower = exe_name.to_lowercase();
    let exe_path_norm = exe_path.replace('\\', "/").to_lowercase();
    let exe_matched = matcher.exe.iter().any(|pat| {
        let p = pat.replace('\\', "/").to_lowercase();
        if p.contains('/') {
            if let Ok(glob) = GlobBuilder::new(&p).case_insensitive(true).build() {
                glob.compile_matcher().is_match(&exe_path_norm)
            } else {
                false
            }
        } else {
            exe_name_lower == p
        }
    });
    if !exe_matched {
        return false;
    }

    if !matcher.cmdline_contains.is_empty() {
        let Some(cmd) = cmdline else {
            // Avoid capturing unrelated node.exe / python.exe when cmdline is unavailable.
            return false;
        };
        let cmd_lower = cmd.to_lowercase();
        if !matcher
            .cmdline_contains
            .iter()
            .any(|needle| cmd_lower.contains(&needle.to_lowercase()))
        {
            return false;
        }
    }

    if let Some(cmd) = cmdline {
        let cmd_lower = cmd.to_lowercase();
        if matcher
            .exclude_cmdline_contains
            .iter()
            .any(|ex| cmd_lower.contains(&ex.to_lowercase()))
        {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_atomic_preserves_env_vars_and_cmdline_spaces() {
        let raw_toml = r#"
[general]
panic_hotkey = "Ctrl+Alt+Shift+K"
export_dir = "./logs"

[[agents]]
name = "Test Agent"
exe = ["python.exe"]
cmdline_contains = ["self_test_agent.py"]

[[rules]]
id = "spaced-cmd"
description = "intentional spaces preserved"
enabled = true
events = ["process_start"]
child_exe = ["powershell.exe"]
cmdline_contains = ["iwr ", "-enc ", " add "]
match_globs = ["%USERPROFILE%/.env", "~/secret.key"]
severity = "high"
action = "alert"
"#;
        let dir = std::env::temp_dir().join(format!("ephem_cfg_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("rules.toml");
        std::fs::write(&path, "# original comment\n").unwrap();

        let raw_cfg = AppConfig::parse_raw_and_validate(raw_toml).unwrap();
        raw_cfg.save_atomic(&path).unwrap();

        // One-time backup was created
        assert!(dir.join("rules.toml.bak").exists());

        // Reload raw text and verify placeholders & intentional spaces survived intact
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("%USERPROFILE%/.env"));
        assert!(saved.contains("~/secret.key"));
        assert!(saved.contains("./logs"));

        let reloaded = AppConfig::load_raw_from_path(&path).unwrap();
        assert_eq!(
            reloaded.rules[0].cmdline_contains,
            vec!["iwr ", "-enc ", " add "]
        );

        // Invalid save (unclosed glob) must fail without modifying disk
        let mut bad = reloaded.clone();
        bad.rules[0].match_globs.push("[unclosed".into());
        assert!(bad.save_atomic(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expand_windows_env_handles_repeated_and_self_referential_tokens() {
        let orig = std::env::var("TEMP").ok();
        // Self-referential value must terminate cleanly and expand both occurrences.
        std::env::set_var("TEMP", r"C:\T\%TEMP%");
        let out = expand_windows_env(r"%TEMP%\a\%TEMP%\b");
        assert_eq!(out, r"C:\T\%TEMP%\a\C:\T\%TEMP%\b");
        if let Some(v) = orig {
            std::env::set_var("TEMP", v);
        }
    }
}

