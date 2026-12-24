use crate::config::{compile_normalized_globs, AppConfig, ConfigError, Rule, RuleAction};
use crate::event::{AgentEvent, EventPayload, Severity};
use crate::file_cache::path_for_glob;
use crate::ids::SessionId;
use globset::GlobSet;
use std::collections::HashMap;
use std::time::{Duration, Instant};

struct CompiledRule {
    rule: Rule,
    globs: Option<GlobSet>,
    child_exe_lower: Vec<String>,
    cmdline_lower: Vec<String>,
    agents_lower: Vec<String>,
    cooldown: Duration,
}

#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub rule_id: String,
    pub severity: Severity,
    pub description: String,
    pub action: RuleAction,
    pub matched_pattern: Option<String>,
    pub suppressed_repeats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CooldownKey {
    rule_id: String,
    session_id: Option<SessionId>,
    target: String,
}

struct CooldownState {
    last_emitted: Instant,
    suppressed_since: u64,
}

pub struct RulesEngine {
    rules: Vec<CompiledRule>,
    cooldowns: HashMap<CooldownKey, CooldownState>,
    last_prune: Instant,
}

impl RulesEngine {
    pub fn compile(cfg: &AppConfig) -> Result<Self, ConfigError> {
        let default_cd = Duration::from_secs(cfg.general.alert_cooldown_secs);
        let mut compiled = Vec::with_capacity(cfg.rules.len());
        for rule in &cfg.rules {
            if !rule.enabled {
                continue;
            }
            let globs = if rule.match_globs.is_empty() {
                None
            } else {
                Some(compile_normalized_globs(&rule.match_globs).map_err(|e| {
                    ConfigError::Validation(format!("rule '{}' invalid glob: {e}", rule.id))
                })?)
            };
            compiled.push(CompiledRule {
                cooldown: rule
                    .cooldown_secs
                    .map(Duration::from_secs)
                    .unwrap_or(default_cd),
                child_exe_lower: rule.child_exe.iter().map(|s| s.to_lowercase()).collect(),
                cmdline_lower: rule
                    .cmdline_contains
                    .iter()
                    .map(|s| s.to_lowercase())
                    .collect(),
                agents_lower: rule.agents.iter().map(|s| s.to_lowercase()).collect(),
                globs,
                rule: rule.clone(),
            });
        }
        Ok(Self {
            rules: compiled,
            cooldowns: HashMap::new(),
            last_prune: Instant::now(),
        })
    }

    pub fn prune_expired_cooldowns(&mut self, now: Instant) {
        let max_cd = self
            .rules
            .iter()
            .map(|r| r.cooldown)
            .max()
            .unwrap_or(Duration::from_secs(30));
        let cutoff = max_cd.saturating_mul(2).max(Duration::from_secs(30));
        self.cooldowns
            .retain(|_, st| now.saturating_duration_since(st.last_emitted) < cutoff);
        self.last_prune = now;
    }

    /// Evaluates `event` against all enabled rules, applying per-`(rule_id, session_id, target)`
    /// alert cooldown deduplication.
    pub fn evaluate(
        &mut self,
        event: &AgentEvent,
        agent_name: Option<&str>,
        now: Instant,
    ) -> Vec<RuleMatch> {
        if self.cooldowns.len() > 4_096
            || now.saturating_duration_since(self.last_prune) >= Duration::from_secs(30)
        {
            self.prune_expired_cooldowns(now);
        }
        let mut matches = Vec::new();
        for cr in &self.rules {
            if !cr.agents_lower.is_empty() {
                let Some(name) = agent_name else { continue };
                if !cr.agents_lower.iter().any(|a| a == &name.to_lowercase()) {
                    continue;
                }
            }

            let Some((target, matched_pattern)) = match_payload(cr, &event.payload) else {
                continue;
            };

            let key = CooldownKey {
                rule_id: cr.rule.id.clone(),
                session_id: event.session_id,
                target,
            };

            let suppressed = if let Some(state) = self.cooldowns.get_mut(&key) {
                if now.duration_since(state.last_emitted) < cr.cooldown {
                    state.suppressed_since = state.suppressed_since.saturating_add(1);
                    continue;
                }
                let prev = state.suppressed_since;
                state.last_emitted = now;
                state.suppressed_since = 0;
                prev
            } else {
                self.cooldowns.insert(
                    key,
                    CooldownState {
                        last_emitted: now,
                        suppressed_since: 0,
                    },
                );
                0
            };

            matches.push(RuleMatch {
                rule_id: cr.rule.id.clone(),
                severity: cr.rule.severity,
                description: cr.rule.description.clone(),
                action: cr.rule.action,
                matched_pattern,
                suppressed_repeats: suppressed,
            });
        }
        matches
    }

    pub fn enabled_rule_count(&self) -> usize {
        self.rules.len()
    }
}

fn match_payload(cr: &CompiledRule, payload: &EventPayload) -> Option<(String, Option<String>)> {
    match payload {
        EventPayload::FileAccess { op, path, .. } => {
            if !cr.rule.events.iter().any(|e| e == op.event_name()) {
                return None;
            }
            if let Some(gs) = &cr.globs {
                let norm = path_for_glob(path);
                let indices = gs.matches(&norm);
                let first_idx = *indices.first()?;
                let pat = cr.rule.match_globs.get(first_idx).cloned();
                Some((norm, pat))
            } else {
                Some((path_for_glob(path), None))
            }
        }
        EventPayload::ProcessStart {
            exe_name, cmdline, ..
        } => {
            if !cr.rule.events.iter().any(|e| e == "process_start") {
                return None;
            }
            if !cr.child_exe_lower.is_empty() {
                let name_lower = exe_name.to_lowercase();
                if !cr.child_exe_lower.iter().any(|e| e == &name_lower) {
                    return None;
                }
            }
            if !cr.cmdline_lower.is_empty() {
                match cmdline.as_deref() {
                    Some(cmd) => {
                        let cmd_lower = cmd.to_lowercase();
                        let found = cr.cmdline_lower.iter().find(|n| cmd_lower.contains(n.as_str()))?;
                        return Some((format!("{exe_name}:{found}"), Some(found.clone())));
                    }
                    None => {
                        if cr.rule.alert_if_cmdline_unavailable {
                            return Some((format!("{exe_name}:<cmdline_unavailable>"), None));
                        }
                        return None;
                    }
                }
            }
            Some((exe_name.to_lowercase(), None))
        }
        EventPayload::NetConnect {
            remote_ip,
            remote_port,
            ..
        } => {
            if !cr.rule.events.iter().any(|e| e == "net_connect") {
                return None;
            }
            if !cr.rule.remote_ports.is_empty() && !cr.rule.remote_ports.contains(remote_port) {
                return None;
            }
            Some((format!("{remote_ip}:{remote_port}"), None))
        }
        EventPayload::SyntheticInput {
            target_exe, button, ..
        } => {
            if !cr.rule.events.iter().any(|e| e == "synthetic_input") {
                return None;
            }
            let tgt = target_exe.as_deref().unwrap_or("unknown");
            Some((format!("{button}:{tgt}"), None))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_hotkey_not_reserved;
    use crate::event::{AttributionQuality, FileOp};
    use crate::ids::SessionProcessId;

    fn sample_cfg() -> AppConfig {
        let toml_str = include_str!("../../../rules.toml");
        AppConfig::parse_and_validate(toml_str).expect("default rules.toml must be valid")
    }

    #[test]
    fn default_rules_toml_validates_and_matches_windows_paths() {
        let cfg = sample_cfg();
        let mut engine = RulesEngine::compile(&cfg).unwrap();
        let t0 = Instant::now();

        let ev = AgentEvent::new(
            1,
            134_000_000_000_000_000,
            Severity::Info,
            Some(SessionId(1)),
            Some(1234),
            Some("python.exe".into()),
            AttributionQuality::Exact,
            EventPayload::FileAccess {
                spid: SessionProcessId(1),
                session_id: SessionId(1),
                pid: 1234,
                op: FileOp::Read,
                path: r"C:\Users\Dev\Project\.ENV".into(),
                raw_path: r"\Device\HarddiskVolume3\Users\Dev\Project\.ENV".into(),
                rename_to: None,
                bytes_approx: 64,
                unresolved_handle: false,
            },
        );
        let m1 = engine.evaluate(&ev, Some("Python Coding Agent"), t0);
        assert_eq!(m1.len(), 1);
        assert_eq!(m1[0].rule_id, "sensitive-secrets-read");

        // Suppressed within cooldown
        let m2 = engine.evaluate(&ev, Some("Python Coding Agent"), t0 + Duration::from_secs(1));
        assert!(m2.is_empty());

        // Fires again after cooldown with suppressed count = 1
        let m3 = engine.evaluate(&ev, Some("Python Coding Agent"), t0 + Duration::from_secs(6));
        assert_eq!(m3.len(), 1);
        assert_eq!(m3[0].suppressed_repeats, 1);
    }

    #[test]
    fn reserved_hotkey_rejected() {
        assert!(validate_hotkey_not_reserved("Ctrl+Shift+Esc").is_err());
        assert!(validate_hotkey_not_reserved("Ctrl+Alt+Del").is_err());
        assert!(validate_hotkey_not_reserved("Win+L").is_err());
        assert!(validate_hotkey_not_reserved("Ctrl+Alt+Shift+K").is_ok());
    }

    #[test]
    fn alert_if_cmdline_unavailable_behavior() {
        let raw = r#"
[general]
panic_hotkey = "Ctrl+Alt+Shift+K"

[[rules]]
id = "curl-no-cmd"
description = "flag curl when cmdline unavailable"
enabled = true
events = ["process_start"]
child_exe = ["curl.exe"]
cmdline_contains = ["http"]
alert_if_cmdline_unavailable = true
severity = "high"
action = "alert"
"#;
        let cfg = AppConfig::parse_and_validate(raw).unwrap();
        let mut engine = RulesEngine::compile(&cfg).unwrap();
        let ev = AgentEvent::new(
            1,
            134_000_000_000_000_000,
            Severity::Info,
            Some(SessionId(1)),
            Some(500),
            Some("curl.exe".into()),
            AttributionQuality::Exact,
            EventPayload::ProcessStart {
                spid: SessionProcessId(2),
                session_id: SessionId(1),
                pid: 500,
                ppid: 100,
                parent_spid: Some(SessionProcessId(1)),
                start_time_100ns: 134_000_000_000_000_000,
                exe_path: r"C:\Windows\System32\curl.exe".into(),
                exe_name: "curl.exe".into(),
                cmdline: None,
                agent_name: "Python Coding Agent".into(),
                seeded: false,
                depth: 1,
            },
        );
        let hits = engine.evaluate(&ev, Some("Python Coding Agent"), Instant::now());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "curl-no-cmd");
    }
}

