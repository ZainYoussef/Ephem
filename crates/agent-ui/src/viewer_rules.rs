use agent_core::config::VALID_EVENT_NAMES;
use agent_core::{
    AgentMatcher, ConfigSummaryDto, IpcCommand, IpcRequest, Rule, RuleAction, Severity,
    MAX_IPC_LINE_BYTES,
};
use egui::{Color32, RichText, Ui};
use std::path::PathBuf;

/// Readable secondary text color against dark charcoal background (#A8B0BE).
const MUTED: Color32 = Color32::from_rgb(168, 176, 190);
const ZEBRA_EVEN: Color32 = Color32::from_rgb(34, 36, 42);
const ZEBRA_ODD: Color32 = Color32::from_rgb(28, 30, 35);
const CARD_BG: Color32 = Color32::from_rgb(33, 36, 43);
const CARD_STROKE: Color32 = Color32::from_rgb(60, 66, 78);

#[derive(Debug, Default)]
pub struct RulesEditorState {
    pub draft_agents: Vec<AgentMatcher>,
    pub draft_rules: Vec<Rule>,
    pub dirty: bool,
    synced_once: bool,
    last_synced_version: u64,
    pending_save_from_version: Option<u64>,
    expanded_rule_idx: Option<usize>,
    confirm_remove_agent: Option<usize>,
    confirm_remove_rule: Option<usize>,
    remote_ports_drafts: std::collections::HashMap<usize, String>,
    local_error: Option<String>,
    pending_destructive: Option<(usize, RuleAction)>,
    pending_save_banner_seq: u64,
}

impl RulesEditorState {
    /// Syncs drafts from daemon config summary without overwriting active user edits.
    pub fn sync_from_summary(&mut self, summary: &ConfigSummaryDto) {
        if let Some(from_ver) = self.pending_save_from_version {
            if summary.config_version > from_ver {
                // Daemon validated, saved, and applied our edit!
                self.pending_save_from_version = None;
                self.dirty = false;
                self.local_error = None;
                self.draft_agents = summary.agents.clone();
                self.draft_rules = summary.rules.clone();
                self.last_synced_version = summary.config_version;
                self.synced_once = true;
                return;
            }
            if summary.banner.as_ref().is_some_and(|b| {
                b.is_error
                    && b.seq > self.pending_save_banner_seq
                    && b.message.starts_with("Save failed")
            }) {
                // New validation/IO error from this save attempt: keep user's draft intact.
                self.pending_save_from_version = None;
                return;
            }
        }

        if !self.synced_once
            || (!self.dirty && summary.config_version != self.last_synced_version)
        {
            self.draft_agents = summary.agents.clone();
            self.draft_rules = summary.rules.clone();
            self.last_synced_version = summary.config_version;
            self.synced_once = true;
            self.clamp_expanded_idx();
        }
    }

    pub fn discard(&mut self, summary: &ConfigSummaryDto) {
        self.draft_agents = summary.agents.clone();
        self.draft_rules = summary.rules.clone();
        self.dirty = false;
        self.pending_save_from_version = None;
        self.local_error = None;
        self.expanded_rule_idx = None;
        self.confirm_remove_agent = None;
        self.confirm_remove_rule = None;
        self.remote_ports_drafts.clear();
        self.pending_destructive = None;
        self.last_synced_version = summary.config_version;
    }

    fn clamp_expanded_idx(&mut self) {
        if let Some(idx) = self.expanded_rule_idx {
            if idx >= self.draft_rules.len() {
                self.expanded_rule_idx = None;
            }
        }
    }

    fn remove_rule(&mut self, idx: usize) {
        if idx >= self.draft_rules.len() {
            return;
        }
        self.draft_rules.remove(idx);
        self.dirty = true;
        self.expanded_rule_idx = adjust_expanded_idx_on_remove(self.expanded_rule_idx, idx);
        let shifted = self
            .remote_ports_drafts
            .drain()
            .filter_map(|(k, v)| {
                if k == idx {
                    None
                } else if k > idx {
                    Some((k - 1, v))
                } else {
                    Some((k, v))
                }
            })
            .collect();
        self.remote_ports_drafts = shifted;
        self.confirm_remove_rule = None;
        self.pending_destructive = None;
    }

    fn next_unique_rule_id(&self) -> String {
        let mut n = 1usize;
        loop {
            let candidate = format!("custom-rule-{n}");
            if !self.draft_rules.iter().any(|r| r.id == candidate) {
                return candidate;
            }
            n += 1;
        }
    }
}

/// Keeps `expanded` pointing at the same rule after removing `removed_idx`.
pub fn adjust_expanded_idx_on_remove(expanded: Option<usize>, removed_idx: usize) -> Option<usize> {
    match expanded {
        Some(e) if e == removed_idx => None,
        Some(e) if e > removed_idx => Some(e - 1),
        other => other,
    }
}

/// Renders a clean "one item per line" list editor with per-row remove buttons
/// and a `+ Add` button. Never swallows trailing newlines or trims intentional spaces.
fn render_string_list_editor(
    ui: &mut Ui,
    id_prefix: (&str, usize),
    label: &str,
    hint: &str,
    items: &mut Vec<String>,
    dirty: &mut bool,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(MUTED).small().strong());
        if ui
            .small_button("+ Add")
            .on_hover_text(format!("Add new {label} entry"))
            .clicked()
        {
            items.push(String::new());
            *dirty = true;
        }
    });
    if items.is_empty() {
        ui.label(RichText::new(format!("(none — {hint})")).color(Color32::from_rgb(125, 132, 145)).small());
        return;
    }
    let mut remove_idx = None;
    for (j, item) in items.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            let input_w = (ui.available_width() - 30.0).max(100.0);
            let resp = ui.add(
                egui::TextEdit::singleline(item)
                    .id_salt((id_prefix.0, id_prefix.1, j))
                    .desired_width(input_w)
                    .hint_text(hint),
            );
            if resp.changed() {
                *dirty = true;
            }
            if ui
                .add(
                    egui::Button::new(RichText::new("x").color(Color32::from_rgb(235, 130, 130)))
                        .small(),
                )
                .on_hover_text("Remove entry")
                .clicked()
            {
                remove_idx = Some(j);
            }
        });
    }
    if let Some(j) = remove_idx {
        items.remove(j);
        *dirty = true;
    }
}

/// Removes strictly empty entries (without trimming spaces!) right before saving.
fn sanitize_agents_for_save(agents: &[AgentMatcher]) -> Vec<AgentMatcher> {
    agents
        .iter()
        .cloned()
        .map(|mut a| {
            a.exe.retain(|s| !s.trim().is_empty());
            a.cmdline_contains.retain(|s| !s.is_empty());
            a.exclude_cmdline_contains.retain(|s| !s.is_empty());
            a
        })
        .collect()
}

fn sanitize_rules_for_save(rules: &[Rule]) -> Vec<Rule> {
    rules
        .iter()
        .cloned()
        .map(|mut r| {
            r.agents.retain(|s| !s.trim().is_empty());
            r.child_exe.retain(|s| !s.trim().is_empty());
            r.match_globs.retain(|s| !s.is_empty());
            r.cmdline_contains.retain(|s| !s.is_empty());
            r
        })
        .collect()
}

/// Splits newline-separated patterns WITHOUT trimming spaces so intentional
/// trailing/leading spaces (e.g. `"iwr "`, `"-enc "`, `" add "`) stay intact.
#[cfg(test)]
fn parse_lines_preserve_spaces(text: &str) -> Vec<String> {
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

fn severity_color(sev: Severity, enabled: bool) -> Color32 {
    if !enabled {
        return Color32::from_rgb(115, 120, 130);
    }
    match sev {
        Severity::Critical => Color32::from_rgb(248, 100, 100),
        Severity::High => Color32::from_rgb(245, 170, 66),
        Severity::Medium => Color32::from_rgb(100, 185, 250),
        Severity::Low => Color32::from_rgb(90, 210, 190),
        Severity::Info => Color32::from_rgb(190, 198, 210),
    }
}

fn pluralize(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

fn rule_summary_text(r: &Rule) -> String {
    let mut parts = Vec::new();
    if !r.match_globs.is_empty() {
        parts.push(pluralize(r.match_globs.len(), "glob", "globs"));
    }
    if !r.child_exe.is_empty() {
        parts.push(pluralize(r.child_exe.len(), "exe", "exes"));
    }
    if !r.cmdline_contains.is_empty() {
        parts.push(pluralize(r.cmdline_contains.len(), "cmd", "cmds"));
    }
    if !r.remote_ports.is_empty() {
        parts.push(pluralize(r.remote_ports.len(), "port", "ports"));
    }
    if let Some(cd) = r.cooldown_secs {
        parts.push(format!("cd: {cd}s"));
    }
    let meta = if parts.is_empty() {
        String::new()
    } else {
        format!("[{}] ", parts.join(", "))
    };
    let desc: String = if r.description.chars().count() > 72 {
        let prefix: String = r.description.chars().take(69).collect();
        format!("{prefix}...")
    } else {
        r.description.clone()
    };
    format!("{meta}{desc}")
}

fn render_agent_card(
    ui: &mut Ui,
    a: &mut AgentMatcher,
    idx: usize,
    dirty: &mut bool,
    confirm_remove_agent: &mut Option<usize>,
    remove_agent_idx: &mut Option<usize>,
) {
    egui::Frame::none()
        .fill(CARD_BG)
        .stroke(egui::Stroke::new(1.0_f32, CARD_STROKE))
        .rounding(5.0)
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Name:");
                if ui
                    .add(egui::TextEdit::singleline(&mut a.name).desired_width(170.0))
                    .changed()
                {
                    *dirty = true;
                }
                if ui
                    .checkbox(&mut a.track_descendants, "Descendants")
                    .changed()
                {
                    *dirty = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if *confirm_remove_agent == Some(idx) {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Confirm?").color(Color32::WHITE).small(),
                                )
                                .fill(Color32::from_rgb(175, 45, 45)),
                            )
                            .clicked()
                        {
                            *remove_agent_idx = Some(idx);
                            *confirm_remove_agent = None;
                        }
                        if ui.small_button("Cancel").clicked() {
                            *confirm_remove_agent = None;
                        }
                    } else if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Remove").color(Color32::from_rgb(235, 130, 130)),
                            )
                            .small(),
                        )
                        .clicked()
                    {
                        *confirm_remove_agent = Some(idx);
                    }
                });
            });
            ui.add_space(4.0);
            ui.columns(3, |cols| {
                render_string_list_editor(
                    &mut cols[0],
                    ("agent_exe", idx),
                    "Executables",
                    "e.g. node.exe",
                    &mut a.exe,
                    dirty,
                );
                render_string_list_editor(
                    &mut cols[1],
                    ("agent_cmd", idx),
                    "Cmdline Contains",
                    "e.g. self_test_agent.py",
                    &mut a.cmdline_contains,
                    dirty,
                );
                render_string_list_editor(
                    &mut cols[2],
                    ("agent_ex", idx),
                    "Exclude Cmdline",
                    "e.g. crashpad",
                    &mut a.exclude_cmdline_contains,
                    dirty,
                );
            });
        });
}

pub fn render_rules_and_cuts_tab(
    ui: &mut Ui,
    summary: &ConfigSummaryDto,
    editor: &mut RulesEditorState,
    send_cmd: impl Fn(IpcCommand),
) {
    editor.sync_from_summary(summary);

    let rules_path = summary
        .rules_path
        .as_deref()
        .unwrap_or("<embedded default rules.toml>");
    let is_in_target_dir = rules_path.to_lowercase().contains(r"\target\release\");

    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Rules file:").strong());
        ui.monospace(rules_path);
        let save_btn = if editor.dirty {
            egui::Button::new(RichText::new("Save & Apply *").color(Color32::WHITE))
                .fill(Color32::from_rgb(35, 135, 85))
        } else {
            egui::Button::new("Save & Apply")
        };
        if ui
            .add_enabled(
                editor.dirty && editor.pending_save_from_version.is_none(),
                save_btn,
            )
            .clicked()
        {
            let mut parsed_rules = sanitize_rules_for_save(&editor.draft_rules);
            let mut port_err = None;
            for (idx, draft_text) in &editor.remote_ports_drafts {
                if let Some(rule) = parsed_rules.get_mut(*idx) {
                    let mut ports = Vec::new();
                    for tok in draft_text.split(',') {
                        let t = tok.trim();
                        if t.is_empty() {
                            continue;
                        }
                        match t.parse::<u16>() {
                            Ok(p) => ports.push(p),
                            Err(_) => {
                                port_err = Some(format!(
                                    "Rule '{}' has invalid port '{t}' (must be 0..=65535).",
                                    rule.id
                                ));
                                break;
                            }
                        }
                    }
                    if port_err.is_some() {
                        break;
                    }
                    rule.remote_ports = ports;
                }
            }
            if let Some(err) = port_err {
                editor.local_error = Some(err);
            } else {
                let cmd = IpcCommand::SaveRules {
                    agents: sanitize_agents_for_save(&editor.draft_agents),
                    rules: parsed_rules,
                };
                let serialized_len = serde_json::to_vec(&IpcRequest::Command(cmd.clone()))
                    .map(|b| b.len() + 1)
                    .unwrap_or(usize::MAX);
                if serialized_len > MAX_IPC_LINE_BYTES {
                    editor.local_error = Some(format!(
                        "Draft is too large ({serialized_len} bytes > {MAX_IPC_LINE_BYTES} IPC limit). Use Open in Editor instead."
                    ));
                } else {
                    editor.local_error = None;
                    editor.pending_save_banner_seq =
                        summary.banner.as_ref().map_or(0, |b| b.seq);
                    editor.pending_save_from_version = Some(summary.config_version);
                    send_cmd(cmd);
                }
            }
        }
        if ui
            .add_enabled(editor.dirty, egui::Button::new("Discard"))
            .clicked()
        {
            editor.discard(summary);
        }
        if ui.button("Reload Rules").clicked() {
            editor.discard(summary);
            send_cmd(IpcCommand::ReloadRules);
        }
        if summary.rules_path.is_some() && ui.button("Open in Editor").clicked() {
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("notepad.exe")
                    .arg(rules_path)
                    .spawn();
            }
        }
    });

    if let Some(err) = &editor.local_error {
        ui.label(RichText::new(err).color(Color32::from_rgb(248, 100, 100)));
    }
    if editor.pending_save_from_version.is_some() {
        ui.label(RichText::new("Saving and applying rules.toml...").color(MUTED).small());
    }
    if is_in_target_dir {
        ui.label(
            RichText::new(
                "Note: Editing target\\release\\rules.toml — running cargo clean or moving ephem.exe will not carry these edits unless you copy rules.toml along.",
            )
            .color(Color32::from_rgb(240, 190, 90))
            .small(),
        );
    }
    ui.label(
        RichText::new(
            "Agent matcher edits apply to newly launched processes. Saving preserves [general] and writes a one-time .bak backup; inline TOML comments are dropped on save.",
        )
        .color(MUTED)
        .small(),
    );
    ui.separator();

    egui::ScrollArea::vertical()
        .id_salt("rules_tab_main_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // --- Agent Matchers (full-width cards) ---
            ui.horizontal(|ui| {
                ui.heading(format!("Agent Matchers ({})", editor.draft_agents.len()));
                if ui.small_button("+ Add Agent").clicked() {
                    editor.draft_agents.push(AgentMatcher {
                        name: format!("Custom Agent {}", editor.draft_agents.len() + 1),
                        exe: vec!["node.exe".into()],
                        cmdline_contains: Vec::new(),
                        exclude_cmdline_contains: Vec::new(),
                        track_descendants: true,
                    });
                    editor.dirty = true;
                }
            });
            ui.add_space(4.0);

            let mut remove_agent_idx = None;
            for (i, a) in editor.draft_agents.iter_mut().enumerate() {
                render_agent_card(
                    ui,
                    a,
                    i,
                    &mut editor.dirty,
                    &mut editor.confirm_remove_agent,
                    &mut remove_agent_idx,
                );
                ui.add_space(6.0);
            }
            if let Some(idx) = remove_agent_idx {
                editor.draft_agents.remove(idx);
                editor.dirty = true;
            }

            // --- Detection Rules ---
            ui.add_space(14.0);
            let enabled_count = editor.draft_rules.iter().filter(|r| r.enabled).count();
            ui.horizontal(|ui| {
                ui.heading(format!(
                    "Detection Rules ({} — {} enabled)",
                    editor.draft_rules.len(),
                    enabled_count
                ));
                if ui.small_button("+ Add Rule").clicked() {
                    let id = editor.next_unique_rule_id();
                    editor.draft_rules.push(Rule {
                        id,
                        description: "Custom detection rule".into(),
                        enabled: true,
                        events: vec!["file_read".into()],
                        agents: Vec::new(),
                        match_globs: Vec::new(),
                        child_exe: Vec::new(),
                        cmdline_contains: Vec::new(),
                        remote_ports: Vec::new(),
                        alert_if_cmdline_unavailable: false,
                        severity: Severity::Medium,
                        action: RuleAction::Alert,
                        cooldown_secs: Some(5),
                    });
                    editor.expanded_rule_idx = Some(editor.draft_rules.len() - 1);
                    editor.dirty = true;
                }
            });
            ui.add_space(4.0);

            let mut remove_rule_idx = None;
            let mut request_destructive = None;
            let all_severities = [
                Severity::Info,
                Severity::Low,
                Severity::Medium,
                Severity::High,
                Severity::Critical,
            ];
            let all_actions = [
                RuleAction::Log,
                RuleAction::Alert,
                RuleAction::SuspendTree,
                RuleAction::KillTree,
                RuleAction::CutNetworkAndAlert,
            ];

            for i in 0..editor.draft_rules.len() {
                let is_expanded = editor.expanded_rule_idx == Some(i);
                let row_bg = if i % 2 == 0 { ZEBRA_EVEN } else { ZEBRA_ODD };
                let r = &mut editor.draft_rules[i];
                let sev_col = severity_color(r.severity, r.enabled);
                let summary_text = rule_summary_text(r);

                egui::Frame::none()
                    .fill(row_bg)
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        if is_expanded {
                            Color32::from_rgb(80, 130, 195)
                        } else {
                            Color32::from_rgb(48, 52, 62)
                        },
                    ))
                    .rounding(4.0)
                    .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if ui.checkbox(&mut r.enabled, "").changed() {
                                editor.dirty = true;
                            }
                            if ui
                                .add(egui::TextEdit::singleline(&mut r.id).desired_width(220.0))
                                .changed()
                            {
                                editor.dirty = true;
                            }
                            egui::ComboBox::from_id_salt(("rule_sev", i))
                                .width(78.0)
                                .selected_text(RichText::new(r.severity.as_str()).color(sev_col).strong())
                                .show_ui(ui, |ui| {
                                    for sev in all_severities {
                                        let label = RichText::new(sev.as_str())
                                            .color(severity_color(sev, true));
                                        if ui
                                            .selectable_value(&mut r.severity, sev, label)
                                            .changed()
                                        {
                                            editor.dirty = true;
                                        }
                                    }
                                });
                            let prev_action = r.action;
                            let act_col = if r.action.is_destructive() {
                                Color32::from_rgb(248, 100, 100)
                            } else if r.enabled {
                                Color32::from_rgb(215, 222, 232)
                            } else {
                                Color32::from_rgb(120, 125, 135)
                            };
                            egui::ComboBox::from_id_salt(("rule_act", i))
                                .width(145.0)
                                .selected_text(RichText::new(r.action.as_str()).color(act_col))
                                .show_ui(ui, |ui| {
                                    for act in all_actions {
                                        let label = if act.is_destructive() {
                                            RichText::new(format!("{} (!)", act.as_str()))
                                                .color(Color32::from_rgb(248, 100, 100))
                                        } else {
                                            RichText::new(act.as_str())
                                        };
                                        if ui.selectable_label(r.action == act, label).clicked()
                                            && act != prev_action
                                        {
                                            if act.is_destructive() && !prev_action.is_destructive()
                                            {
                                                request_destructive = Some((i, act));
                                            } else {
                                                r.action = act;
                                                editor.dirty = true;
                                            }
                                        }
                                    }
                                });
                            if r.enabled && r.action.is_destructive() {
                                ui.label(
                                    RichText::new("(!)")
                                        .color(Color32::from_rgb(248, 100, 100))
                                        .strong(),
                                );
                            }
                            ui.label(
                                RichText::new(r.events.join(", "))
                                    .color(if r.enabled {
                                        MUTED
                                    } else {
                                        Color32::from_rgb(100, 105, 115)
                                    })
                                    .small(),
                            );

                            // Compact middle summary fills the wide monitor gap cleanly
                            ui.separator();
                            let right_reserve = 135.0;
                            let mid_w = (ui.available_width() - right_reserve).max(40.0);
                            ui.allocate_ui(egui::vec2(mid_w, 18.0), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(summary_text)
                                            .color(if r.enabled {
                                                MUTED
                                            } else {
                                                Color32::from_rgb(100, 105, 115)
                                            })
                                            .small(),
                                    )
                                    .truncate(),
                                );
                            });

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if editor.confirm_remove_rule == Some(i) {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Confirm?")
                                                        .color(Color32::WHITE)
                                                        .small(),
                                                )
                                                .fill(Color32::from_rgb(175, 45, 45)),
                                            )
                                            .clicked()
                                        {
                                            remove_rule_idx = Some(i);
                                        }
                                        if ui.small_button("Cancel").clicked() {
                                            editor.confirm_remove_rule = None;
                                        }
                                    } else if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("Remove")
                                                    .color(Color32::from_rgb(235, 130, 130)),
                                            )
                                            .small(),
                                        )
                                        .clicked()
                                    {
                                        editor.confirm_remove_rule = Some(i);
                                    }
                                    ui.add_space(4.0);
                                    if ui
                                        .small_button(if is_expanded { "Hide" } else { "Edit" })
                                        .clicked()
                                    {
                                        editor.expanded_rule_idx =
                                            if is_expanded { None } else { Some(i) };
                                    }
                                },
                            );
                        });

                        if is_expanded {
                            ui.add_space(4.0);
                            ui.separator();
                            // Brighten unchecked checkbox borders slightly on dark charcoal cards.
                            ui.scope(|ui| {
                                ui.visuals_mut().widgets.inactive.bg_stroke =
                                    egui::Stroke::new(1.0_f32, Color32::from_rgb(105, 114, 130));

                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("Description:").color(MUTED));
                                    if ui
                                        .add(
                                            egui::TextEdit::singleline(&mut r.description)
                                                .desired_width(ui.available_width().max(200.0)),
                                        )
                                        .changed()
                                    {
                                        editor.dirty = true;
                                    }
                                });
                                ui.label(RichText::new("Events:").color(MUTED).small().strong());
                                ui.horizontal_wrapped(|ui| {
                                    for ev_name in VALID_EVENT_NAMES {
                                        let mut checked = r.events.iter().any(|e| e == ev_name);
                                        if ui.checkbox(&mut checked, *ev_name).changed() {
                                            if checked {
                                                if !r.events.iter().any(|e| e == ev_name) {
                                                    r.events.push((*ev_name).to_string());
                                                }
                                            } else {
                                                r.events.retain(|e| e != ev_name);
                                            }
                                            editor.dirty = true;
                                        }
                                    }
                                });
                                let has_file_ev =
                                    r.events.iter().any(|e| e.starts_with("file_"));
                                let has_net_ev = r.events.iter().any(|e| e == "net_connect");

                                ui.columns(2, |cols| {
                                    render_string_list_editor(
                                        &mut cols[0],
                                        ("rule_agents", i),
                                        "Agents filter (optional)",
                                        "e.g. Antigravity",
                                        &mut r.agents,
                                        &mut editor.dirty,
                                    );
                                    render_string_list_editor(
                                        &mut cols[1],
                                        ("rule_child", i),
                                        "Child Exe",
                                        "e.g. powershell.exe",
                                        &mut r.child_exe,
                                        &mut editor.dirty,
                                    );
                                });
                                ui.add_space(4.0);
                                ui.columns(2, |cols| {
                                    cols[0].add_enabled_ui(has_file_ev, |ui| {
                                        render_string_list_editor(
                                            ui,
                                            ("rule_glob", i),
                                            if has_file_ev {
                                                "Match Globs"
                                            } else {
                                                "Match Globs (select a file_* event)"
                                            },
                                            "e.g. **/.env",
                                            &mut r.match_globs,
                                            &mut editor.dirty,
                                        );
                                    });
                                    render_string_list_editor(
                                        &mut cols[1],
                                        ("rule_cmd", i),
                                        "Cmdline Contains (spaces kept)",
                                        "e.g. iwr ",
                                        &mut r.cmdline_contains,
                                        &mut editor.dirty,
                                    );
                                });
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.add_enabled_ui(has_net_ev, |ui| {
                                        let ports_str = editor
                                            .remote_ports_drafts
                                            .entry(i)
                                            .or_insert_with(|| {
                                                r.remote_ports
                                                    .iter()
                                                    .map(|p| p.to_string())
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            });
                                        ui.label(
                                            RichText::new(if has_net_ev {
                                                "Remote Ports:"
                                            } else {
                                                "Remote Ports (net_connect):"
                                            })
                                            .color(MUTED),
                                        );
                                        if ui
                                            .add(
                                                egui::TextEdit::singleline(ports_str)
                                                    .desired_width(140.0),
                                            )
                                            .changed()
                                        {
                                            editor.dirty = true;
                                        }
                                    });
                                    let mut cd_str = r
                                        .cooldown_secs
                                        .map(|v| v.to_string())
                                        .unwrap_or_default();
                                    ui.label(RichText::new("Cooldown (s):").color(MUTED));
                                    if ui
                                        .add(
                                            egui::TextEdit::singleline(&mut cd_str)
                                                .desired_width(48.0),
                                        )
                                        .changed()
                                    {
                                        r.cooldown_secs = cd_str.trim().parse::<u64>().ok();
                                        editor.dirty = true;
                                    }
                                    if ui
                                        .checkbox(
                                            &mut r.alert_if_cmdline_unavailable,
                                            "Alert if cmdline missing",
                                        )
                                        .changed()
                                    {
                                        editor.dirty = true;
                                    }
                                });
                            });
                        }
                    });
                ui.add_space(3.0);
            }

            if let Some(req) = request_destructive {
                editor.pending_destructive = Some(req);
            }
            if let Some(idx) = remove_rule_idx {
                editor.remove_rule(idx);
            }

            // Centered confirmation modal for destructive auto-actions (always visible regardless of scroll).
            if let Some((idx, act)) = editor.pending_destructive {
                let rule_id = editor
                    .draft_rules
                    .get(idx)
                    .map(|r| r.id.clone())
                    .unwrap_or_else(|| "rule".into());
                egui::Window::new("Confirm Destructive Auto-Action")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ui.ctx(), |ui| {
                        ui.label(format!(
                            "Enable destructive auto-action '{}' on rule '{}'?",
                            act.as_str(),
                            rule_id
                        ));
                        ui.label(
                            RichText::new("A broad glob or pattern could immediately affect live processes.")
                                .color(Color32::from_rgb(245, 170, 66))
                                .small(),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Confirm").color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(185, 45, 45)),
                                )
                                .clicked()
                            {
                                if let Some(r) = editor.draft_rules.get_mut(idx) {
                                    r.action = act;
                                    editor.dirty = true;
                                }
                                editor.pending_destructive = None;
                            }
                            if ui.button("Cancel").clicked() {
                                editor.pending_destructive = None;
                            }
                        });
                    });
            }

            // --- Active Dynamic WFP Network Cuts ---
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                ui.heading(format!(
                    "Active Dynamic WFP Network Cuts ({})",
                    summary.active_wfp_blocks.len()
                ));
                if ui
                    .add_enabled(
                        !summary.active_wfp_blocks.is_empty(),
                        egui::Button::new("Restore All Networks"),
                    )
                    .clicked()
                {
                    send_cmd(IpcCommand::RestoreAllNetworks);
                }
            });
            ui.label(
                RichText::new(
                    "Exe-wide outbound block (dynamic; auto-removed on exit, crash, or daemon kill)",
                )
                .color(MUTED)
                .small(),
            );
            ui.add_space(4.0);

            if summary.active_wfp_blocks.is_empty() {
                ui.label(RichText::new("No active network cuts.").color(MUTED));
            } else {
                egui::Grid::new("wfp_grid").striped(true).show(ui, |ui| {
                    ui.strong("Executable Path");
                    ui.strong("Filter V4");
                    ui.strong("Filter V6");
                    ui.strong("Added (UTC)");
                    ui.strong("Action");
                    ui.end_row();

                    for b in &summary.active_wfp_blocks {
                        ui.monospace(&b.exe_path);
                        ui.label(b.filter_id_v4.to_string());
                        ui.label(b.filter_id_v6.to_string());
                        ui.label(&b.added_at_utc);
                        if ui.button("Restore").clicked() {
                            send_cmd(IpcCommand::RestoreExeNetwork {
                                exe_path: PathBuf::from(&b.exe_path),
                            });
                        }
                        ui.end_row();
                    }
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_spaces_in_cmdline_lines() {
        let input = "iwr \n-enc \r\n add \n\n";
        assert_eq!(
            parse_lines_preserve_spaces(input),
            vec!["iwr ", "-enc ", " add "]
        );
    }

    #[test]
    fn adjust_expanded_idx_on_rule_removal() {
        assert_eq!(adjust_expanded_idx_on_remove(Some(2), 2), None);
        assert_eq!(adjust_expanded_idx_on_remove(Some(3), 1), Some(2));
        assert_eq!(adjust_expanded_idx_on_remove(Some(0), 2), Some(0));
        assert_eq!(adjust_expanded_idx_on_remove(None, 0), None);
    }

    #[test]
    fn rule_summary_text_handles_multibyte_utf8_safely() {
        let r = Rule {
            id: "utf8".into(),
            description: "تنبيه أمني مهم جداً — مراقبة الملفات الحساسة 🔒 في النظام عند القراءة والكتابة والتعديل".into(),
            enabled: true,
            events: vec!["file_read".into()],
            agents: Vec::new(),
            match_globs: Vec::new(),
            child_exe: Vec::new(),
            cmdline_contains: Vec::new(),
            remote_ports: Vec::new(),
            alert_if_cmdline_unavailable: false,
            severity: Severity::Critical,
            action: RuleAction::Alert,
            cooldown_secs: Some(5),
        };
        let s = rule_summary_text(&r);
        assert!(s.ends_with("..."));
    }
}
