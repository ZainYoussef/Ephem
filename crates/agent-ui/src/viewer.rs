//! On-demand remote `eframe`/`glow` Timeline viewer (`ephem.exe --viewer`).
//! Communicates with the lean headless tray daemon over a restricted local named pipe.
//! Closing this window exits the `--viewer` process cleanly, freeing 100% of OpenGL/ICD RAM.

use crate::viewer_rules::{render_rules_and_cuts_tab, RulesEditorState};
use agent_core::{
    AgentEvent, AgentSessionDto, AttributionQuality, BannerDto, Category, ConfigSummaryDto,
    EventPayload, FileOp, HealthSnapshotDto, IpcCommand, IpcRequest, IpcResponse, NetProtocol,
    ProcessNodeDto, SessionId, SessionStatus, Severity,
};
use crossbeam_channel::{bounded, Receiver, Sender};
use eframe::egui::{self, Color32, RichText, ViewportCommand};
use egui_extras::{Column, TableBuilder};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Timeline,
    RulesAndCuts,
    Diagnostics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorMode {
    Details,
    RawJson,
}

#[derive(Debug, Clone)]
struct PollParams {
    min_severity: Option<Severity>,
    categories: HashSet<Category>,
    session_id: Option<SessionId>,
    search_text: String,
    hide_unresolved: bool,
    force_full: bool,
}

impl Default for PollParams {
    fn default() -> Self {
        Self {
            min_severity: None,
            categories: HashSet::new(),
            session_id: None,
            search_text: String::new(),
            hide_unresolved: true,
            force_full: true,
        }
    }
}

#[derive(Debug, Clone)]
struct ViewerSnapshot {
    connected: bool,
    disconnect_error: Option<String>,
    store_len: usize,
    store_capacity: usize,
    alert_count: usize,
    active_sessions: usize,
    active_wfp_cuts: usize,
    sessions: Vec<AgentSessionDto>,
    nodes: Vec<ProcessNodeDto>,
    health: HealthSnapshotDto,
    banner: Option<BannerDto>,
    paused: bool,
    config_summary: ConfigSummaryDto,
    rows: Vec<AgentEvent>,
    rows_grew: bool,
    focus_requested: bool,
    version: u64,
}

impl Default for ViewerSnapshot {
    fn default() -> Self {
        Self {
            connected: true,
            disconnect_error: None,
            store_len: 0,
            store_capacity: 50_000,
            alert_count: 0,
            active_sessions: 0,
            active_wfp_cuts: 0,
            sessions: Vec::new(),
            nodes: Vec::new(),
            health: HealthSnapshotDto::default(),
            banner: None,
            paused: false,
            config_summary: ConfigSummaryDto::default(),
            rows: Vec::new(),
            rows_grew: false,
            focus_requested: false,
            version: 0,
        }
    }
}

pub struct EphemViewer {
    params_shared: Arc<Mutex<PollParams>>,
    snapshot_shared: Arc<Mutex<ViewerSnapshot>>,
    cmd_tx: Sender<IpcCommand>,
    stop_flag: Arc<AtomicBool>,
    tab: ActiveTab,
    inspector_mode: InspectorMode,
    selected_session: Option<SessionId>,
    selected_event_id: Option<u64>,
    min_severity: Option<Severity>,
    cat_filter: HashSet<Category>,
    search_text: String,
    hide_unresolved: bool,
    auto_scroll: bool,
    pending_scroll_to_bottom: bool,
    confirm_kill_all: bool,
    rules_editor: RulesEditorState,
    local_snapshot: ViewerSnapshot,
    viewer_rss_mb: f64,
    last_rss_check: Instant,
}

impl EphemViewer {
    fn new(
        params_shared: Arc<Mutex<PollParams>>,
        snapshot_shared: Arc<Mutex<ViewerSnapshot>>,
        cmd_tx: Sender<IpcCommand>,
        stop_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            params_shared,
            snapshot_shared,
            cmd_tx,
            stop_flag,
            tab: ActiveTab::Timeline,
            inspector_mode: InspectorMode::Details,
            selected_session: None,
            selected_event_id: None,
            min_severity: None,
            cat_filter: HashSet::new(),
            search_text: String::new(),
            hide_unresolved: true,
            auto_scroll: true,
            pending_scroll_to_bottom: false,
            confirm_kill_all: false,
            rules_editor: RulesEditorState::default(),
            local_snapshot: ViewerSnapshot::default(),
            viewer_rss_mb: sample_self_rss_mb(),
            last_rss_check: Instant::now(),
        }
    }

    fn send_cmd(&self, cmd: IpcCommand) {
        let _ = self.cmd_tx.try_send(cmd);
    }

    fn push_filter_params(&self, force_full: bool) {
        let mut p = self.params_shared.lock();
        p.min_severity = self.min_severity;
        p.categories = self.cat_filter.clone();
        p.session_id = self.selected_session;
        p.search_text = self.search_text.trim().to_string();
        p.hide_unresolved = self.hide_unresolved;
        if force_full {
            p.force_full = true;
        }
    }

    fn pull_snapshot(&mut self, ctx: &egui::Context) {
        let mut shared = self.snapshot_shared.lock();
        if shared.focus_requested {
            shared.focus_requested = false;
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
        }
        if shared.version != self.local_snapshot.version {
            if self.auto_scroll && shared.rows_grew {
                self.pending_scroll_to_bottom = true;
            }
            shared.rows_grew = false;
            self.local_snapshot = shared.clone();
        }
    }
}

impl Drop for EphemViewer {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
    }
}

impl eframe::App for EphemViewer {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.pull_snapshot(ctx);
        if self.last_rss_check.elapsed() >= Duration::from_secs(2) {
            self.viewer_rss_mb = sample_self_rss_mb();
            self.last_rss_check = Instant::now();
        }

        let snap = self.local_snapshot.clone();
        let daemon_rss_mb = snap.health.working_set_bytes as f64 / (1024.0 * 1024.0);

        // Top status bar showing BOTH Daemon RAM and Viewer RAM explicitly.
        egui::TopBottomPanel::top("top_status").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                let frozen_count = snap
                    .sessions
                    .iter()
                    .filter(|s| s.live_count > 0 && s.status == SessionStatus::Frozen)
                    .count();
                let (badge, color) = if !snap.connected {
                    ("DAEMON DISCONNECTED".to_string(), Color32::from_rgb(240, 70, 70))
                } else if snap.active_wfp_cuts > 0 {
                    ("NETWORK CUT ACTIVE".to_string(), Color32::from_rgb(230, 60, 60))
                } else if snap.paused {
                    ("PAUSED".to_string(), Color32::GRAY)
                } else if frozen_count > 0 {
                    (
                        format!("{frozen_count} FROZEN"),
                        Color32::from_rgb(245, 175, 40),
                    )
                } else {
                    ("MONITORING".to_string(), Color32::from_rgb(40, 190, 90))
                };
                ui.label(RichText::new(badge.as_str()).color(color).strong());
                ui.separator();
                ui.label(format!("Agents: {}", snap.active_sessions));
                ui.label(format!("Events: {}/{}", snap.store_len, snap.store_capacity));
                ui.label(format!("Lost: {}", snap.health.events_lost));
                ui.label(format!("Drop: {}", snap.health.channel_dropped));
                ui.label(format!(
                    "Daemon RAM: {:.1} MB | Viewer: {:.1} MB",
                    daemon_rss_mb, self.viewer_rss_mb
                ));
                ui.label(format!("CPU: {:.1}%", snap.health.cpu_percent));
            });

            if let Some(err) = &snap.disconnect_error {
                egui::Frame::none()
                    .fill(Color32::from_rgb(150, 40, 40))
                    .inner_margin(4.0)
                    .show(ui, |ui| {
                        ui.label(RichText::new(err).color(Color32::WHITE));
                    });
            } else if let Some(banner) = &snap.banner {
                let bg = if banner.is_error {
                    Color32::from_rgb(150, 40, 40)
                } else {
                    Color32::from_rgb(40, 90, 140)
                };
                egui::Frame::none()
                    .fill(bg)
                    .inner_margin(4.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&banner.message).color(Color32::WHITE));
                            if ui.small_button("Dismiss").clicked() {
                                self.send_cmd(IpcCommand::DismissBanner);
                            }
                        });
                    });
            }

            ui.horizontal(|ui| {
                let timeline_label = if snap.alert_count > 0 {
                    format!("Timeline ({} alerts)", snap.alert_count)
                } else {
                    "Timeline".to_string()
                };
                ui.selectable_value(&mut self.tab, ActiveTab::Timeline, timeline_label);
                let rules_label = if snap.active_wfp_cuts > 0 {
                    RichText::new(format!("Rules & Network Cuts ({})", snap.active_wfp_cuts))
                        .color(Color32::from_rgb(248, 100, 100))
                        .strong()
                } else {
                    RichText::new("Rules & Network Cuts")
                };
                ui.selectable_value(&mut self.tab, ActiveTab::RulesAndCuts, rules_label);
                ui.selectable_value(
                    &mut self.tab,
                    ActiveTab::Diagnostics,
                    "Diagnostics & Self-Test",
                );
            });
        });

        match self.tab {
            ActiveTab::Timeline => self.render_timeline(ctx),
            ActiveTab::RulesAndCuts => {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let tx = self.cmd_tx.clone();
                    render_rules_and_cuts_tab(
                        ui,
                        &self.local_snapshot.config_summary,
                        &mut self.rules_editor,
                        move |c| {
                            let _ = tx.try_send(c);
                        },
                    );
                });
            }
            ActiveTab::Diagnostics => {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let h = &self.local_snapshot.health;
                    let cfg = &self.local_snapshot.config_summary;
                    ui.heading("Diagnostics & Self-Test");
                    ui.add_space(4.0);
                    egui::Grid::new("diag_grid").striped(true).show(ui, |ui| {
                        ui.label("Daemon RAM:");
                        ui.monospace(format!("{daemon_rss_mb:.1} MB"));
                        ui.end_row();
                        ui.label("Viewer RAM (exits on close):");
                        ui.monospace(format!("{:.1} MB", self.viewer_rss_mb));
                        ui.end_row();
                        ui.label("ETW EventsLost:");
                        ui.monospace(h.events_lost.to_string());
                        ui.end_row();
                        ui.label("ETW RealTimeBuffersLost:");
                        ui.monospace(h.buffers_lost.to_string());
                        ui.end_row();
                        ui.label("Channel dropped:");
                        ui.monospace(h.channel_dropped.to_string());
                        ui.end_row();
                        ui.label("Decode errors:");
                        ui.monospace(h.decode_errors.to_string());
                        ui.end_row();
                        ui.label("Cmdline unavailable (tracked):");
                        ui.monospace(h.cmdline_missing_count.to_string());
                        ui.end_row();
                        ui.label("Global hotkey registered:");
                        ui.monospace(cfg.hotkey_registered.to_string());
                        ui.end_row();
                        ui.label("Opt-in synthetic mouse hook:");
                        ui.monospace(if cfg.mouse_hook_enabled {
                            "ON (best-effort correlation)"
                        } else {
                            "OFF (default)"
                        });
                        ui.end_row();
                    });
                    ui.add_space(10.0);
                    if ui.button("Launch Safe Self-Test (%TEMP% sandbox)").clicked() {
                        self.send_cmd(IpcCommand::LaunchSelfTest);
                    }
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(
                            "Honest Scope: Ephem is a user-space detect, trace, and isolate tool. \
                             WFP AppId blocks apply exe-wide. DNS & synthetic mouse attributions are best-effort.",
                        )
                        .weak(),
                    );
                });
            }
        }

        if self.confirm_kill_all {
            egui::Window::new("Confirm Kill All")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("Terminate all active tracked AI agent process trees?");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Kill All Active").color(Color32::WHITE),
                                )
                                .fill(Color32::from_rgb(190, 40, 40)),
                            )
                            .clicked()
                        {
                            self.send_cmd(IpcCommand::KillAll);
                            self.confirm_kill_all = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_kill_all = false;
                        }
                    });
                });
        }

        ctx.request_repaint_after(Duration::from_millis(300));
    }
}

impl EphemViewer {
    fn render_timeline(&mut self, ctx: &egui::Context) {
        // Left panel: Process Tree sessions with color-coded status pills
        egui::SidePanel::left("sessions_panel")
            .resizable(true)
            .default_width(250.0)
            .min_width(210.0)
            .max_width(420.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("AI Agents");
                    if ui.small_button("All").clicked() {
                        self.selected_session = None;
                        self.push_filter_params(true);
                    }
                    if ui.small_button("Clear Exited").clicked() {
                        self.send_cmd(IpcCommand::ClearExited);
                        self.push_filter_params(true);
                    }
                });
                ui.separator();

                // Reserve the panic control strip BEFORE the ScrollArea so long process trees
                // never push FREEZE ALL / KILL ALL off-screen.
                // Use `ui.columns(2, ...)` so button sizing NEVER feeds back into SidePanel width.
                egui::TopBottomPanel::bottom("sidebar_panic_controls")
                    .show_separator_line(true)
                    .resizable(false)
                    .show_inside(ui, |ui| {
                        ui.add_space(4.0);
                        ui.label(RichText::new("Panic Controls").weak().small());
                        ui.add_space(2.0);
                        ui.columns(2, |cols| {
                            let any_frozen = self
                                .local_snapshot
                                .sessions
                                .iter()
                                .any(|s| s.live_count > 0 && s.status == SessionStatus::Frozen);
                            if any_frozen {
                                if cols[0]
                                    .add_sized(
                                        [cols[0].available_width(), 26.0],
                                        egui::Button::new(
                                            RichText::new("RESUME ALL")
                                                .color(Color32::WHITE)
                                                .small()
                                                .strong(),
                                        )
                                        .fill(Color32::from_rgb(35, 145, 90)),
                                    )
                                    .on_hover_text("Resume all frozen AI agent process trees")
                                    .clicked()
                                {
                                    self.send_cmd(IpcCommand::ResumeAll);
                                }
                            } else if cols[0]
                                .add_sized(
                                    [cols[0].available_width(), 26.0],
                                    egui::Button::new(
                                        RichText::new("FREEZE ALL")
                                            .color(Color32::BLACK)
                                            .small()
                                            .strong(),
                                    )
                                    .fill(Color32::from_rgb(245, 175, 40)),
                                )
                                .on_hover_text("Suspend all active tracked AI agent process trees")
                                .clicked()
                            {
                                self.send_cmd(IpcCommand::FreezeAll);
                            }
                            if cols[1]
                                .add_sized(
                                    [cols[1].available_width(), 26.0],
                                    egui::Button::new(
                                        RichText::new("KILL ALL")
                                            .color(Color32::WHITE)
                                            .small()
                                            .strong(),
                                    )
                                    .fill(Color32::from_rgb(190, 40, 40)),
                                )
                                .on_hover_text("Terminate all active tracked AI agent process trees")
                                .clicked()
                            {
                                self.confirm_kill_all = true;
                            }
                        });
                        ui.add_space(2.0);
                    });

                if self.local_snapshot.sessions.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new("No active agents detected yet.").weak());
                    ui.label(
                        RichText::new("Start Claude Code, Codex, Aider, Antigravity, or run the safe self-test.")
                            .weak()
                            .small(),
                    );
                } else {
                    let sessions = self.local_snapshot.sessions.clone();
                    let all_nodes = self.local_snapshot.nodes.clone();
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for s in sessions {
                            let nodes: Vec<&ProcessNodeDto> = all_nodes
                                .iter()
                                .filter(|n| n.session_id == s.session_id)
                                .collect();
                            let root_exe = nodes
                                .iter()
                                .find(|n| n.depth == 0)
                                .map(|n| n.exe_path.clone());
                            let (pill, pill_color) = status_badge(s.status);
                            let selected = self.selected_session == Some(s.session_id);
                            let resp = ui.horizontal(|ui| {
                                let r = ui.selectable_label(selected, &s.agent_name);
                                ui.label(RichText::new(pill).color(pill_color).small().strong());
                                r
                            });
                            if resp.inner.clicked() {
                                self.selected_session = Some(s.session_id);
                                self.push_filter_params(true);
                            }
                            resp.inner.context_menu(|ui| {
                                if ui.button("Freeze Tree").clicked() {
                                    self.send_cmd(IpcCommand::FreezeSession {
                                        session_id: s.session_id,
                                    });
                                    ui.close_menu();
                                }
                                if ui.button("Resume Tree").clicked() {
                                    self.send_cmd(IpcCommand::ResumeSession {
                                        session_id: s.session_id,
                                    });
                                    ui.close_menu();
                                }
                                if ui.button("Kill Tree").clicked() {
                                    self.send_cmd(IpcCommand::KillSession {
                                        session_id: s.session_id,
                                    });
                                    ui.close_menu();
                                }
                                if let Some(ref exe) = root_exe {
                                    ui.separator();
                                    let exe_name = basename(exe);
                                    let cut_label =
                                        if agent_control::is_shared_runtime_exe(exe_name) {
                                            format!(
                                                "Cut {exe_name} Network (exe-wide! shared runtime)"
                                            )
                                        } else {
                                            format!("Cut {exe_name} Network (exe-wide)")
                                        };
                                    if ui.button(cut_label).clicked() {
                                        self.send_cmd(IpcCommand::CutExeNetwork {
                                            exe_path: std::path::PathBuf::from(exe),
                                        });
                                        ui.close_menu();
                                    }
                                    if ui.button(format!("Restore {exe_name} Network")).clicked() {
                                        self.send_cmd(IpcCommand::RestoreExeNetwork {
                                            exe_path: std::path::PathBuf::from(exe),
                                        });
                                        ui.close_menu();
                                    }
                                }
                            });

                            for node in nodes {
                                let indent = "  ".repeat((node.depth as usize + 1).min(6));
                                let live_tag = if node.live { "" } else { " [exited]" };
                                let node_label =
                                    format!("{indent}• {} ({}){live_tag}", node.exe_name, node.pid);
                                let n_resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(node_label).small().color(if node.live {
                                            Color32::LIGHT_GRAY
                                        } else {
                                            Color32::GRAY
                                        }),
                                    )
                                    .sense(egui::Sense::click()),
                                );
                                n_resp.context_menu(|ui| {
                                    let cut_label =
                                        if agent_control::is_shared_runtime_exe(&node.exe_name) {
                                            format!(
                                                "Cut {} Network (exe-wide! shared runtime)",
                                                node.exe_name
                                            )
                                        } else {
                                            format!("Cut {} Network (exe-wide)", node.exe_name)
                                        };
                                    if ui.button(cut_label).clicked() {
                                        self.send_cmd(IpcCommand::CutExeNetwork {
                                            exe_path: std::path::PathBuf::from(&node.exe_path),
                                        });
                                        ui.close_menu();
                                    }
                                    if ui
                                        .button(format!("Restore {} Network", node.exe_name))
                                        .clicked()
                                    {
                                        self.send_cmd(IpcCommand::RestoreExeNetwork {
                                            exe_path: std::path::PathBuf::from(&node.exe_path),
                                        });
                                        ui.close_menu();
                                    }
                                });
                            }
                        }
                    });
                }
            });

        // Bottom inspector
        egui::TopBottomPanel::bottom("inspector_panel")
            .resizable(true)
            .default_height(165.0)
            .min_height(100.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("Event Details");
                    ui.selectable_value(
                        &mut self.inspector_mode,
                        InspectorMode::Details,
                        "Summary",
                    );
                    ui.selectable_value(
                        &mut self.inspector_mode,
                        InspectorMode::RawJson,
                        "Raw JSON",
                    );
                });
                ui.separator();

                if let Some(sel_id) = self.selected_event_id {
                    if let Some(ev) = self.local_snapshot.rows.iter().find(|r| r.id == sel_id) {
                        match self.inspector_mode {
                            InspectorMode::Details => render_friendly_details(ui, ev),
                            InspectorMode::RawJson => {
                                if let Ok(pretty) = serde_json::to_string_pretty(ev) {
                                    if ui.small_button("Copy JSON").clicked() {
                                        ui.output_mut(|o| o.copied_text = pretty.clone());
                                    }
                                    egui::ScrollArea::both()
                                        .id_salt("inspector_raw_json")
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            ui.monospace(pretty);
                                        });
                                }
                            }
                        }
                    } else {
                        ui.label(
                            RichText::new(
                                "Selected event is hidden by the current filter or scrolled out of view.",
                            )
                            .weak(),
                        );
                    }
                } else {
                    ui.label(
                        RichText::new("Click any row above to see plain-English details, full path, and attribution.")
                            .weak(),
                    );
                }
            });

        // Center virtualized table
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Search:");
                if ui.text_edit_singleline(&mut self.search_text).changed() {
                    self.push_filter_params(true);
                }
                if ui
                    .checkbox(&mut self.hide_unresolved, "Hide [unresolved]")
                    .on_hover_text("Hide low-level pre-opened kernel handle reads (still saved in JSONL)")
                    .changed()
                {
                    self.push_filter_params(true);
                }
                ui.checkbox(&mut self.auto_scroll, "Auto-scroll");
                if ui.button("Clear View").clicked() {
                    self.selected_event_id = None;
                    self.local_snapshot.rows.clear();
                    self.snapshot_shared.lock().rows.clear();
                    self.send_cmd(IpcCommand::ClearView);
                    self.push_filter_params(true);
                }
                if ui.button("Export JSONL").clicked() {
                    // Keep rfd Save dialog parented inside the viewer process.
                    if let Some(p) = rfd::FileDialog::new()
                        .set_file_name("ephem-export.jsonl")
                        .add_filter("JSONL", &["jsonl"])
                        .save_file()
                    {
                        self.send_cmd(IpcCommand::ExportJsonl { path: p });
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Sev:");
                for (label, sev, tip) in [
                    ("All", None, "Show all severities"),
                    ("Critical", Some(Severity::Critical), "Show Critical alerts only"),
                    ("High+", Some(Severity::High), "Show High and Critical events"),
                    ("Med+", Some(Severity::Medium), "Show Medium, High, and Critical events"),
                ] {
                    if ui
                        .selectable_label(self.min_severity == sev, label)
                        .on_hover_text(tip)
                        .clicked()
                    {
                        self.min_severity = sev;
                        self.push_filter_params(true);
                    }
                }
                ui.separator();
                ui.label("Cat:");
                for (label, cat) in [
                    ("PROC", Category::Process),
                    ("FILE", Category::File),
                    ("NET", Category::Network),
                    ("INPUT", Category::Input),
                    ("CTRL", Category::Control),
                    ("ALERT", Category::Alert),
                ] {
                    let active = self.cat_filter.contains(&cat);
                    if ui.selectable_label(active, label).clicked() {
                        if active {
                            self.cat_filter.remove(&cat);
                        } else {
                            self.cat_filter.insert(cat);
                        }
                        self.push_filter_params(true);
                    }
                }
            });
            ui.separator();

            if self.local_snapshot.rows.is_empty() {
                let filters_active = self.min_severity.is_some()
                    || !self.cat_filter.is_empty()
                    || self.selected_session.is_some()
                    || !self.search_text.trim().is_empty();
                ui.add_space(40.0);
                ui.vertical_centered(|ui| {
                    ui.heading("Watching for AI Agent Activity");
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(if filters_active {
                            "No events match the current filters."
                        } else {
                            "No matching events yet. Start an agent or run the safe %TEMP% self-test to see Ephem in action."
                        })
                        .weak(),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if filters_active && ui.button("Reset Filters").clicked() {
                            self.min_severity = None;
                            self.cat_filter.clear();
                            self.selected_session = None;
                            self.search_text.clear();
                            self.push_filter_params(true);
                        }
                        if ui.button("Run Safe Self-Test").clicked() {
                            self.send_cmd(IpcCommand::LaunchSelfTest);
                        }
                    });
                });
                return;
            }

            let mut table = TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .column(Column::initial(80.0))
                .column(Column::initial(65.0))
                .column(Column::initial(60.0))
                .column(Column::initial(125.0))
                .column(Column::initial(55.0))
                .column(Column::remainder());

            if self.pending_scroll_to_bottom && !self.local_snapshot.rows.is_empty() {
                table = table.scroll_to_row(
                    self.local_snapshot.rows.len() - 1,
                    Some(egui::Align::BOTTOM),
                );
                self.pending_scroll_to_bottom = false;
            }

            table
                .header(22.0, |mut header| {
                    header.col(|ui| {
                        ui.strong("Time");
                    });
                    header.col(|ui| {
                        ui.strong("Level");
                    });
                    header.col(|ui| {
                        ui.strong("Type");
                    });
                    header.col(|ui| {
                        ui.strong("App");
                    });
                    header.col(|ui| {
                        ui.strong("PID");
                    });
                    header.col(|ui| {
                        ui.strong("What Happened");
                    });
                })
                .body(|body| {
                    body.rows(20.0, self.local_snapshot.rows.len(), |mut row| {
                        let ev = &self.local_snapshot.rows[row.index()];
                        let short_time = ev
                            .timestamp_utc
                            .split('T')
                            .nth(1)
                            .and_then(|s| s.split('.').next())
                            .unwrap_or(&ev.timestamp_utc);
                        row.col(|ui| {
                            if ui
                                .selectable_label(self.selected_event_id == Some(ev.id), short_time)
                                .on_hover_text(&ev.timestamp_utc)
                                .clicked()
                            {
                                self.selected_event_id = Some(ev.id);
                            }
                        });
                        row.col(|ui| {
                            let c = match ev.severity {
                                Severity::Critical => Color32::from_rgb(245, 80, 80),
                                Severity::High => Color32::from_rgb(245, 165, 50),
                                Severity::Medium => Color32::from_rgb(235, 215, 75),
                                _ => Color32::LIGHT_GRAY,
                            };
                            ui.label(
                                RichText::new(ev.severity.as_str().to_uppercase())
                                    .color(c)
                                    .small(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(ev.category.as_str());
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(ev.exe_name.as_deref().unwrap_or("-")).truncate(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(
                                ev.pid
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "-".into()),
                            );
                        });
                        row.col(|ui| {
                            let summary = friendly_summary(ev).replace(['\r', '\n'], " ");
                            ui.add(egui::Label::new(summary).truncate());
                        });
                    });
                });
        });
    }
}

fn status_badge(status: SessionStatus) -> (&'static str, Color32) {
    match status {
        SessionStatus::Active => ("ACTIVE", Color32::from_rgb(50, 200, 100)),
        SessionStatus::Frozen => ("FROZEN", Color32::from_rgb(245, 175, 40)),
        SessionStatus::Isolating => ("ISOLATING", Color32::from_rgb(245, 140, 40)),
        SessionStatus::Killed => ("KILLED", Color32::from_rgb(240, 70, 70)),
        SessionStatus::Exited => ("EXITED", Color32::GRAY),
    }
}

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn friendly_summary(ev: &AgentEvent) -> String {
    match &ev.payload {
        EventPayload::ProcessStart {
            exe_name,
            agent_name,
            seeded,
            ..
        } => {
            if *seeded {
                format!("Tracking running {exe_name} ({agent_name})")
            } else {
                format!("Started {exe_name} ({agent_name})")
            }
        }
        EventPayload::ProcessExit {
            exit_code,
            runtime_ms,
            ..
        } => {
            let name = ev.exe_name.as_deref().unwrap_or("process");
            format!("{name} exited (code {exit_code}, {runtime_ms} ms)")
        }
        EventPayload::FileAccess {
            op,
            path,
            bytes_approx,
            unresolved_handle,
            ..
        } => {
            if *unresolved_handle {
                return format!("{op:?} pre-opened handle ({bytes_approx} B)");
            }
            let verb = match op {
                FileOp::Read => "Read",
                FileOp::Write => "Wrote",
                FileOp::Create => "Created",
                FileOp::Delete => "Deleted",
                FileOp::Rename => "Renamed",
                FileOp::QueryInfo => "Inspected",
                FileOp::SetInfo => "Modified info on",
            };
            let file = basename(path);
            if *bytes_approx > 0 {
                format!("{verb} {file} ({bytes_approx} B)")
            } else {
                format!("{verb} {file}")
            }
        }
        EventPayload::NetConnect {
            protocol,
            remote_ip,
            remote_port,
            best_effort_domain,
            seeded,
            ..
        } => {
            let proto = match protocol {
                NetProtocol::Tcp if *remote_port == 443 => "HTTPS",
                NetProtocol::Tcp if *remote_port == 80 => "HTTP",
                NetProtocol::Tcp => "TCP",
                NetProtocol::Udp => "UDP",
            };
            let dest = best_effort_domain
                .as_deref()
                .map(|d| format!("{d} ({remote_ip})"))
                .unwrap_or_else(|| format!("{remote_ip}:{remote_port}"));
            if *remote_ip == "127.0.0.1" || *remote_ip == "::1" {
                format!("Local IPC {remote_ip}:{remote_port}")
            } else if *seeded {
                format!("Open {proto} -> {dest}")
            } else {
                format!("Connected {proto} -> {dest}")
            }
        }
        EventPayload::Alert {
            description,
            matched_pattern,
            suppressed_repeats,
            ..
        } => {
            let pat = matched_pattern
                .as_deref()
                .map(|p| format!(" ({p})"))
                .unwrap_or_default();
            if *suppressed_repeats > 0 {
                format!("{description}{pat} (+{suppressed_repeats} repeats)")
            } else {
                format!("{description}{pat}")
            }
        }
        EventPayload::SyntheticInput { button, x, y, .. } => {
            format!("Injected {button} click at ({x}, {y})")
        }
        _ => ev.payload.summary(),
    }
}

fn attribution_label(attr: AttributionQuality) -> &'static str {
    match attr {
        AttributionQuality::Exact => "Exact (ETW kernel PID)",
        AttributionQuality::BestEffortDnsCache => "Best-effort (shared DNS cache)",
        AttributionQuality::BestEffortSyntheticInput => "Best-effort (synthetic input hook)",
        AttributionQuality::SeededSnapshot => "Startup snapshot (already running)",
        AttributionQuality::UnresolvedHandle => "Unresolved pre-opened handle",
    }
}

fn render_friendly_details(ui: &mut egui::Ui, ev: &AgentEvent) {
    let avail_w = (ui.available_width() - 140.0).max(160.0);
    egui::ScrollArea::vertical()
        .id_salt("inspector_details_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("inspector_grid")
                .num_columns(2)
                .striped(true)
                .spacing([12.0, 4.0])
                .max_col_width(avail_w)
                .show(ui, |ui| {
                    ui.strong("Summary:");
                    ui.add(egui::Label::new(friendly_summary(ev)).wrap());
                    ui.end_row();
                    ui.strong("Time (UTC):");
                    ui.add(egui::Label::new(RichText::new(&ev.timestamp_utc).monospace()).wrap());
                    ui.end_row();
                    ui.strong("Attribution:");
                    ui.add(egui::Label::new(attribution_label(ev.attribution)).wrap());
                    ui.end_row();

                    match &ev.payload {
                        EventPayload::ProcessStart {
                            exe_path, cmdline, ..
                        } => {
                            ui.strong("Executable:");
                            ui.add(egui::Label::new(RichText::new(exe_path).monospace()).wrap());
                            ui.end_row();
                            ui.strong("Command:");
                            ui.add(
                                egui::Label::new(
                                    RichText::new(cmdline.as_deref().unwrap_or("<unavailable>"))
                                        .monospace(),
                                )
                                .wrap(),
                            );
                            ui.end_row();
                        }
                        EventPayload::FileAccess { path, .. } => {
                            ui.strong("Full Path:");
                            ui.horizontal_wrapped(|ui| {
                                ui.add(egui::Label::new(RichText::new(path).monospace()).wrap());
                                #[cfg(windows)]
                                if !path.starts_with("<unresolved")
                                    && ui.small_button("Open Folder").clicked()
                                {
                                    let _ = std::process::Command::new("explorer.exe")
                                        .arg(format!("/select,{path}"))
                                        .spawn();
                                }
                            });
                            ui.end_row();
                        }
                        EventPayload::NetConnect {
                            local_ip,
                            local_port,
                            remote_ip,
                            remote_port,
                            best_effort_domain,
                            ..
                        } => {
                            ui.strong("Connection:");
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{local_ip}:{local_port} -> {remote_ip}:{remote_port}"
                                    ))
                                    .monospace(),
                                )
                                .wrap(),
                            );
                            ui.end_row();
                            if let Some(d) = best_effort_domain {
                                ui.strong("Domain (best-effort):");
                                ui.add(egui::Label::new(RichText::new(d).monospace()).wrap());
                                ui.end_row();
                            }
                        }
                        EventPayload::Alert {
                            rule_id,
                            matched_pattern,
                            action_taken,
                            ..
                        } => {
                            ui.strong("Rule Matched:");
                            ui.add(egui::Label::new(RichText::new(rule_id).monospace()).wrap());
                            ui.end_row();
                            if let Some(p) = matched_pattern {
                                ui.strong("Pattern:");
                                ui.add(egui::Label::new(RichText::new(p).monospace()).wrap());
                                ui.end_row();
                            }
                            ui.strong("Action:");
                            ui.add(
                                egui::Label::new(RichText::new(action_taken).monospace()).wrap(),
                            );
                            ui.end_row();
                        }
                        _ => {}
                    }
                });
        });
}

#[cfg(windows)]
fn sample_self_rss_mb() -> f64 {
    use std::mem::size_of;
    use windows::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: Querying current process memory counters into valid struct.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) }.as_bool() {
        pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)
    } else {
        0.0
    }
}

#[cfg(not(windows))]
fn sample_self_rss_mb() -> f64 {
    0.0
}

#[cfg(windows)]
fn spawn_ipc_poll_thread(
    mut client: crate::ipc_win::win::IpcClient,
    params_shared: Arc<Mutex<PollParams>>,
    snapshot_shared: Arc<Mutex<ViewerSnapshot>>,
    cmd_rx: Receiver<IpcCommand>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = std::thread::Builder::new()
        .name("ephem-viewer-ipc".into())
        .spawn(move || {
            let mut last_store_version = u64::MAX;
            let mut since_event_id = 0u64;
            let mut last_cfg_poll = Instant::now() - Duration::from_secs(5);

            while !stop_flag.load(Ordering::Relaxed) {
                // Drain any pending user commands first.
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match client.request(&IpcRequest::Command(cmd)) {
                        Ok(IpcResponse::Ack {
                            ok: false,
                            message,
                        }) => {
                            let mut s = snapshot_shared.lock();
                            s.banner = Some(BannerDto {
                                seq: s.banner.as_ref().map_or(1, |b| b.seq + 1),
                                message: message.unwrap_or_else(|| {
                                    "Command rejected by Ephem daemon.".into()
                                }),
                                is_error: true,
                            });
                            s.version = s.version.wrapping_add(1);
                        }
                        Ok(_) => {}
                        Err(_) => {
                            let mut s = snapshot_shared.lock();
                            s.connected = false;
                            s.disconnect_error = Some(
                                "Lost connection to Ephem daemon. Close this window to exit."
                                    .into(),
                            );
                            s.version = s.version.wrapping_add(1);
                            return;
                        }
                    }
                    last_cfg_poll = Instant::now() - Duration::from_secs(5);
                }

                // Periodically refresh config/rules/WFP summary.
                if last_cfg_poll.elapsed() >= Duration::from_secs(2) {
                    if let Ok(IpcResponse::ConfigSummary(cfg)) =
                        client.request(&IpcRequest::GetConfigSummary)
                    {
                        let mut s = snapshot_shared.lock();
                        s.config_summary = cfg;
                        s.version = s.version.wrapping_add(1);
                    }
                    last_cfg_poll = Instant::now();
                }

                let params = {
                    let mut p = params_shared.lock();
                    let cloned = p.clone();
                    p.force_full = false;
                    cloned
                };
                if params.force_full {
                    since_event_id = 0;
                    last_store_version = u64::MAX;
                }

                let req = IpcRequest::PollDelta {
                    since_event_id,
                    last_store_version,
                    min_severity: params.min_severity,
                    categories: params.categories,
                    session_id: params.session_id,
                    search_text: if params.search_text.is_empty() {
                        None
                    } else {
                        Some(params.search_text)
                    },
                    hide_unresolved: params.hide_unresolved,
                    force_full: params.force_full,
                };

                match client.request(&req) {
                    Ok(IpcResponse::Unchanged {
                        store_version,
                        store_len,
                        store_capacity,
                        active_sessions,
                        active_wfp_cuts,
                        health,
                        banner,
                        paused,
                        focus_requested,
                    }) => {
                        last_store_version = store_version;
                        let mut s = snapshot_shared.lock();
                        s.connected = true;
                        s.store_len = store_len;
                        s.store_capacity = store_capacity;
                        s.active_sessions = active_sessions;
                        s.active_wfp_cuts = active_wfp_cuts;
                        s.health = health;
                        s.banner = banner;
                        s.paused = paused;
                        if focus_requested {
                            s.focus_requested = true;
                        }
                        s.version = s.version.wrapping_add(1);
                    }
                    Ok(IpcResponse::Delta {
                        reset_rows,
                        store_version,
                        store_len,
                        store_capacity,
                        alert_count,
                        active_sessions,
                        active_wfp_cuts,
                        sessions,
                        nodes,
                        health,
                        banner,
                        paused,
                        focus_requested,
                        events,
                    }) => {
                        last_store_version = store_version;
                        let mut s = snapshot_shared.lock();
                        let prev_len = s.rows.len();
                        if reset_rows {
                            s.rows = events;
                        } else {
                            s.rows.extend(events);
                            if s.rows.len() > 5_000 {
                                let drain = s.rows.len() - 5_000;
                                s.rows.drain(..drain);
                            }
                        }
                        s.rows.sort_by_key(|ev| (ev.timestamp_100ns, ev.id));
                        if let Some(max_id) = s.rows.iter().map(|e| e.id).max() {
                            since_event_id = since_event_id.max(max_id);
                        }
                        s.rows_grew = s.rows.len() > prev_len;
                        s.connected = true;
                        s.store_len = store_len;
                        s.store_capacity = store_capacity;
                        s.alert_count = alert_count;
                        s.active_sessions = active_sessions;
                        s.active_wfp_cuts = active_wfp_cuts;
                        s.sessions = sessions;
                        s.nodes = nodes;
                        s.health = health;
                        s.banner = banner;
                        s.paused = paused;
                        if focus_requested {
                            s.focus_requested = true;
                        }
                        s.version = s.version.wrapping_add(1);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let mut s = snapshot_shared.lock();
                        s.connected = false;
                        s.disconnect_error = Some(format!(
                            "Daemon disconnected ({e}). Close this window to exit."
                        ));
                        s.version = s.version.wrapping_add(1);
                        return;
                    }
                }

                std::thread::sleep(Duration::from_millis(250));
            }
        });
}

#[cfg(windows)]
pub fn run_remote_viewer_loop(client: crate::ipc_win::win::IpcClient) -> eframe::Result<()> {
    let params_shared = Arc::new(Mutex::new(PollParams::default()));
    let snapshot_shared = Arc::new(Mutex::new(ViewerSnapshot::default()));
    let (cmd_tx, cmd_rx) = bounded::<IpcCommand>(64);
    let stop_flag = Arc::new(AtomicBool::new(false));

    spawn_ipc_poll_thread(
        client,
        Arc::clone(&params_shared),
        Arc::clone(&snapshot_shared),
        cmd_rx,
        Arc::clone(&stop_flag),
    );

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Ephem v0.1 — AI Agent Monitor")
            .with_inner_size([1180.0, 720.0])
            .with_visible(true),
        ..Default::default()
    };
    let stop_after = Arc::clone(&stop_flag);
    let res = eframe::run_native(
        "Ephem v0.1",
        options,
        Box::new(move |_cc| {
            Ok(Box::new(EphemViewer::new(
                params_shared,
                snapshot_shared,
                cmd_tx,
                stop_flag,
            )))
        }),
    );
    stop_after.store(true, Ordering::Release);
    res
}
