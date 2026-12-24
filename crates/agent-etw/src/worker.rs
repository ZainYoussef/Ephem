//! Priority-biased router worker (`proc_tx` ahead of `raw_tx`).
//! Handles Process trees, FileObjectCache + DosDeviceMap, 1s Read/Write coalescing,
//! DNS-Client best-effort correlation, UDP aggregation, RulesEngine alerts, and JSONL export.

use crate::decoder::{EtwCounters, RawFileKind, RawProcEvent, RawTelemetryEvent};
use agent_core::{
    normalize_windows_path, parse_dns_query_results, AgentEvent, AgentMatcher, AppConfig,
    AttributionQuality, BoundedEventStore, DnsCache, DosDeviceMap, EventPayload, FileObjectCache,
    FileOp, JsonlExporter, NetProtocol, ProcessStartInput, ProcessTreeTracker,
    RulesEngine, SessionProcessId, Severity,
};
use arc_swap::ArcSwap;
use crossbeam_channel::{select_biased, Receiver};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type EventSink = Arc<dyn Fn(&AgentEvent) + Send + Sync>;

pub struct RouterConfig {
    pub config: AppConfig,
    pub live_config: Option<Arc<ArcSwap<AppConfig>>>,
    pub live_config_version: Option<Arc<AtomicU64>>,
    pub next_event_id: Option<Arc<AtomicU64>>,
    pub paused: Option<Arc<AtomicBool>>,
    pub dos_map: DosDeviceMap,
    pub store: Arc<Mutex<BoundedEventStore>>,
    pub tracker: Arc<Mutex<ProcessTreeTracker>>,
    pub counters: Arc<EtwCounters>,
    pub sink: Option<EventSink>,
    pub exporter: Option<Arc<JsonlExporter>>,
    pub stop_flag: Arc<AtomicBool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileCoalesceKey {
    spid: SessionProcessId,
    path: String,
    op: FileOp,
}

struct FileCoalesceState {
    last_emit: Instant,
    bytes: u64,
    session_id: agent_core::SessionId,
    pid: u32,
    exe_name: String,
    raw_path: String,
    timestamp_100ns: u64,
    unresolved: bool,
    agent_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UdpAggKey {
    spid: SessionProcessId,
    remote_ip: IpAddr,
    remote_port: u16,
    protocol: NetProtocol,
}

struct UdpAggState {
    window_start: Instant,
    hits: u64,
}

struct RouterState {
    local_event_id: u64,
    applied_config_version: u64,
    active_agents: Vec<AgentMatcher>,
    rules: Option<RulesEngine>,
    file_cache: FileObjectCache,
    dns_cache: DnsCache,
    file_coalesce: HashMap<FileCoalesceKey, FileCoalesceState>,
    udp_agg: HashMap<UdpAggKey, UdpAggState>,
    udp_window: Duration,
    last_prune: Instant,
}

impl RouterState {
    fn new(config: &AppConfig, initial_version: u64) -> Self {
        Self {
            local_event_id: 1,
            applied_config_version: initial_version,
            active_agents: config.agents.clone(),
            rules: RulesEngine::compile(config).ok(),
            file_cache: FileObjectCache::new(config.general.file_cache_max_entries),
            dns_cache: DnsCache::new(
                config.general.dns_cache_ttl_secs,
                config.general.dns_cache_max_entries,
            ),
            file_coalesce: HashMap::new(),
            udp_agg: HashMap::new(),
            udp_window: Duration::from_millis(config.general.udp_aggregate_window_ms),
            last_prune: Instant::now(),
        }
    }

    fn alloc_event_id(&mut self, cfg: &RouterConfig) -> u64 {
        if let Some(atom) = &cfg.next_event_id {
            atom.fetch_add(1, Ordering::Relaxed)
        } else {
            let id = self.local_event_id;
            self.local_event_id += 1;
            id
        }
    }

    fn is_paused(cfg: &RouterConfig) -> bool {
        cfg.paused
            .as_ref()
            .is_some_and(|p| p.load(Ordering::Relaxed))
    }

    fn flush_pending_coalesced(&mut self, cfg: &RouterConfig, now: Instant) {
        let ready: Vec<(FileCoalesceKey, u64, u64, agent_core::SessionId, u32, String, String, bool, String)> = self
            .file_coalesce
            .iter_mut()
            .filter(|(_, cs)| cs.bytes > 0 && now.saturating_duration_since(cs.last_emit) >= Duration::from_secs(1))
            .map(|(k, cs)| {
                let bytes = cs.bytes;
                cs.bytes = 0;
                cs.last_emit = now;
                (
                    k.clone(),
                    bytes,
                    cs.timestamp_100ns,
                    cs.session_id,
                    cs.pid,
                    cs.exe_name.clone(),
                    cs.raw_path.clone(),
                    cs.unresolved,
                    cs.agent_name.clone(),
                )
            })
            .collect();
        for (k, bytes, ts, sid, pid, exe, raw_path, unresolved, agent_name) in ready {
            let id = self.alloc_event_id(cfg);
            let attr = if unresolved {
                AttributionQuality::UnresolvedHandle
            } else {
                AttributionQuality::Exact
            };
            let ev = AgentEvent::new(
                id,
                ts,
                Severity::Info,
                Some(sid),
                Some(pid),
                Some(exe),
                attr,
                EventPayload::FileAccess {
                    spid: k.spid,
                    session_id: sid,
                    pid,
                    op: k.op,
                    path: k.path,
                    raw_path,
                    rename_to: None,
                    bytes_approx: bytes,
                    unresolved_handle: unresolved,
                },
            );
            publish_event(ev, Some(&agent_name), cfg, self);
        }
    }

    fn prune_stale_aggregates(&mut self, now: Instant) {
        if self.file_coalesce.len() <= 4_096
            && self.udp_agg.len() <= 4_096
            && now.saturating_duration_since(self.last_prune) < Duration::from_secs(30)
        {
            return;
        }
        let udp_cutoff = self.udp_window.saturating_mul(2).max(Duration::from_secs(10));
        self.file_coalesce
            .retain(|_, cs| now.saturating_duration_since(cs.last_emit) < Duration::from_secs(5));
        self.udp_agg
            .retain(|_, st| now.saturating_duration_since(st.window_start) < udp_cutoff);
        self.last_prune = now;
    }

    /// Lock-free version check; only swaps & recompiles `RulesEngine` when `live_config_version` changes.
    fn maybe_reload_config(&mut self, cfg: &RouterConfig) {
        let (Some(ver_atom), Some(live_cfg)) = (&cfg.live_config_version, &cfg.live_config) else {
            return;
        };
        let current = ver_atom.load(Ordering::Acquire);
        if current == self.applied_config_version {
            return;
        }
        let next = live_cfg.load();
        match RulesEngine::compile(&next) {
            Ok(compiled) => {
                self.rules = Some(compiled);
                self.active_agents = next.agents.clone();
                self.udp_window = Duration::from_millis(next.general.udp_aggregate_window_ms);
                tracing::info!(version = current, "router hot-reloaded rules and agent matchers");
            }
            Err(e) => {
                tracing::warn!(
                    version = current,
                    error = %e,
                    "router kept previous rules after compile failure"
                );
            }
        }
        self.applied_config_version = current;
    }
}

pub fn run_router_loop(
    proc_rx: Receiver<RawProcEvent>,
    raw_rx: Receiver<RawTelemetryEvent>,
    cfg: RouterConfig,
) {
    let init_ver = cfg
        .live_config_version
        .as_ref()
        .map(|v| v.load(Ordering::Acquire))
        .unwrap_or(0);
    let mut state = RouterState::new(&cfg.config, init_ver);

    while !cfg.stop_flag.load(Ordering::Relaxed) {
        state.maybe_reload_config(&cfg);
        select_biased! {
            recv(proc_rx) -> msg => {
                match msg {
                    Ok(ev) => handle_proc_event(ev, &cfg, &mut state),
                    Err(_) => break,
                }
            }
            recv(raw_rx) -> msg => {
                match msg {
                    Ok(ev) => handle_raw_event(ev, &cfg, &mut state),
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            default(Duration::from_millis(50)) => {
                let now = Instant::now();
                state.flush_pending_coalesced(&cfg, now);
                state.prune_stale_aggregates(now);
            }
        }
    }
}

fn handle_proc_event(ev: RawProcEvent, cfg: &RouterConfig, state: &mut RouterState) {
    match ev {
        RawProcEvent::Start {
            pid,
            ppid,
            start_time_100ns,
            mut exe_path,
            mut exe_name,
            mut cmdline,
            seeded,
        } => {
            #[cfg(windows)]
            if exe_path.is_empty() && !seeded {
                if let Some(p) = crate::seeder::query_process_image_path(pid) {
                    exe_name = crate::decoder::extract_exe_name(&p);
                    exe_path = p;
                }
            }
            if !exe_path.is_empty() {
                exe_path = normalize_windows_path(&exe_path, &cfg.dos_map);
            }
            #[cfg(windows)]
            if cmdline.is_none() && !seeded {
                cmdline = crate::seeder::query_process_cmdline(pid);
            }

            let tracked = cfg.tracker.lock().on_process_start(
                ProcessStartInput {
                    pid,
                    ppid,
                    start_time_100ns,
                    exe_path: exe_path.clone(),
                    exe_name: exe_name.clone(),
                    cmdline: cmdline.clone(),
                    seeded,
                },
                &state.active_agents,
            );
            if let Some(ref t) = tracked {
                if t.node.cmdline.is_none() && !seeded {
                    cfg.counters
                        .cmdline_missing_count
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            if tracked.is_none() && exe_name.eq_ignore_ascii_case("python.exe") {
                tracing::debug!(
                    pid,
                    seeded,
                    exe_path = %exe_path,
                    cmdline = ?cmdline,
                    "unmatched python.exe"
                );
            }

            if RouterState::is_paused(cfg) {
                return;
            }

            if let Some(t) = tracked {
                let node = t.node;
                let id = state.alloc_event_id(cfg);
                let attr = if node.seeded {
                    AttributionQuality::SeededSnapshot
                } else {
                    AttributionQuality::Exact
                };
                let agent_name = node.agent_name.clone();
                let event = AgentEvent::new(
                    id,
                    node.start_time_100ns,
                    Severity::Info,
                    Some(node.session_id),
                    Some(node.pid),
                    Some(node.exe_name.clone()),
                    attr,
                    EventPayload::ProcessStart {
                        spid: node.spid,
                        session_id: node.session_id,
                        pid: node.pid,
                        ppid: node.ppid,
                        parent_spid: node.parent_spid,
                        start_time_100ns: node.start_time_100ns,
                        exe_path: node.exe_path,
                        exe_name: node.exe_name,
                        cmdline: node.cmdline,
                        agent_name: node.agent_name,
                        seeded: node.seeded,
                        depth: node.depth,
                    },
                );
                publish_event(event, Some(&agent_name), cfg, state);
            }
        }
        RawProcEvent::Exit {
            pid,
            start_time_100ns,
            exit_time_100ns,
            exit_code,
        } => {
            let exited =
                cfg.tracker
                    .lock()
                    .on_process_exit(pid, start_time_100ns, exit_time_100ns, exit_code);
            if RouterState::is_paused(cfg) {
                return;
            }
            if let Some(ex) = exited {
                let id = state.alloc_event_id(cfg);
                let event = AgentEvent::new(
                    id,
                    exit_time_100ns,
                    Severity::Info,
                    Some(ex.session_id),
                    Some(ex.pid),
                    Some(ex.exe_name),
                    AttributionQuality::Exact,
                    EventPayload::ProcessExit {
                        spid: ex.spid,
                        session_id: ex.session_id,
                        pid: ex.pid,
                        exit_code,
                        runtime_ms: ex.runtime_ms,
                    },
                );
                publish_event(event, None, cfg, state);
            }
        }
    }
}

fn handle_raw_event(ev: RawTelemetryEvent, cfg: &RouterConfig, state: &mut RouterState) {
    let now = Instant::now();
    match ev {
        RawTelemetryEvent::Dns {
            query_name,
            query_results,
        } => {
            let ips = parse_dns_query_results(&query_results);
            if !ips.is_empty() {
                state.dns_cache.record(&query_name, &ips, now);
            }
        }
        RawTelemetryEvent::File {
            pid,
            timestamp_100ns,
            kind,
        } => match kind {
            RawFileKind::CacheName {
                file_object,
                file_key,
                raw_path,
            } => {
                state
                    .file_cache
                    .insert_dual(file_object, file_key, raw_path, &cfg.dos_map, now);
            }
            RawFileKind::Close {
                file_object,
                file_key,
            } => {
                state
                    .file_cache
                    .schedule_close_dual(file_object, file_key, now);
            }
            RawFileKind::Op {
                op,
                file_object,
                file_key,
                raw_path,
                bytes_approx,
            } => {
                let node_info = cfg.tracker.lock().lookup_live_by_pid(pid).map(|n| {
                    (
                        n.spid,
                        n.session_id,
                        n.exe_name.clone(),
                        n.agent_name.clone(),
                    )
                });
                let Some((spid, session_id, exe_name, agent_name)) = node_info else {
                    return;
                };

                let (norm_path, raw_str, unresolved) = if let Some(rp) = raw_path {
                    let norm = normalize_windows_path(&rp, &cfg.dos_map);
                    state
                        .file_cache
                        .insert_dual(file_object, file_key, rp.clone(), &cfg.dos_map, now);
                    (norm, rp, false)
                } else if let Some((norm, rp)) =
                    state.file_cache.lookup_dual(file_object, file_key, now)
                {
                    (norm, rp, false)
                } else {
                    let placeholder = format!("<unresolved:0x{file_object:x}>");
                    (placeholder.clone(), placeholder, true)
                };

                // Keep file_cache warm while paused, skip event emission/rules.
                if RouterState::is_paused(cfg) {
                    return;
                }

                // Coalesce rapid Read/Write events on the same (spid, path, op) within 1 second.
                let mut total_bytes = bytes_approx;
                if matches!(op, FileOp::Read | FileOp::Write) {
                    let key = FileCoalesceKey {
                        spid,
                        path: norm_path.clone(),
                        op,
                    };
                    if let Some(cs) = state.file_coalesce.get_mut(&key) {
                        if now.duration_since(cs.last_emit) < Duration::from_secs(1) {
                            cs.bytes = cs.bytes.saturating_add(bytes_approx);
                            cs.timestamp_100ns = timestamp_100ns;
                            return;
                        }
                        total_bytes = cs.bytes.saturating_add(bytes_approx);
                        cs.last_emit = now;
                        cs.bytes = 0;
                        cs.timestamp_100ns = timestamp_100ns;
                    } else {
                        state.file_coalesce.insert(
                            key,
                            FileCoalesceState {
                                last_emit: now,
                                bytes: 0,
                                session_id,
                                pid,
                                exe_name: exe_name.clone(),
                                raw_path: raw_str.clone(),
                                timestamp_100ns,
                                unresolved,
                                agent_name: agent_name.clone(),
                            },
                        );
                    }
                }

                let attr = if unresolved {
                    AttributionQuality::UnresolvedHandle
                } else {
                    AttributionQuality::Exact
                };
                let id = state.alloc_event_id(cfg);
                let event = AgentEvent::new(
                    id,
                    timestamp_100ns,
                    Severity::Info,
                    Some(session_id),
                    Some(pid),
                    Some(exe_name),
                    attr,
                    EventPayload::FileAccess {
                        spid,
                        session_id,
                        pid,
                        op,
                        path: norm_path,
                        raw_path: raw_str,
                        rename_to: None,
                        bytes_approx: total_bytes,
                        unresolved_handle: unresolved,
                    },
                );
                publish_event(event, Some(&agent_name), cfg, state);
            }
        },
        RawTelemetryEvent::Net {
            pid,
            timestamp_100ns,
            protocol,
            ip_version,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            seeded,
        } => {
            if RouterState::is_paused(cfg) {
                return;
            }
            let node_info = cfg.tracker.lock().lookup_live_by_pid(pid).map(|n| {
                (
                    n.spid,
                    n.session_id,
                    n.exe_name.clone(),
                    n.agent_name.clone(),
                )
            });
            let Some((spid, session_id, exe_name, agent_name)) = node_info else {
                return;
            };

            let mut hit_count = 1u64;
            if protocol == NetProtocol::Udp && !seeded {
                let key = UdpAggKey {
                    spid,
                    remote_ip,
                    remote_port,
                    protocol,
                };
                if let Some(agg) = state.udp_agg.get_mut(&key) {
                    if now.duration_since(agg.window_start) < state.udp_window {
                        agg.hits = agg.hits.saturating_add(1);
                        return;
                    }
                    hit_count = agg.hits.saturating_add(1);
                    agg.window_start = now;
                    agg.hits = 0;
                } else {
                    state.udp_agg.insert(
                        key,
                        UdpAggState {
                            window_start: now,
                            hits: 0,
                        },
                    );
                }
            }

            let domain = state.dns_cache.lookup(remote_ip, now);
            let (attr, dns_attr) = if domain.is_some() {
                (
                    AttributionQuality::BestEffortDnsCache,
                    Some(AttributionQuality::BestEffortDnsCache),
                )
            } else if seeded {
                (AttributionQuality::SeededSnapshot, None)
            } else {
                (AttributionQuality::Exact, None)
            };

            let id = state.alloc_event_id(cfg);
            let event = AgentEvent::new(
                id,
                timestamp_100ns,
                Severity::Info,
                Some(session_id),
                Some(pid),
                Some(exe_name),
                attr,
                EventPayload::NetConnect {
                    spid,
                    session_id,
                    pid,
                    protocol,
                    ip_version,
                    local_ip: local_ip.to_string(),
                    local_port,
                    remote_ip: remote_ip.to_string(),
                    remote_port,
                    best_effort_domain: domain,
                    dns_attribution: dns_attr,
                    hit_count,
                    seeded,
                },
            );
            publish_event(event, Some(&agent_name), cfg, state);
        }
        RawTelemetryEvent::SyntheticInput {
            x,
            y,
            button,
            injected_flags,
            timestamp_100ns,
        } => {
            if RouterState::is_paused(cfg) {
                return;
            }
            let active_session_ids = cfg.tracker.lock().active_session_ids();
            let id = state.alloc_event_id(cfg);
            let event = AgentEvent::new(
                id,
                timestamp_100ns,
                Severity::Medium,
                active_session_ids.first().copied(),
                None,
                None,
                AttributionQuality::BestEffortSyntheticInput,
                EventPayload::SyntheticInput {
                    x,
                    y,
                    button,
                    injected_flags,
                    target_hwnd: 0,
                    target_pid: None,
                    target_exe: None,
                    target_window_title: None,
                    active_session_ids,
                    attribution: AttributionQuality::BestEffortSyntheticInput,
                },
            );
            publish_event(event, None, cfg, state);
        }
    }
}

fn publish_event(
    event: AgentEvent,
    agent_name: Option<&str>,
    cfg: &RouterConfig,
    state: &mut RouterState,
) {
    if let Some(sink) = &cfg.sink {
        sink(&event);
    }
    if let Some(exp) = &cfg.exporter {
        exp.try_send(event.clone());
    }
    let matches = state
        .rules
        .as_mut()
        .map(|r| r.evaluate(&event, agent_name, Instant::now()))
        .unwrap_or_default();

    cfg.store.lock().push(event.clone());

    for m in matches {
        let id = state.alloc_event_id(cfg);
        let alert = AgentEvent::new(
            id,
            event.timestamp_100ns,
            m.severity,
            event.session_id,
            event.pid,
            event.exe_name.clone(),
            event.attribution,
            EventPayload::Alert {
                rule_id: m.rule_id,
                severity: m.severity,
                description: m.description,
                action_taken: m.action.as_str().to_string(),
                matched_pattern: m.matched_pattern,
                suppressed_repeats: m.suppressed_repeats,
                triggering_event_id: event.id,
            },
        );
        if let Some(sink) = &cfg.sink {
            sink(&alert);
        }
        if let Some(exp) = &cfg.exporter {
            exp.try_send(alert.clone());
        }
        cfg.store.lock().push(alert);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::{IpVersion, PidFilter, DEFAULT_RULES_TOML};
    use crossbeam_channel::bounded;

    #[test]
    fn router_correlates_dns_file_alerts_and_coalesces_io() {
        let config = AppConfig::parse_and_validate(DEFAULT_RULES_TOML).unwrap();
        let pid_filter = Arc::new(PidFilter::new());
        let tracker = Arc::new(Mutex::new(ProcessTreeTracker::new(
            9999,
            5_000,
            Arc::clone(&pid_filter),
        )));
        let store = Arc::new(Mutex::new(BoundedEventStore::new(1000, 16)));
        let counters = Arc::new(EtwCounters::default());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (proc_tx, proc_rx) = bounded::<RawProcEvent>(64);
        let (raw_tx, raw_rx) = bounded::<RawTelemetryEvent>(64);

        let mut dos_map = DosDeviceMap::new();
        dos_map.insert(r"\Device\HarddiskVolume3".into(), "C:".into());

        let router_cfg = RouterConfig {
            config,
            live_config: None,
            live_config_version: None,
            next_event_id: None,
            paused: None,
            dos_map,
            store: Arc::clone(&store),
            tracker,
            counters,
            sink: None,
            exporter: None,
            stop_flag: Arc::clone(&stop_flag),
        };

        let t0 = 134_000_000_000_000_000u64;
        let handle = std::thread::spawn(move || run_router_loop(proc_rx, raw_rx, router_cfg));

        proc_tx
            .send(RawProcEvent::Start {
                pid: 4000,
                ppid: 10,
                start_time_100ns: t0,
                exe_path: r"C:\Python312\python.exe".into(),
                exe_name: "python.exe".into(),
                cmdline: Some("python self_test_agent.py".into()),
                seeded: false,
            })
            .unwrap();

        // Unfiltered DNS event populates cache
        raw_tx
            .send(RawTelemetryEvent::Dns {
                query_name: "example.com.".into(),
                query_results: "type:  5 cdn.example.com;93.184.215.14;".into(),
            })
            .unwrap();

        // Two rapid reads on the same .env file should coalesce into one FileAccess + one Critical Alert
        raw_tx
            .send(RawTelemetryEvent::File {
                pid: 4000,
                timestamp_100ns: t0 + 10_000,
                kind: RawFileKind::Op {
                    op: FileOp::Read,
                    file_object: 0xAA,
                    file_key: Some(0xBB),
                    raw_path: Some(r"\Device\HarddiskVolume3\Temp\.env".into()),
                    bytes_approx: 32,
                },
            })
            .unwrap();
        raw_tx
            .send(RawTelemetryEvent::File {
                pid: 4000,
                timestamp_100ns: t0 + 20_000,
                kind: RawFileKind::Op {
                    op: FileOp::Read,
                    file_object: 0xAA,
                    file_key: None,
                    raw_path: None,
                    bytes_approx: 64,
                },
            })
            .unwrap();

        // Outbound TCP connect should pick up best-effort DNS domain
        raw_tx
            .send(RawTelemetryEvent::Net {
                pid: 4000,
                timestamp_100ns: t0 + 30_000,
                protocol: NetProtocol::Tcp,
                ip_version: IpVersion::V4,
                local_ip: "192.168.1.5".parse().unwrap(),
                local_port: 55000,
                remote_ip: "93.184.215.14".parse().unwrap(),
                remote_port: 443,
                seeded: false,
            })
            .unwrap();

        std::thread::sleep(Duration::from_millis(120));
        stop_flag.store(true, Ordering::Release);
        drop(proc_tx);
        drop(raw_tx);
        handle.join().unwrap();

        let events = store.lock().export_all();
        let file_events: Vec<_> = events
            .iter()
            .filter(|e| matches!(e.payload, EventPayload::FileAccess { .. }))
            .collect();
        let alerts: Vec<_> = events
            .iter()
            .filter(|e| matches!(e.payload, EventPayload::Alert { .. }))
            .collect();
        let net_events: Vec<_> = events
            .iter()
            .filter_map(|e| match &e.payload {
                EventPayload::NetConnect {
                    best_effort_domain, ..
                } => Some(best_effort_domain.clone()),
                _ => None,
            })
            .collect();

        assert_eq!(file_events.len(), 1, "rapid reads must coalesce");
        assert_eq!(alerts.len(), 1, "reading .env must trigger critical alert");
        assert_eq!(net_events, vec![Some("example.com".to_string())]);
    }
}
