use crate::config::{match_agent_exe_and_cmdline, AgentMatcher};
use crate::ids::{ProcessKey, SessionId, SessionProcessId};
use crate::pid_filter::PidFilter;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Isolating,
    Frozen,
    Killed,
    Exited,
}

#[derive(Debug, Clone)]
pub struct ProcessNode {
    pub spid: SessionProcessId,
    pub session_id: SessionId,
    pub pid: u32,
    pub ppid: u32,
    pub parent_spid: Option<SessionProcessId>,
    pub start_time_100ns: u64,
    pub exit_time_100ns: Option<u64>,
    pub exit_code: Option<u32>,
    pub exe_path: String,
    pub exe_name: String,
    pub cmdline: Option<String>,
    pub agent_name: String,
    pub depth: u16,
    pub seeded: bool,
    pub live: bool,
}

#[derive(Debug, Clone)]
pub struct AgentSession {
    pub session_id: SessionId,
    pub root_spid: SessionProcessId,
    pub agent_name: String,
    pub parent_exe_context: Option<String>,
    pub started_at_100ns: u64,
    pub ended_at_100ns: Option<u64>,
    pub live_count: usize,
    pub status: SessionStatus,
    pub track_descendants: bool,
}

#[derive(Debug, Clone)]
struct ExitedParentRef {
    spid: SessionProcessId,
    session_id: SessionId,
    agent_name: String,
    start_time_100ns: u64,
    exit_time_100ns: u64,
    depth: u16,
    track_descendants: bool,
}

/// Bounded PID -> exe_name cache for untracked processes (used only for immediate parent context).
struct BoundedPidNameCache {
    map: HashMap<u32, String>,
    order: VecDeque<u32>,
    max_entries: usize,
}

impl BoundedPidNameCache {
    fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    fn insert(&mut self, pid: u32, exe_name: String) {
        if !self.map.contains_key(&pid) {
            if self.map.len() >= self.max_entries {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
            self.order.push_back(pid);
        }
        self.map.insert(pid, exe_name);
    }

    fn get(&self, pid: u32) -> Option<&str> {
        self.map.get(&pid).map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct ProcessStartInput {
    pub pid: u32,
    pub ppid: u32,
    pub start_time_100ns: u64,
    pub exe_path: String,
    pub exe_name: String,
    pub cmdline: Option<String>,
    pub seeded: bool,
}

#[derive(Debug, Clone)]
pub struct TrackedStart {
    pub node: ProcessNode,
    pub new_session: bool,
}

#[derive(Debug, Clone)]
pub struct TrackedExit {
    pub spid: SessionProcessId,
    pub session_id: SessionId,
    pub pid: u32,
    pub exe_name: String,
    pub runtime_ms: u64,
}

/// Tracks agent process trees safely across PID reuse, fast-exiting parent launchers,
/// and startup seeding deduplication.
pub struct ProcessTreeTracker {
    next_session_id: u64,
    next_spid: u64,
    self_pid: u32,
    parent_exit_grace_100ns: u64,
    max_exited_sessions: usize,
    nodes: HashMap<SessionProcessId, ProcessNode>,
    live_by_pid: HashMap<u32, SessionProcessId>,
    sessions: HashMap<SessionId, AgentSession>,
    recently_exited_parents: HashMap<u32, ExitedParentRef>,
    untracked_exe_cache: BoundedPidNameCache,
    pid_filter: Arc<PidFilter>,
}

impl ProcessTreeTracker {
    pub fn new(self_pid: u32, parent_exit_grace_ms: u64, pid_filter: Arc<PidFilter>) -> Self {
        Self {
            next_session_id: 1,
            next_spid: 1,
            self_pid,
            parent_exit_grace_100ns: parent_exit_grace_ms.saturating_mul(10_000),
            max_exited_sessions: 100,
            nodes: HashMap::new(),
            live_by_pid: HashMap::new(),
            sessions: HashMap::new(),
            recently_exited_parents: HashMap::new(),
            untracked_exe_cache: BoundedPidNameCache::new(2_048),
            pid_filter,
        }
    }

    pub fn pid_filter(&self) -> Arc<PidFilter> {
        Arc::clone(&self.pid_filter)
    }

    pub fn on_process_start(
        &mut self,
        input: ProcessStartInput,
        matchers: &[AgentMatcher],
    ) -> Option<TrackedStart> {
        if input.pid == self.self_pid
            || input.pid == 0
            || crate::config::is_critical_os_exe(&input.exe_name)
        {
            return None;
        }

        // Check existing live node for PID reuse or duplicate startup seeding
        if let Some(&existing_spid) = self.live_by_pid.get(&input.pid) {
            if let Some(existing) = self.nodes.get(&existing_spid) {
                if existing.start_time_100ns == input.start_time_100ns {
                    // Duplicate seeded/live ProcessStart for the same instance
                    return None;
                }
            }
            // Different start_time_100ns => implicit exit of old reused PID
            self.on_process_exit(input.pid, None, input.start_time_100ns, 0);
        }

        self.purge_expired_parents(input.start_time_100ns);

        // 1. Check live tracked parent
        let inherited = if let Some(&parent_spid) = self.live_by_pid.get(&input.ppid) {
            self.nodes.get(&parent_spid).and_then(|parent| {
                let sess = self.sessions.get(&parent.session_id)?;
                if !sess.track_descendants {
                    return None;
                }
                Some((
                    parent.session_id,
                    parent.spid,
                    parent.agent_name.clone(),
                    parent.depth.saturating_add(1),
                ))
            })
        } else if let Some(exited) = self.recently_exited_parents.get(&input.ppid) {
            if exited.track_descendants && input.start_time_100ns >= exited.start_time_100ns {
                Some((
                    exited.session_id,
                    exited.spid,
                    exited.agent_name.clone(),
                    exited.depth.saturating_add(1),
                ))
            } else {
                None
            }
        } else {
            None
        };

        let (session_id, parent_spid, agent_name, depth, new_session) =
            if let Some((sid, pspid, aname, d)) = inherited {
                (sid, Some(pspid), aname, d, false)
            } else {
                let matched = matchers.iter().find(|m| {
                    match_agent_exe_and_cmdline(
                        m,
                        &input.exe_path,
                        &input.exe_name,
                        input.cmdline.as_deref(),
                    )
                });
                let Some(matcher) = matched else {
                    self.untracked_exe_cache
                        .insert(input.pid, input.exe_name.clone());
                    return None;
                };
                let sid = SessionId(self.next_session_id);
                self.next_session_id += 1;
                let spid_preview = SessionProcessId(self.next_spid);
                let parent_exe_context = self
                    .untracked_exe_cache
                    .get(input.ppid)
                    .map(str::to_string);
                self.sessions.insert(
                    sid,
                    AgentSession {
                        session_id: sid,
                        root_spid: spid_preview,
                        agent_name: matcher.name.clone(),
                        parent_exe_context,
                        started_at_100ns: input.start_time_100ns,
                        ended_at_100ns: None,
                        live_count: 0,
                        status: SessionStatus::Active,
                        track_descendants: matcher.track_descendants,
                    },
                );
                (sid, None, matcher.name.clone(), 0u16, true)
            };

        let spid = SessionProcessId(self.next_spid);
        self.next_spid += 1;

        let node = ProcessNode {
            spid,
            session_id,
            pid: input.pid,
            ppid: input.ppid,
            parent_spid,
            start_time_100ns: input.start_time_100ns,
            exit_time_100ns: None,
            exit_code: None,
            exe_path: input.exe_path,
            exe_name: input.exe_name,
            cmdline: input.cmdline,
            agent_name,
            depth,
            seeded: input.seeded,
            live: true,
        };

        self.nodes.insert(spid, node.clone());
        self.live_by_pid.insert(input.pid, spid);
        self.pid_filter.insert(input.pid);

        if let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.live_count = sess.live_count.saturating_add(1);
            if sess.status == SessionStatus::Exited {
                sess.status = SessionStatus::Active;
                sess.ended_at_100ns = None;
            }
        }

        Some(TrackedStart { node, new_session })
    }

    pub fn on_process_exit(
        &mut self,
        pid: u32,
        expected_start_100ns: Option<u64>,
        exit_time_100ns: u64,
        exit_code: u32,
    ) -> Option<TrackedExit> {
        let spid = *self.live_by_pid.get(&pid)?;
        let node = self.nodes.get_mut(&spid)?;
        if let Some(exp) = expected_start_100ns {
            if exp != 0 && node.start_time_100ns != exp {
                // Mismatched start_time => do not close a reused PID
                return None;
            }
        }
        node.live = false;
        node.exit_time_100ns = Some(exit_time_100ns);
        node.exit_code = Some(exit_code);
        let runtime_ms = exit_time_100ns
            .saturating_sub(node.start_time_100ns)
            / 10_000;
        let session_id = node.session_id;
        let exe_name = node.exe_name.clone();
        let start_time_100ns = node.start_time_100ns;
        let agent_name = node.agent_name.clone();
        let depth = node.depth;

        self.live_by_pid.remove(&pid);
        self.pid_filter.remove(pid);

        let track_desc = self
            .sessions
            .get(&session_id)
            .is_some_and(|s| s.track_descendants);
        if track_desc {
            self.recently_exited_parents.insert(
                pid,
                ExitedParentRef {
                    spid,
                    session_id,
                    agent_name,
                    start_time_100ns,
                    exit_time_100ns,
                    depth,
                    track_descendants: true,
                },
            );
        }

        if let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.live_count = sess.live_count.saturating_sub(1);
            if sess.live_count == 0 && sess.status == SessionStatus::Active {
                sess.status = SessionStatus::Exited;
                sess.ended_at_100ns = Some(exit_time_100ns);
            }
        }

        self.evict_old_exited_sessions();
        self.evict_old_exited_child_nodes();

        Some(TrackedExit {
            spid,
            session_id,
            pid,
            exe_name,
            runtime_ms,
        })
    }

    pub fn lookup_live_by_pid(&self, pid: u32) -> Option<&ProcessNode> {
        let spid = self.live_by_pid.get(&pid)?;
        self.nodes.get(spid)
    }

    pub fn session(&self, session_id: SessionId) -> Option<&AgentSession> {
        self.sessions.get(&session_id)
    }

    pub fn sessions(&self) -> Vec<&AgentSession> {
        let mut v: Vec<&AgentSession> = self.sessions.values().collect();
        v.sort_by_key(|s| s.session_id.0);
        v
    }

    /// Returns all process nodes belonging to `session_id`, sorted by start time ascending.
    pub fn nodes_for_session(&self, session_id: SessionId) -> Vec<ProcessNode> {
        let mut v: Vec<ProcessNode> = self
            .nodes
            .values()
            .filter(|n| n.session_id == session_id)
            .cloned()
            .collect();
        v.sort_by_key(|n| (n.start_time_100ns, n.spid.0));
        v
    }

    pub fn active_session_ids(&self) -> Vec<SessionId> {
        let mut ids: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| s.live_count > 0)
            .map(|s| s.session_id)
            .collect();
        ids.sort();
        ids
    }

    /// Returns live process keys for `session_id` sorted deepest-depth first (bottom-up kill order).
    pub fn subtree_live_nodes(&self, session_id: SessionId) -> Vec<ProcessKey> {
        let mut items: Vec<(u16, ProcessKey)> = self
            .nodes
            .values()
            .filter(|n| n.session_id == session_id && n.live)
            .map(|n| (n.depth, ProcessKey::new(n.pid, n.start_time_100ns)))
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.0));
        items.into_iter().map(|(_, k)| k).collect()
    }

    pub fn update_cmdline(&mut self, spid: SessionProcessId, cmdline: String) {
        if let Some(node) = self.nodes.get_mut(&spid) {
            node.cmdline = Some(cmdline);
        }
    }

    pub fn session_status(&self, session_id: SessionId) -> Option<SessionStatus> {
        self.sessions.get(&session_id).map(|s| s.status)
    }

    pub fn session_agent_name(&self, session_id: SessionId) -> Option<String> {
        self.sessions.get(&session_id).map(|s| s.agent_name.clone())
    }

    pub fn set_session_status(&mut self, session_id: SessionId, status: SessionStatus) {
        if let Some(s) = self.sessions.get_mut(&session_id) {
            s.status = status;
        }
    }

    pub fn frozen_session_ids(&self) -> Vec<SessionId> {
        let mut ids: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| s.live_count > 0 && s.status == SessionStatus::Frozen)
            .map(|s| s.session_id)
            .collect();
        ids.sort();
        ids
    }

    /// Removes fully exited sessions (`live_count == 0`) AND exited child nodes (`!n.live`)
    /// inside still-active sessions so the sidebar stays clean.
    pub fn clear_exited_sessions(&mut self) {
        let exited: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| s.live_count == 0)
            .map(|s| s.session_id)
            .collect();
        for sid in exited {
            self.sessions.remove(&sid);
            self.nodes.retain(|_, n| n.session_id != sid);
        }
        self.nodes.retain(|_, n| n.live);
    }

    fn purge_expired_parents(&mut self, now_100ns: u64) {
        let grace = self.parent_exit_grace_100ns;
        self.recently_exited_parents
            .retain(|_, p| now_100ns.saturating_sub(p.exit_time_100ns) <= grace);
    }

    /// Bounds exited non-root child nodes across still-active sessions so long-running agents
    /// that spawn thousands of short-lived children cannot grow memory unboundedly.
    fn evict_old_exited_child_nodes(&mut self) {
        const MAX_EXITED_CHILD_NODES: usize = 2_000;
        let mut exited_children: Vec<(SessionProcessId, u64)> = self
            .nodes
            .values()
            .filter(|n| !n.live && n.depth > 0)
            .map(|n| (n.spid, n.exit_time_100ns.unwrap_or(n.start_time_100ns)))
            .collect();
        if exited_children.len() <= MAX_EXITED_CHILD_NODES {
            return;
        }
        exited_children.sort_by_key(|(_, ts)| *ts);
        let to_remove = exited_children.len() - MAX_EXITED_CHILD_NODES;
        for (spid, _) in exited_children.into_iter().take(to_remove) {
            self.nodes.remove(&spid);
        }
    }

    fn evict_old_exited_sessions(&mut self) {
        let mut exited: Vec<(SessionId, u64)> = self
            .sessions
            .values()
            .filter(|s| s.live_count == 0)
            .map(|s| (s.session_id, s.ended_at_100ns.unwrap_or(0)))
            .collect();
        if exited.len() <= self.max_exited_sessions {
            return;
        }
        exited.sort_by_key(|(_, end)| *end);
        let to_drop = exited.len() - self.max_exited_sessions;
        for (sid, _) in exited.into_iter().take(to_drop) {
            self.sessions.remove(&sid);
            self.nodes.retain(|_, n| n.session_id != sid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_matchers() -> Vec<AgentMatcher> {
        vec![AgentMatcher {
            name: "Python Agent".into(),
            exe: vec!["python.exe".into()],
            cmdline_contains: vec!["aider".into()],
            exclude_cmdline_contains: vec![],
            track_descendants: true,
        }]
    }

    #[test]
    fn descendant_inheritance_orphan_grace_and_bottom_up_order() {
        let filter = Arc::new(PidFilter::new());
        let mut tree = ProcessTreeTracker::new(9999, 5_000, Arc::clone(&filter));
        let m = test_matchers();
        let t0 = 134_000_000_000_000_000u64;

        // Root python agent
        let r = tree
            .on_process_start(
                ProcessStartInput {
                    pid: 100,
                    ppid: 10,
                    start_time_100ns: t0,
                    exe_path: r"C:\Python\python.exe".into(),
                    exe_name: "python.exe".into(),
                    cmdline: Some("python aider.py".into()),
                    seeded: false,
                },
                &m,
            )
            .unwrap();
        assert!(r.new_session);
        assert_eq!(r.node.depth, 0);
        assert!(filter.is_tracked_hot(100));

        // Duplicate start (same pid + start_time) is deduplicated
        assert!(tree
            .on_process_start(
                ProcessStartInput {
                    pid: 100,
                    ppid: 10,
                    start_time_100ns: t0,
                    exe_path: r"C:\Python\python.exe".into(),
                    exe_name: "python.exe".into(),
                    cmdline: Some("python aider.py".into()),
                    seeded: true,
                },
                &m,
            )
            .is_none());

        // Child cmd.exe
        let c1 = tree
            .on_process_start(
                ProcessStartInput {
                    pid: 200,
                    ppid: 100,
                    start_time_100ns: t0 + 10_000,
                    exe_path: r"C:\Windows\System32\cmd.exe".into(),
                    exe_name: "cmd.exe".into(),
                    cmdline: Some("cmd.exe /c child".into()),
                    seeded: false,
                },
                &m,
            )
            .unwrap();
        assert!(!c1.new_session);
        assert_eq!(c1.node.depth, 1);

        // cmd.exe exits fast, then grandchild spawns within grace window
        let _ = tree.on_process_exit(200, Some(t0 + 10_000), t0 + 20_000, 0);
        assert!(!filter.is_tracked_hot(200));

        let gc = tree
            .on_process_start(
                ProcessStartInput {
                    pid: 300,
                    ppid: 200,
                    start_time_100ns: t0 + 30_000,
                    exe_path: r"C:\Windows\System32\curl.exe".into(),
                    exe_name: "curl.exe".into(),
                    cmdline: Some("curl.exe https://example.com".into()),
                    seeded: false,
                },
                &m,
            )
            .unwrap();
        assert_eq!(gc.node.session_id, r.node.session_id);
        assert_eq!(gc.node.depth, 2);

        // Bottom-up order puts depth 2 before depth 0
        let bottom_up = tree.subtree_live_nodes(r.node.session_id);
        assert_eq!(bottom_up.len(), 2);
        assert_eq!(bottom_up[0].pid, 300);
        assert_eq!(bottom_up[1].pid, 100);
    }

    #[test]
    fn pid_reuse_does_not_corrupt_old_node() {
        let filter = Arc::new(PidFilter::new());
        let mut tree = ProcessTreeTracker::new(9999, 5_000, Arc::clone(&filter));
        let m = test_matchers();
        let t0 = 134_000_000_000_000_000u64;

        let r1 = tree
            .on_process_start(
                ProcessStartInput {
                    pid: 500,
                    ppid: 1,
                    start_time_100ns: t0,
                    exe_path: r"C:\Python\python.exe".into(),
                    exe_name: "python.exe".into(),
                    cmdline: Some("python aider".into()),
                    seeded: false,
                },
                &m,
            )
            .unwrap();

        // Exit with wrong start_time is ignored
        assert!(tree.on_process_exit(500, Some(t0 + 999), t0 + 1_000, 0).is_none());
        assert!(filter.is_tracked_hot(500));

        // New unrelated process reuses pid 500 with newer start_time
        let r2 = tree.on_process_start(
            ProcessStartInput {
                pid: 500,
                ppid: 1,
                start_time_100ns: t0 + 5_000_000,
                exe_path: r"C:\Windows\notepad.exe".into(),
                exe_name: "notepad.exe".into(),
                cmdline: Some("notepad.exe".into()),
                seeded: false,
            },
            &m,
        );
        assert!(r2.is_none());
        assert!(!filter.is_tracked_hot(500));
        assert_eq!(tree.session(r1.node.session_id).unwrap().live_count, 0);
    }
}

