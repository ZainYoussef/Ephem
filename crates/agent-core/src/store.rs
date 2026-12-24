use crate::event::{AgentEvent, Category, Severity};
use crate::ids::SessionId;
use std::collections::{HashSet, VecDeque};

#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub min_severity: Option<Severity>,
    pub categories: Option<HashSet<Category>>,
    pub session_id: Option<SessionId>,
    pub search_text: Option<String>,
}

impl EventFilter {
    pub fn matches(&self, ev: &AgentEvent, search_lower: Option<&str>) -> bool {
        if let Some(min) = self.min_severity {
            if ev.severity < min {
                return false;
            }
        }
        if let Some(cats) = &self.categories {
            if !cats.is_empty() && !cats.contains(&ev.category) {
                return false;
            }
        }
        if let Some(sid) = self.session_id {
            if ev.session_id != Some(sid) {
                return false;
            }
        }
        if let Some(needle) = search_lower {
            if !needle.is_empty() && !ev.matches_search(needle) {
                return false;
            }
        }
        true
    }
}

/// Bounded in-memory event ring buffer capped by both `max_events` and approximate byte budget.
pub struct BoundedEventStore {
    events: VecDeque<AgentEvent>,
    max_events: usize,
    max_bytes: usize,
    approx_bytes: usize,
    version: u64,
}

impl BoundedEventStore {
    pub fn new(max_events: usize, max_memory_mb: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(max_events.min(4_096)),
            max_events: max_events.max(100),
            max_bytes: max_memory_mb.max(1) * 1024 * 1024,
            approx_bytes: 0,
            version: 0,
        }
    }

    pub fn push(&mut self, event: AgentEvent) {
        let sz = event.approx_bytes();
        while self.events.len() >= self.max_events
            || (self.approx_bytes + sz > self.max_bytes && !self.events.is_empty())
        {
            if let Some(old) = self.events.pop_front() {
                self.approx_bytes = self.approx_bytes.saturating_sub(old.approx_bytes());
            }
        }
        self.approx_bytes = self.approx_bytes.saturating_add(sz);
        self.events.push_back(event);
        self.version = self.version.wrapping_add(1);
    }

    pub fn clear(&mut self) {
        self.events.clear();
        self.approx_bytes = 0;
        self.version = self.version.wrapping_add(1);
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max_events
    }

    pub fn approx_bytes(&self) -> usize {
        self.approx_bytes
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn count_min_severity(&self, min_severity: Severity) -> usize {
        self.events
            .iter()
            .filter(|e| e.severity >= min_severity)
            .count()
    }

    pub fn query(&self, filter: &EventFilter, limit: usize) -> Vec<AgentEvent> {
        let search_lower = filter.search_text.as_deref().map(str::to_lowercase);
        let mut out = Vec::new();
        for ev in self.events.iter().rev() {
            if filter.matches(ev, search_lower.as_deref()) {
                out.push(ev.clone());
                if out.len() >= limit {
                    break;
                }
            }
        }
        out.reverse();
        out
    }

    pub fn export_all(&self) -> Vec<AgentEvent> {
        self.events.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AttributionQuality, EventPayload};

    fn make_event(id: u64, sev: Severity, text: &str) -> AgentEvent {
        AgentEvent::new(
            id,
            134_000_000_000_000_000 + id,
            sev,
            Some(SessionId(1)),
            Some(100),
            Some("python.exe".into()),
            AttributionQuality::Exact,
            EventPayload::ControlAction {
                action: crate::event::ControlActionKind::FreezeTree,
                target_session_id: Some(SessionId(1)),
                target_exe: None,
                affected_pids: vec![100],
                failed_pids: vec![],
                details: text.to_string(),
            },
        )
    }

    #[test]
    fn ring_eviction_and_filtering() {
        let mut store = BoundedEventStore::new(100, 1);
        for i in 0..120u64 {
            let sev = if i % 10 == 0 {
                Severity::Critical
            } else {
                Severity::Info
            };
            store.push(make_event(i, sev, &format!("ev-{i}")));
        }
        assert_eq!(store.len(), 100);
        assert_eq!(store.version(), 120);

        let f = EventFilter {
            min_severity: Some(Severity::Critical),
            search_text: Some("ev-110".into()),
            ..Default::default()
        };
        let res = store.query(&f, 50);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, 110);
    }
}

