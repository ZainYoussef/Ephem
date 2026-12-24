use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Maps NT device prefixes (e.g. `\Device\HarddiskVolume3`) to DOS drive letters (`C:`).
/// Matches longest prefix first, case-insensitively.
#[derive(Debug, Clone, Default)]
pub struct DosDeviceMap {
    /// Sorted longest-prefix-first: `(device_prefix_lower, drive_letter)`
    entries: Vec<(String, String)>,
}

impl DosDeviceMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, device_prefix: String, drive_letter: String) {
        let prefix = device_prefix.trim_end_matches('\\').to_lowercase();
        let drive = drive_letter.trim_end_matches('\\').to_string();
        if prefix.is_empty() || drive.is_empty() {
            return;
        }
        self.entries.retain(|(p, _)| p != &prefix);
        self.entries.push((prefix, drive));
        self.entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    }

    pub fn resolve(&self, raw: &str) -> Option<String> {
        let lower = raw.to_lowercase();
        for (prefix, drive) in &self.entries {
            if lower.starts_with(prefix) {
                let rest = &raw[prefix.len()..];
                if rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/') {
                    return Some(format!("{drive}{rest}"));
                }
            }
        }
        None
    }
}

/// Normalizes Windows NT/device/extended-length paths for human display while preserving casing.
pub fn normalize_windows_path(raw: &str, dos_map: &DosDeviceMap) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    let lower = trimmed.to_lowercase();
    if lower.starts_with(r"\device\mup\") {
        let rest = &trimmed[r"\device\mup\".len()..];
        return format!(r"\\{rest}");
    }
    if let Some(resolved) = dos_map.resolve(trimmed) {
        return resolved;
    }
    trimmed.to_string()
}

/// Converts a normalized Windows path into lowercase forward-slash form strictly for glob matching.
pub fn path_for_glob(normalized: &str) -> String {
    normalized.replace('\\', "/").to_lowercase()
}

#[derive(Debug, Clone)]
struct CachedFile {
    path: String,
    raw_path: String,
    last_seen: Instant,
}

#[derive(Debug, Clone)]
struct DeferredClose {
    id: u64,
    is_key: bool,
    scheduled_at: Instant,
    evict_at: Instant,
}

/// Bounded dual-key (`FileObject` + `FileKey`) path cache with deferred close eviction (default 5 s).
/// Separating `by_object` and `by_key` prevents closing one handle from evicting a shared `FileKey`
/// still used by another open handle, and checking `last_seen <= scheduled_at` protects reused pointers.
pub struct FileObjectCache {
    by_object: HashMap<u64, CachedFile>,
    by_key: HashMap<u64, CachedFile>,
    deferred: VecDeque<DeferredClose>,
    max_entries: usize,
    close_grace: Duration,
    evictions: u64,
}

impl FileObjectCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            by_object: HashMap::new(),
            by_key: HashMap::new(),
            deferred: VecDeque::new(),
            max_entries: max_entries.max(64),
            close_grace: Duration::from_secs(5),
            evictions: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.by_object.len() + self.by_key.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_object.is_empty() && self.by_key.is_empty()
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    pub fn insert(&mut self, file_object: u64, raw_path: String, dos_map: &DosDeviceMap, now: Instant) {
        self.insert_dual(file_object, None, raw_path, dos_map, now);
    }

    /// Dual-indexes a path under both non-zero `file_object` and optional `file_key`.
    pub fn insert_dual(
        &mut self,
        file_object: u64,
        file_key: Option<u64>,
        raw_path: String,
        dos_map: &DosDeviceMap,
        now: Instant,
    ) {
        self.purge_deferred(now);
        let entry = CachedFile {
            path: normalize_windows_path(&raw_path, dos_map),
            raw_path,
            last_seen: now,
        };
        if file_object != 0 {
            if self.by_object.len() >= self.max_entries && !self.by_object.contains_key(&file_object) {
                Self::evict_oldest_fraction(&mut self.by_object, self.max_entries, &mut self.evictions);
            }
            self.by_object.insert(file_object, entry.clone());
        }
        if let Some(key) = file_key {
            if key != 0 {
                if self.by_key.len() >= self.max_entries && !self.by_key.contains_key(&key) {
                    Self::evict_oldest_fraction(&mut self.by_key, self.max_entries, &mut self.evictions);
                }
                self.by_key.insert(key, entry);
            }
        }
    }

    pub fn lookup(&mut self, file_object: u64, now: Instant) -> Option<(String, String)> {
        self.lookup_dual(file_object, None, now)
    }

    /// Looks up by `file_object` first, falling back to `file_key` when provided.
    pub fn lookup_dual(
        &mut self,
        file_object: u64,
        file_key: Option<u64>,
        now: Instant,
    ) -> Option<(String, String)> {
        self.purge_deferred(now);
        if file_object != 0 {
            if let Some(entry) = self.by_object.get_mut(&file_object) {
                entry.last_seen = now;
                return Some((entry.path.clone(), entry.raw_path.clone()));
            }
        }
        if let Some(key) = file_key {
            if key != 0 {
                if let Some(entry) = self.by_key.get_mut(&key) {
                    entry.last_seen = now;
                    return Some((entry.path.clone(), entry.raw_path.clone()));
                }
                // Fallback if caller passed a key that was only stored as object
                if let Some(entry) = self.by_object.get_mut(&key) {
                    entry.last_seen = now;
                    return Some((entry.path.clone(), entry.raw_path.clone()));
                }
            }
        }
        None
    }

    pub fn schedule_close(&mut self, file_object: u64, now: Instant) {
        self.schedule_close_dual(file_object, None, now);
    }

    /// Schedules deferred close eviction for `file_object` (and `file_key` independently).
    pub fn schedule_close_dual(
        &mut self,
        file_object: u64,
        file_key: Option<u64>,
        now: Instant,
    ) {
        if file_object != 0 && self.by_object.contains_key(&file_object) {
            self.deferred.push_back(DeferredClose {
                id: file_object,
                is_key: false,
                scheduled_at: now,
                evict_at: now + self.close_grace,
            });
        }
        if let Some(key) = file_key {
            if key != 0 && self.by_key.contains_key(&key) {
                self.deferred.push_back(DeferredClose {
                    id: key,
                    is_key: true,
                    scheduled_at: now,
                    evict_at: now + self.close_grace,
                });
            }
        }
    }

    pub fn purge_deferred(&mut self, now: Instant) {
        while let Some(front) = self.deferred.front() {
            if front.evict_at <= now {
                let item = self.deferred.pop_front().expect("checked front");
                let map = if item.is_key {
                    &mut self.by_key
                } else {
                    &mut self.by_object
                };
                // Guard against evicting a live reused handle updated after this close was scheduled.
                let should_remove = map
                    .get(&item.id)
                    .is_some_and(|entry| entry.last_seen <= item.scheduled_at);
                if should_remove {
                    map.remove(&item.id);
                }
            } else {
                break;
            }
        }
    }

    fn evict_oldest_fraction(
        map: &mut HashMap<u64, CachedFile>,
        max_entries: usize,
        evictions: &mut u64,
    ) {
        let evict_count = (max_entries / 10).max(1);
        let mut keys_by_age: Vec<(u64, Instant)> =
            map.iter().map(|(k, v)| (*k, v.last_seen)).collect();
        keys_by_age.sort_by_key(|(_, ts)| *ts);
        for (k, _) in keys_by_age.into_iter().take(evict_count) {
            if map.remove(&k).is_some() {
                *evictions = evictions.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_device_longest_prefix_and_unc() {
        let mut map = DosDeviceMap::new();
        map.insert(r"\Device\HarddiskVolume3".into(), "C:".into());
        map.insert(r"\Device\HarddiskVolume30".into(), "D:".into());

        assert_eq!(
            normalize_windows_path(r"\Device\HarddiskVolume30\data\a.env", &map),
            r"D:\data\a.env"
        );
        assert_eq!(
            normalize_windows_path(r"\Device\HarddiskVolume3\Users\dev\.env", &map),
            r"C:\Users\dev\.env"
        );
        assert_eq!(
            normalize_windows_path(r"\??\C:\Temp\x.txt", &map),
            r"C:\Temp\x.txt"
        );
        assert_eq!(
            normalize_windows_path(r"\\?\C:\Temp\y.txt", &map),
            r"C:\Temp\y.txt"
        );
        assert_eq!(
            normalize_windows_path(r"\Device\Mup\server\share\file.txt", &map),
            r"\\server\share\file.txt"
        );
        assert_eq!(path_for_glob(r"C:\Users\Dev\.ENV"), "c:/users/dev/.env");
    }

    #[test]
    fn deferred_close_and_bounded_eviction() {
        let dos = DosDeviceMap::new();
        let mut cache = FileObjectCache::new(64);
        let t0 = Instant::now();
        cache.insert(1, r"C:\a.txt".into(), &dos, t0);
        cache.schedule_close(1, t0);
        assert!(cache.lookup(1, t0 + Duration::from_secs(2)).is_some());
        // Still kept because lookup at t0+2s refreshed `last_seen` > scheduled_at (t0)!
        assert!(cache.lookup(1, t0 + Duration::from_secs(6)).is_some());

        // Without refresh, evicts cleanly after grace period
        cache.insert(2, r"C:\b.txt".into(), &dos, t0);
        cache.schedule_close(2, t0);
        assert!(cache.lookup(2, t0 + Duration::from_secs(6)).is_none());

        for i in 0..80u64 {
            cache.insert(i, format!(r"C:\f{i}.txt"), &dos, t0 + Duration::from_millis(i));
        }
        assert!(cache.by_object.len() <= 64);
        assert!(cache.evictions() > 0);
    }

    #[test]
    fn dual_index_and_shared_key_and_reused_object() {
        let dos = DosDeviceMap::new();
        let mut cache = FileObjectCache::new(64);
        let t0 = Instant::now();
        cache.insert_dual(0x1111, Some(0xAAAA), r"C:\SKILL.md".into(), &dos, t0);
        cache.insert_dual(0x2222, Some(0xAAAA), r"C:\SKILL.md".into(), &dos, t0);

        // Close handle 1; handle 2 and shared key remain valid.
        cache.schedule_close_dual(0x1111, None, t0);
        let t_after = t0 + Duration::from_secs(6);
        assert!(cache.lookup_dual(0x1111, None, t_after).is_none());
        assert_eq!(
            cache.lookup_dual(0x2222, None, t_after).map(|(p, _)| p),
            Some(r"C:\SKILL.md".into())
        );
        assert_eq!(
            cache.lookup_dual(0x9999, Some(0xAAAA), t_after).map(|(p, _)| p),
            Some(r"C:\SKILL.md".into())
        );

        // Reused FileObject address overwritten within grace window must NOT be evicted.
        cache.schedule_close_dual(0x2222, None, t_after);
        let t_reuse = t_after + Duration::from_secs(1);
        cache.insert_dual(0x2222, None, r"C:\NEW.txt".into(), &dos, t_reuse);
        assert_eq!(
            cache
                .lookup_dual(0x2222, None, t_after + Duration::from_secs(6))
                .map(|(p, _)| p),
            Some(r"C:\NEW.txt".into())
        );
    }
}
