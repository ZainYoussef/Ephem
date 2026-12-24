use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Monotonically assigned root agent session ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S{}", self.0)
    }
}

/// Monotonically assigned unique ID for every tracked process node.
/// Never reuse raw `u32` PIDs as map keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionProcessId(pub u64);

impl fmt::Display for SessionProcessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SP{}", self.0)
    }
}

/// PID-reuse-safe process identity matching Windows FILETIME / ETW ClientContext=2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub start_time_100ns: u64,
}

impl ProcessKey {
    pub const fn new(pid: u32, start_time_100ns: u64) -> Self {
        Self {
            pid,
            start_time_100ns,
        }
    }
}

/// Number of 100-nanosecond intervals between 1601-01-01 and 1970-01-01 UTC.
pub const FILETIME_UNIX_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

/// Converts a Windows `FILETIME` (100-ns intervals since 1601-01-01 UTC) to an
/// ISO-8601 UTC timestamp string with millisecond precision.
pub fn format_filetime_iso8601(start_time_100ns: u64) -> String {
    if start_time_100ns < FILETIME_UNIX_EPOCH_DIFF_100NS {
        return "1970-01-01T00:00:00.000Z".to_string();
    }
    let unix_100ns = start_time_100ns - FILETIME_UNIX_EPOCH_DIFF_100NS;
    let secs = (unix_100ns / 10_000_000) as i64;
    let nanos = ((unix_100ns % 10_000_000) * 100) as u32;
    match DateTime::<Utc>::from_timestamp(secs, nanos) {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => "1970-01-01T00:00:00.000Z".to_string(),
    }
}

/// Returns current wall-clock UTC time as Windows FILETIME 100-ns ticks.
pub fn now_filetime_100ns() -> u64 {
    let now = Utc::now();
    let secs = now.timestamp().max(0) as u64;
    let nanos = now.timestamp_subsec_nanos() as u64;
    FILETIME_UNIX_EPOCH_DIFF_100NS
        .saturating_add(secs.saturating_mul(10_000_000))
        .saturating_add(nanos / 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion_formats_utc() {
        // 2026-12-23T10:15:01.204Z
        let dt = DateTime::parse_from_rfc3339("2026-12-23T10:15:01.204Z")
            .unwrap()
            .with_timezone(&Utc);
        let ft = FILETIME_UNIX_EPOCH_DIFF_100NS
            + (dt.timestamp() as u64) * 10_000_000
            + (dt.timestamp_subsec_nanos() as u64) / 100;
        assert_eq!(format_filetime_iso8601(ft), "2026-12-23T10:15:01.204Z");
    }

    #[test]
    fn filetime_before_unix_epoch_clamps() {
        assert_eq!(format_filetime_iso8601(0), "1970-01-01T00:00:00.000Z");
    }
}

