pub mod config;
pub mod dns_cache;
pub mod event;
pub mod exporter;
pub mod file_cache;
pub mod ids;
pub mod ipc;
pub mod pid_filter;
pub mod process_tree;
pub mod replay;
pub mod rules;
pub mod schema;
pub mod store;
pub mod traits;

pub use config::{
    is_critical_os_exe, AgentMatcher, AppConfig, ConfigError, GeneralConfig, PanicAction, Rule,
    RuleAction, CRITICAL_OS_EXES,
};
pub use dns_cache::{parse_dns_query_results, DnsCache};
pub use event::{
    AgentEvent, AttributionQuality, Category, ControlActionKind, EventPayload, FileOp, IpVersion,
    NetProtocol, Severity, SCHEMA_VERSION,
};
pub use exporter::{export_snapshot_jsonl, redact_cmdline, JsonlExporter};
pub use file_cache::{normalize_windows_path, path_for_glob, DosDeviceMap, FileObjectCache};
pub use ids::{format_filetime_iso8601, now_filetime_100ns, ProcessKey, SessionId, SessionProcessId};
pub use ipc::{
    AgentSessionDto, BannerDto, ConfigSummaryDto, HealthSnapshotDto, IpcCommand, IpcRequest,
    IpcResponse, IPC_PIPE_NAME, IPC_VERSION, MAX_IPC_EVENTS_PER_BATCH, MAX_IPC_LINE_BYTES,
    ProcessNodeDto,
};
pub use pid_filter::PidFilter;
pub use process_tree::{AgentSession, ProcessNode, ProcessStartInput, ProcessTreeTracker, SessionStatus};
pub use replay::{load_jsonl_replay, ReplaySummary};
pub use rules::{RuleMatch, RulesEngine};
pub use schema::{sample_schema_output, DEFAULT_RULES_TOML};
pub use store::{BoundedEventStore, EventFilter};
pub use traits::{ControlResult, IsolationBackend, ProcessControlBackend, TelemetrySource, WfpBlockEntry};

