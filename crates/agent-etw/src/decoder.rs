//! Raw telemetry event types and fast-path ETW callback decoders
//! (Kernel-Process, PID-filtered Kernel-File, payload-PID Kernel-Network, unfiltered DNS-Client).

use agent_core::{FileOp, IpVersion, NetProtocol};
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;

#[derive(Debug, Clone)]
pub enum RawProcEvent {
    Start {
        pid: u32,
        ppid: u32,
        start_time_100ns: u64,
        exe_path: String,
        exe_name: String,
        cmdline: Option<String>,
        seeded: bool,
    },
    Exit {
        pid: u32,
        start_time_100ns: Option<u64>,
        exit_time_100ns: u64,
        exit_code: u32,
    },
}

#[derive(Debug, Clone)]
pub enum RawFileKind {
    CacheName {
        file_object: u64,
        file_key: Option<u64>,
        raw_path: String,
    },
    Close {
        file_object: u64,
        file_key: Option<u64>,
    },
    Op {
        op: FileOp,
        file_object: u64,
        file_key: Option<u64>,
        raw_path: Option<String>,
        bytes_approx: u64,
    },
}

#[derive(Debug, Clone)]
pub enum RawTelemetryEvent {
    File {
        pid: u32,
        timestamp_100ns: u64,
        kind: RawFileKind,
    },
    Net {
        pid: u32,
        timestamp_100ns: u64,
        protocol: NetProtocol,
        ip_version: IpVersion,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        seeded: bool,
    },
    Dns {
        query_name: String,
        query_results: String,
    },
    SyntheticInput {
        x: i32,
        y: i32,
        button: String,
        injected_flags: u32,
        timestamp_100ns: u64,
    },
}

#[derive(Default)]
pub struct EtwCounters {
    pub channel_dropped: AtomicU64,
    pub decode_errors: AtomicU64,
    pub cmdline_missing_count: AtomicU64,
    pub events_lost: AtomicU64,
    pub buffers_lost: AtomicU64,
    pub working_set_bytes: AtomicU64,
    pub cpu_percent_x100: AtomicU64,
    pub cb_total: AtomicU64,
    pub cb_proc: AtomicU64,
    pub cb_proc_decoded: AtomicU64,
    pub cb_file: AtomicU64,
    pub cb_net: AtomicU64,
    pub cb_dns: AtomicU64,
}

pub fn extract_exe_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

#[cfg(windows)]
pub mod win {
    use super::*;
    use crate::guids::{
        EVENT_ID_DNS_QUERY_COMPLETED, EVENT_ID_DNS_QUERY_RESULT, EVENT_ID_PROCESS_START,
        EVENT_ID_PROCESS_STOP, GUID_DNS_CLIENT, GUID_KERNEL_FILE, GUID_KERNEL_NETWORK,
        GUID_KERNEL_PROCESS,
    };
    use crate::tdh_layout::with_cached_layout;
    use agent_core::PidFilter;
    use std::sync::atomic::Ordering;
    use windows::Win32::System::Diagnostics::Etw::{EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD};

    // Microsoft-Windows-Kernel-File event IDs (verified via `wevtutil gp Microsoft-Windows-Kernel-File /ge:true /gm:true`).
    const FILE_ID_NAME_CREATE: u16 = 10;
    const FILE_ID_NAME_DELETE: u16 = 11;
    const FILE_ID_CREATE: u16 = 12;
    const FILE_ID_CLEANUP: u16 = 13;
    const FILE_ID_CLOSE: u16 = 14;
    const FILE_ID_READ: u16 = 15;
    const FILE_ID_WRITE: u16 = 16;
    const FILE_ID_SET_INFO: u16 = 17;
    const FILE_ID_SET_DELETE: u16 = 18;
    const FILE_ID_RENAME: u16 = 19;
    const FILE_ID_QUERY_INFO: u16 = 22;
    const FILE_ID_DELETE_PATH: u16 = 26;
    const FILE_ID_RENAME_PATH: u16 = 27;
    const FILE_ID_CREATE_NEW: u16 = 30;

    // Microsoft-Windows-Kernel-Network event IDs (TCP connect / UDP send/recv).
    const NET_ID_TCPV4_CONNECT: u16 = 12;
    const NET_ID_TCPV6_CONNECT: u16 = 28;
    const NET_ID_UDPV4_SEND: u16 = 42;
    const NET_ID_UDPV4_RECV: u16 = 43;
    const NET_ID_UDPV6_SEND: u16 = 58;
    const NET_ID_UDPV6_RECV: u16 = 59;

    fn record_slice(record: &EVENT_RECORD) -> Option<(&[u8], usize)> {
        let len = record.UserDataLength as usize;
        if len == 0 || record.UserData.is_null() {
            return None;
        }
        // SAFETY: `record.UserData` is valid for `record.UserDataLength` bytes during EventRecordCallback.
        let slice = unsafe { std::slice::from_raw_parts(record.UserData as *const u8, len) };
        let ptr_sz = if (record.EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER as u16) != 0 {
            4
        } else {
            8
        };
        Some((slice, ptr_sz))
    }

    pub fn decode_process_record(
        record: &EVENT_RECORD,
        counters: &EtwCounters,
    ) -> Option<RawProcEvent> {
        if record.EventHeader.ProviderId != GUID_KERNEL_PROCESS {
            return None;
        }
        let id = record.EventHeader.EventDescriptor.Id;
        if id != EVENT_ID_PROCESS_START && id != EVENT_ID_PROCESS_STOP {
            return None;
        }

        let (user_data, pointer_size) = match record_slice(record) {
            Some(v) => v,
            None => {
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let timestamp = record.EventHeader.TimeStamp.max(0) as u64;

        with_cached_layout(record, |layout| {
            let layout = layout.or_else(|| {
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                None
            })?;
            let fields = layout.read_fields(user_data, pointer_size).or_else(|| {
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                None
            })?;

            let pid = fields.process_id.unwrap_or(record.EventHeader.ProcessId);
            if id == EVENT_ID_PROCESS_START {
                let ppid = fields.parent_process_id.unwrap_or(0);
                let start_time_100ns = fields.create_time.unwrap_or(timestamp);
                let exe_path = fields.image_name.unwrap_or_default();
                let exe_name = extract_exe_name(&exe_path);
                let cmdline = fields.command_line.filter(|s| !s.is_empty());
                Some(RawProcEvent::Start {
                    pid,
                    ppid,
                    start_time_100ns,
                    exe_path,
                    exe_name,
                    cmdline,
                    seeded: false,
                })
            } else {
                Some(RawProcEvent::Exit {
                    pid,
                    start_time_100ns: fields.create_time,
                    exit_time_100ns: timestamp,
                    exit_code: fields.exit_code.unwrap_or(0),
                })
            }
        })
    }

    /// PID-filtered fast-path decoder for `Microsoft-Windows-Kernel-File`.
    /// Checks `PidFilter::is_tracked_hot` FIRST with zero allocations on untracked PIDs.
    pub fn decode_file_record(
        record: &EVENT_RECORD,
        pid_filter: &PidFilter,
        track_file_info_ops: bool,
        counters: &EtwCounters,
    ) -> Option<RawTelemetryEvent> {
        if record.EventHeader.ProviderId != GUID_KERNEL_FILE {
            return None;
        }
        let pid = record.EventHeader.ProcessId;
        if !pid_filter.is_tracked_hot(pid) {
            return None;
        }

        let id = record.EventHeader.EventDescriptor.Id;
        if !track_file_info_ops && id == FILE_ID_QUERY_INFO {
            return None;
        }
        if id == FILE_ID_CLEANUP || id == FILE_ID_NAME_DELETE {
            return None;
        }

        let (user_data, pointer_size) = record_slice(record)?;
        let timestamp_100ns = record.EventHeader.TimeStamp.max(0) as u64;

        // Windows NTFS delete disposition classes for SetInformation (ID 17):
        // FileDispositionInformation (13) and FileDispositionInformationEx (64).
        const FILE_DISPOSITION_INFO: u32 = 13;
        const FILE_DISPOSITION_INFO_EX: u32 = 64;
        // FILE_DELETE_ON_CLOSE flag in CreateOptions (Create / CreateNewFile).
        const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
        // High byte of CreateOptions carries CreateDisposition; 1 == FILE_OPEN (open existing / PATH probe).
        const FILE_OPEN_DISP: u32 = 1;

        with_cached_layout(record, |layout| {
            let layout = layout?;
            let fields = layout.read_fields(user_data, pointer_size).or_else(|| {
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                None
            })?;
            // Carry both non-zero FileObject and FileKey so FileObjectCache dual-indexes them.
            let raw_fo = fields.file_object.filter(|&v| v != 0);
            let raw_fk = fields.file_key.filter(|&v| v != 0);
            let file_object = raw_fo.or(raw_fk)?;
            let file_key = raw_fk.filter(|&fk| fk != file_object);

            let kind = match id {
                FILE_ID_NAME_CREATE => {
                    let raw_path = fields.file_name?;
                    RawFileKind::CacheName {
                        file_object,
                        file_key,
                        raw_path,
                    }
                }
                FILE_ID_CREATE | FILE_ID_CREATE_NEW => {
                    let delete_on_close = fields
                        .create_options
                        .is_some_and(|opts| (opts & FILE_DELETE_ON_CLOSE) != 0);
                    let is_open_only = id == FILE_ID_CREATE
                        && !delete_on_close
                        && fields
                            .create_options
                            .is_some_and(|opts| ((opts >> 24) & 0xFF) == FILE_OPEN_DISP);
                    if is_open_only {
                        // Cache handle -> path for future Read/Write/Delete/Rename without logging
                        // noisy failed/open-only PATH probes (e.g. pwsh.com/.exe/.bat) as file_create.
                        let raw_path = fields.file_name?;
                        RawFileKind::CacheName {
                            file_object,
                            file_key,
                            raw_path,
                        }
                    } else {
                        RawFileKind::Op {
                            op: if delete_on_close {
                                FileOp::Delete
                            } else {
                                FileOp::Create
                            },
                            file_object,
                            file_key,
                            raw_path: fields.file_name,
                            bytes_approx: 0,
                        }
                    }
                }
                FILE_ID_CLOSE => RawFileKind::Close {
                    file_object,
                    file_key,
                },
                FILE_ID_READ => RawFileKind::Op {
                    op: FileOp::Read,
                    file_object,
                    file_key,
                    raw_path: fields.file_name,
                    bytes_approx: fields.io_size.unwrap_or(0),
                },
                FILE_ID_WRITE => RawFileKind::Op {
                    op: FileOp::Write,
                    file_object,
                    file_key,
                    raw_path: fields.file_name,
                    bytes_approx: fields.io_size.unwrap_or(0),
                },
                FILE_ID_SET_DELETE | FILE_ID_DELETE_PATH => RawFileKind::Op {
                    op: FileOp::Delete,
                    file_object,
                    file_key,
                    raw_path: fields.file_name,
                    bytes_approx: 0,
                },
                FILE_ID_RENAME | FILE_ID_RENAME_PATH => RawFileKind::Op {
                    op: FileOp::Rename,
                    file_object,
                    file_key,
                    raw_path: fields.file_name,
                    bytes_approx: 0,
                },
                FILE_ID_QUERY_INFO => RawFileKind::Op {
                    op: FileOp::QueryInfo,
                    file_object,
                    file_key,
                    raw_path: fields.file_name,
                    bytes_approx: 0,
                },
                FILE_ID_SET_INFO => {
                    let is_delete_disp = matches!(
                        fields.info_class,
                        Some(FILE_DISPOSITION_INFO | FILE_DISPOSITION_INFO_EX)
                    );
                    if !is_delete_disp && !track_file_info_ops {
                        return None;
                    }
                    RawFileKind::Op {
                        op: if is_delete_disp {
                            FileOp::Delete
                        } else {
                            FileOp::SetInfo
                        },
                        file_object,
                        file_key,
                        raw_path: fields.file_name,
                        bytes_approx: 0,
                    }
                }
                _ => return None,
            };
            Some(RawTelemetryEvent::File {
                pid,
                timestamp_100ns,
                kind,
            })
        })
    }

    /// Decoder for `Microsoft-Windows-Kernel-Network`.
    /// IMPORTANT: Filters on payload `PID`, NOT solely `Header.ProcessId`.
    pub fn decode_network_record(
        record: &EVENT_RECORD,
        pid_filter: &PidFilter,
        counters: &EtwCounters,
    ) -> Option<RawTelemetryEvent> {
        if record.EventHeader.ProviderId != GUID_KERNEL_NETWORK {
            return None;
        }
        let id = record.EventHeader.EventDescriptor.Id;
        let (protocol, ip_version) = match id {
            NET_ID_TCPV4_CONNECT => (NetProtocol::Tcp, IpVersion::V4),
            NET_ID_TCPV6_CONNECT => (NetProtocol::Tcp, IpVersion::V6),
            NET_ID_UDPV4_SEND | NET_ID_UDPV4_RECV => (NetProtocol::Udp, IpVersion::V4),
            NET_ID_UDPV6_SEND | NET_ID_UDPV6_RECV => (NetProtocol::Udp, IpVersion::V6),
            _ => return None, // Skip per-packet TCP Send/Recv rows
        };

        let (user_data, pointer_size) = record_slice(record)?;
        let timestamp_100ns = record.EventHeader.TimeStamp.max(0) as u64;

        with_cached_layout(record, |layout| {
            let layout = layout?;
            let fields = layout.read_fields(user_data, pointer_size).or_else(|| {
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                None
            })?;
            // Must decode payload PID first!
            let pid = fields.process_id?;
            if !pid_filter.is_tracked_hot(pid) {
                return None;
            }
            let local_ip = fields.src_ip?;
            let remote_ip = fields.dst_ip?;
            let local_port = fields.src_port.unwrap_or(0);
            let remote_port = fields.dst_port.unwrap_or(0);

            Some(RawTelemetryEvent::Net {
                pid,
                timestamp_100ns,
                protocol,
                ip_version,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                seeded: false,
            })
        })
    }

    /// Unfiltered decoder for `Microsoft-Windows-DNS-Client` (shared `svchost.exe` Dnscache).
    pub fn decode_dns_record(
        record: &EVENT_RECORD,
        counters: &EtwCounters,
    ) -> Option<RawTelemetryEvent> {
        if record.EventHeader.ProviderId != GUID_DNS_CLIENT {
            return None;
        }
        let id = record.EventHeader.EventDescriptor.Id;
        if id != EVENT_ID_DNS_QUERY_COMPLETED && id != EVENT_ID_DNS_QUERY_RESULT {
            return None;
        }
        let (user_data, pointer_size) = record_slice(record)?;

        with_cached_layout(record, |layout| {
            let layout = layout?;
            let fields = layout.read_fields(user_data, pointer_size).or_else(|| {
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                None
            })?;
            let query_name = fields.query_name?;
            let query_results = fields.query_results?;
            if query_results.is_empty() {
                return None;
            }
            Some(RawTelemetryEvent::Dns {
                query_name,
                query_results,
            })
        })
    }
}
