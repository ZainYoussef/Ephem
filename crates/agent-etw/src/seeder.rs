//! Startup process seeder (Toolhelp32 + NtQueryInformationProcess cmdline),
//! TCP/UDP socket seeder (`GetExtendedTcpTable` / `GetExtendedUdpTable`), and `DosDeviceMap` builder.

#[cfg(windows)]
use crate::decoder::{extract_exe_name, RawProcEvent, RawTelemetryEvent};
#[cfg(windows)]
use agent_core::{DosDeviceMap, IpVersion, NetProtocol};
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::mem::size_of;
#[cfg(windows)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use windows::core::{s, w, PCWSTR, PWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
#[cfg(windows)]
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_TCP_STATE_LISTEN, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
#[cfg(windows)]
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[cfg(windows)]
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
#[cfg(windows)]
const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
#[cfg(windows)]
const STATUS_BUFFER_TOO_SMALL: i32 = -1073741789; // 0xC0000023

#[cfg(windows)]
type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[cfg(windows)]
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[cfg(windows)]
fn resolve_nt_query_info_process() -> Option<NtQueryInformationProcessFn> {
    use std::sync::OnceLock;
    static FN: OnceLock<Option<NtQueryInformationProcessFn>> = OnceLock::new();
    *FN.get_or_init(|| {
        // SAFETY: Querying already-loaded system module `ntdll.dll`.
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) }.ok()?;
        // SAFETY: `NtQueryInformationProcess` is a stable ntdll export.
        let proc_addr = unsafe { GetProcAddress(ntdll, s!("NtQueryInformationProcess")) }?;
        // SAFETY: Signature matches the Windows NT kernel API `NtQueryInformationProcess`.
        let func: NtQueryInformationProcessFn = unsafe { std::mem::transmute(proc_addr) };
        Some(func)
    })
}

/// Attempts to query a process's command line via `NtQueryInformationProcess(ProcessCommandLineInformation = 60)`.
#[cfg(windows)]
pub fn query_process_cmdline(pid: u32) -> Option<String> {
    let nt_query = resolve_nt_query_info_process()?;
    // SAFETY: Opening handle with minimal `PROCESS_QUERY_LIMITED_INFORMATION` right.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let result = query_cmdline_with_handle(nt_query, handle);
    // SAFETY: Valid handle returned by `OpenProcess`.
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

/// Attempts to query a process's full Win32 executable path via `QueryFullProcessImageNameW`.
#[cfg(windows)]
pub fn query_process_image_path(pid: u32) -> Option<String> {
    // SAFETY: Opening handle with minimal `PROCESS_QUERY_LIMITED_INFORMATION` right.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut path_buf = vec![0u16; 1024];
    let mut path_len = path_buf.len() as u32;
    // SAFETY: Valid handle, buffer, and mutable length pointer.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(path_buf.as_mut_ptr()),
            &mut path_len,
        )
    }
    .is_ok();
    // SAFETY: Valid handle returned by `OpenProcess`.
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok && path_len > 0 {
        Some(String::from_utf16_lossy(&path_buf[..path_len as usize]))
    } else {
        None
    }
}

#[cfg(windows)]
fn query_cmdline_with_handle(
    nt_query: NtQueryInformationProcessFn,
    handle: HANDLE,
) -> Option<String> {
    let mut buf_len: u32 = 1024;
    for _ in 0..4 {
        let mut buf = vec![0u8; buf_len as usize];
        let mut ret_len: u32 = 0;
        // SAFETY: `buf` is valid for `buf_len` bytes; `ret_len` is a valid out pointer.
        let status = unsafe {
            nt_query(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf_len,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL {
            buf_len = ret_len.max(buf_len.saturating_mul(2)).min(65_536);
            continue;
        }
        if status < 0 || (buf.len() < size_of::<UnicodeString>()) {
            return None;
        }
        // SAFETY: `buf` starts with a `UNICODE_STRING` populated by `NtQueryInformationProcess`.
        let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
        if us.buffer.is_null() || us.length == 0 {
            return None;
        }
        let byte_start = us.buffer as usize;
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + buf.len();
        let byte_end = byte_start.checked_add(us.length as usize)?;
        if byte_start < buf_start || byte_end > buf_end {
            return None;
        }
        let units = (us.length as usize) / 2;
        // SAFETY: Verified `us.buffer` lies strictly inside `buf` with `units` UTF-16 code units.
        let slice = unsafe { std::slice::from_raw_parts(us.buffer, units) };
        return Some(String::from_utf16_lossy(slice));
    }
    None
}

/// Builds a `DosDeviceMap` using `GetLogicalDriveStringsW` + `QueryDosDeviceW`.
#[cfg(windows)]
pub fn build_dos_device_map() -> DosDeviceMap {
    let mut map = DosDeviceMap::new();
    let mut drives_buf = vec![0u16; 512];
    // SAFETY: Buffer size passed accurately to `GetLogicalDriveStringsW`.
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut drives_buf)) } as usize;
    if len == 0 || len > drives_buf.len() {
        return map;
    }

    let slice = &drives_buf[..len];
    for part in slice.split(|&c| c == 0) {
        if part.len() < 2 {
            continue;
        }
        let drive_str = String::from_utf16_lossy(part);
        let drive_no_slash = drive_str.trim_end_matches('\\');
        let mut wide_drive: Vec<u16> = drive_no_slash.encode_utf16().collect();
        wide_drive.push(0);

        let mut target_buf = vec![0u16; 512];
        // SAFETY: `wide_drive` is NUL-terminated; `target_buf` is valid for its length.
        let target_len =
            unsafe { QueryDosDeviceW(PCWSTR(wide_drive.as_ptr()), Some(&mut target_buf)) } as usize;
        if target_len > 0 && target_len <= target_buf.len() {
            if let Some(first) = target_buf[..target_len].split(|&c| c == 0).next() {
                if !first.is_empty() {
                    let dev = String::from_utf16_lossy(first);
                    map.insert(dev, drive_no_slash.to_string());
                }
            }
        }
    }
    map
}

#[cfg(windows)]
fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

/// Captures currently running processes sorted ascending by `start_time_100ns`.
#[cfg(windows)]
pub fn seed_running_processes() -> Vec<RawProcEvent> {
    let mut out = Vec::new();
    // SAFETY: Calling Toolhelp32 snapshot for processes.
    let snap = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(h) => h,
        Err(_) => return out,
    };

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    // SAFETY: `snap` is a valid snapshot handle and `entry.dwSize` is initialized.
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) }.is_ok();
    let nt_query = resolve_nt_query_info_process();

    while ok {
        let pid = entry.th32ProcessID;
        let ppid = entry.th32ParentProcessID;
        if pid != 0 && pid != 4 {
            // SAFETY: Minimal query right; fails soft on PPL/system processes.
            if let Ok(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
                let mut creation = FILETIME::default();
                let mut exit = FILETIME::default();
                let mut kernel = FILETIME::default();
                let mut user = FILETIME::default();
                // SAFETY: Valid process handle and output FILETIME pointers.
                let times_ok =
                    unsafe { GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) }
                        .is_ok();
                let start_time_100ns = if times_ok {
                    filetime_to_u64(creation)
                } else {
                    // Never fabricate a creation time; 0 marks the process unverified so
                    // destructive control operations refuse to act on it.
                    0
                };

                let mut path_buf = vec![0u16; 1024];
                let mut path_len = path_buf.len() as u32;
                // SAFETY: Valid handle, buffer, and mutable length pointer.
                let exe_path = if unsafe {
                    QueryFullProcessImageNameW(
                        h,
                        PROCESS_NAME_WIN32,
                        PWSTR(path_buf.as_mut_ptr()),
                        &mut path_len,
                    )
                }
                .is_ok()
                {
                    String::from_utf16_lossy(&path_buf[..path_len as usize])
                } else {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    String::from_utf16_lossy(&entry.szExeFile[..end])
                };

                let exe_name = extract_exe_name(&exe_path);
                let cmdline = nt_query.and_then(|f| query_cmdline_with_handle(f, h));

                // SAFETY: Closing valid handle opened by `OpenProcess`.
                unsafe {
                    let _ = CloseHandle(h);
                }

                out.push(RawProcEvent::Start {
                    pid,
                    ppid,
                    start_time_100ns,
                    exe_path,
                    exe_name,
                    cmdline,
                    seeded: true,
                });
            }
        }
        // SAFETY: Advancing iteration with valid snapshot handle.
        ok = unsafe { Process32NextW(snap, &mut entry) }.is_ok();
    }

    // SAFETY: Closing valid snapshot handle.
    unsafe {
        let _ = CloseHandle(snap);
    }

    out.sort_by_key(|ev| match ev {
        RawProcEvent::Start {
            start_time_100ns, ..
        } => *start_time_100ns,
        RawProcEvent::Exit { .. } => u64::MAX,
    });
    out
}

/// Captures open IPv4/IPv6 TCP and UDP sockets (`seeded: true`), skipping LISTEN and unbound rows.
#[cfg(windows)]
pub fn seed_open_sockets() -> Vec<RawTelemetryEvent> {
    let mut out = Vec::new();
    let ts = agent_core::now_filetime_100ns();
    seed_tcp_v4(&mut out, ts);
    seed_tcp_v6(&mut out, ts);
    seed_udp_v4(&mut out, ts);
    seed_udp_v6(&mut out, ts);
    out
}

#[cfg(windows)]
fn port_from_network_dword(dw: u32) -> u16 {
    u16::from_be((dw & 0xFFFF) as u16)
}

#[cfg(windows)]
fn seed_tcp_v4(out: &mut Vec<RawTelemetryEvent>, ts: u64) {
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size for TCPv4 table.
    let _ = unsafe {
        GetExtendedTcpTable(None, &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is allocated to `size` bytes returned by the size query.
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != 0 {
        return;
    }
    // SAFETY: `ret == 0` guarantees a valid `MIB_TCPTABLE_OWNER_PID` header.
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    for i in 0..count {
        // SAFETY: `table.table` holds `dwNumEntries` rows within `buf`.
        let row = unsafe { &*table.table.as_ptr().add(i) };
        if row.dwState == MIB_TCP_STATE_LISTEN.0 as u32 || row.dwRemoteAddr == 0 {
            continue;
        }
        out.push(RawTelemetryEvent::Net {
            pid: row.dwOwningPid,
            timestamp_100ns: ts,
            protocol: NetProtocol::Tcp,
            ip_version: IpVersion::V4,
            local_ip: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
            local_port: port_from_network_dword(row.dwLocalPort),
            remote_ip: IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())),
            remote_port: port_from_network_dword(row.dwRemotePort),
            seeded: true,
        });
    }
}

#[cfg(windows)]
fn seed_tcp_v6(out: &mut Vec<RawTelemetryEvent>, ts: u64) {
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size for TCPv6 table.
    let _ = unsafe {
        GetExtendedTcpTable(None, &mut size, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is allocated to `size` bytes returned by the size query.
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != 0 {
        return;
    }
    // SAFETY: `ret == 0` guarantees a valid `MIB_TCP6TABLE_OWNER_PID` header.
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    for i in 0..count {
        // SAFETY: `table.table` holds `dwNumEntries` rows within `buf`.
        let row = unsafe { &*table.table.as_ptr().add(i) };
        if row.dwState == MIB_TCP_STATE_LISTEN.0 as u32 || row.ucRemoteAddr == [0u8; 16] {
            continue;
        }
        out.push(RawTelemetryEvent::Net {
            pid: row.dwOwningPid,
            timestamp_100ns: ts,
            protocol: NetProtocol::Tcp,
            ip_version: IpVersion::V6,
            local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: port_from_network_dword(row.dwLocalPort),
            remote_ip: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
            remote_port: port_from_network_dword(row.dwRemotePort),
            seeded: true,
        });
    }
}

#[cfg(windows)]
fn seed_udp_v4(out: &mut Vec<RawTelemetryEvent>, ts: u64) {
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size for UDPv4 table.
    let _ = unsafe {
        GetExtendedUdpTable(None, &mut size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
    };
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is allocated to `size` bytes returned by the size query.
    let ret = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != 0 {
        return;
    }
    // SAFETY: `ret == 0` guarantees a valid `MIB_UDPTABLE_OWNER_PID` header.
    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    for i in 0..count {
        // SAFETY: `table.table` holds `dwNumEntries` rows within `buf`.
        let row = unsafe { &*table.table.as_ptr().add(i) };
        if row.dwLocalAddr == 0 && row.dwLocalPort == 0 {
            continue;
        }
        out.push(RawTelemetryEvent::Net {
            pid: row.dwOwningPid,
            timestamp_100ns: ts,
            protocol: NetProtocol::Udp,
            ip_version: IpVersion::V4,
            local_ip: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
            local_port: port_from_network_dword(row.dwLocalPort),
            remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            remote_port: 0,
            seeded: true,
        });
    }
}

#[cfg(windows)]
fn seed_udp_v6(out: &mut Vec<RawTelemetryEvent>, ts: u64) {
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size for UDPv6 table.
    let _ = unsafe {
        GetExtendedUdpTable(None, &mut size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
    };
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is allocated to `size` bytes returned by the size query.
    let ret = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != 0 {
        return;
    }
    // SAFETY: `ret == 0` guarantees a valid `MIB_UDP6TABLE_OWNER_PID` header.
    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    for i in 0..count {
        // SAFETY: `table.table` holds `dwNumEntries` rows within `buf`.
        let row = unsafe { &*table.table.as_ptr().add(i) };
        if row.ucLocalAddr == [0u8; 16] && row.dwLocalPort == 0 {
            continue;
        }
        out.push(RawTelemetryEvent::Net {
            pid: row.dwOwningPid,
            timestamp_100ns: ts,
            protocol: NetProtocol::Udp,
            ip_version: IpVersion::V6,
            local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: port_from_network_dword(row.dwLocalPort),
            remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            remote_port: 0,
            seeded: true,
        });
    }
}
