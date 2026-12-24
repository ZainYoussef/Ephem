//! Optional active IPv4 TCP socket reset via `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`.
//!
//! IMPORTANT: `MIB_TCPROW` addresses and ports are in **network byte order** and MUST be copied
//! verbatim from `MIB_TCPROW_OWNER_PID` without applying `from_be` / `to_be`.
//! IPv6 active socket reset is outside v0.1 scope.

use std::collections::HashSet;

#[derive(Debug, Default)]
pub struct TcpResetResult {
    pub reset_count: usize,
    pub failed_count: usize,
}

#[cfg(windows)]
pub fn reset_established_for_pids(target_pids: &HashSet<u32>) -> TcpResetResult {
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB,
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut result = TcpResetResult::default();
    if target_pids.is_empty() {
        return result;
    }

    // Retry up to 3 times on ERROR_INSUFFICIENT_BUFFER with formal u64 alignment.
    let mut size: u32 = 0;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..3 {
        // SAFETY: Querying required buffer size for TCPv4 table.
        let ret = unsafe {
            GetExtendedTcpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut c_void)
                },
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == 0 && !buf.is_empty() {
            ok = true;
            break;
        }
        if ret == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
            let words = (size as usize).div_ceil(size_of::<u64>()).saturating_add(8);
            buf.resize(words, 0);
        } else {
            break;
        }
    }
    if !ok {
        return result;
    }

    let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
    if buf_bytes < size_of::<u32>() {
        return result;
    }
    // SAFETY: `buf` is 8-byte aligned and `ret == 0` guarantees a valid `MIB_TCPTABLE_OWNER_PID`.
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let Some(rows_bytes) = count.checked_mul(size_of::<MIB_TCPROW_OWNER_PID>()) else {
        return result;
    };
    let Some(needed) = size_of::<u32>().checked_add(rows_bytes) else {
        return result;
    };
    if needed > buf_bytes {
        return result;
    }

    for i in 0..count {
        // SAFETY: Bounds validated above; `table.table` holds `dwNumEntries` rows within `buf`.
        let row = unsafe { &*table.table.as_ptr().add(i) };
        if !target_pids.contains(&row.dwOwningPid) {
            continue;
        }
        if row.dwState != MIB_TCP_STATE_ESTAB.0 as u32
            && row.dwState != MIB_TCP_STATE_SYN_SENT.0 as u32
        {
            continue;
        }
        // Skip loopback 127.0.0.0/8 (first byte in network byte order).
        let remote_bytes = row.dwRemoteAddr.to_ne_bytes();
        if remote_bytes[0] == 127 {
            continue;
        }

        // Copy addresses and ports VERBATIM in network byte order.
        let kill_row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32,
            },
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwRemoteAddr: row.dwRemoteAddr,
            dwRemotePort: row.dwRemotePort,
        };
        // SAFETY: Calling `SetTcpEntry` with verbatim network-byte-order row to reset TCB.
        let err = unsafe { SetTcpEntry(&kill_row) };
        if err == 0 {
            result.reset_count += 1;
        } else {
            result.failed_count += 1;
        }
    }

    result
}

#[cfg(not(windows))]
pub fn reset_established_for_pids(_target_pids: &HashSet<u32>) -> TcpResetResult {
    TcpResetResult::default()
}
