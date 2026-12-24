//! Runtime-cached TDH layout resolver and bounds-checked UserData readers.

#[cfg(windows)]
use std::cell::RefCell;
#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::net::IpAddr;
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Etw::{
    TdhGetEventInformation, EVENT_RECORD, TDH_INTYPE_ANSISTRING, TDH_INTYPE_BINARY,
    TDH_INTYPE_BOOLEAN, TDH_INTYPE_FILETIME, TDH_INTYPE_GUID, TDH_INTYPE_HEXINT32,
    TDH_INTYPE_HEXINT64, TDH_INTYPE_INT32, TDH_INTYPE_INT64, TDH_INTYPE_INT8,
    TDH_INTYPE_POINTER, TDH_INTYPE_SID, TDH_INTYPE_UINT16, TDH_INTYPE_UINT32, TDH_INTYPE_UINT64,
    TDH_INTYPE_UINT8, TDH_INTYPE_UNICODESTRING, TDH_INTYPE_WBEMSID, TRACE_EVENT_INFO,
};

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct PropMeta {
    pub name: String,
    pub in_type: u16,
    pub fixed_len: Option<usize>,
    pub count: u16,
    pub is_dynamic_or_struct: bool,
}

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct EventLayout {
    pub props: Vec<PropMeta>,
}

#[cfg(windows)]
impl EventLayout {
    /// Extracts requested fields sequentially from `user_data` using cached TDH property metadata.
    pub fn read_fields(&self, user_data: &[u8], pointer_size: usize) -> Option<DecodedFields> {
        let mut out = DecodedFields::default();
        let mut offset = 0usize;

        for prop in &self.props {
            if prop.is_dynamic_or_struct {
                // Struct or dynamic length/count reference: stop safely rather than corrupting offsets.
                break;
            }
            if offset > user_data.len() {
                return None;
            }
            let slice = &user_data[offset..];
            match prop.in_type {
                x if x == TDH_INTYPE_UINT8.0 as u16 || x == TDH_INTYPE_INT8.0 as u16 => {
                    let len = prop.count.max(1) as usize;
                    if slice.len() < len {
                        return None;
                    }
                    offset += len;
                }
                x if x == TDH_INTYPE_UINT16.0 as u16 => {
                    if let Some(val) = read_u16_le(slice) {
                        out.match_u16(&prop.name, val, slice);
                        offset += 2 * (prop.count.max(1) as usize);
                    } else {
                        return None;
                    }
                }
                x if x == TDH_INTYPE_UINT32.0 as u16
                    || x == TDH_INTYPE_INT32.0 as u16
                    || x == TDH_INTYPE_HEXINT32.0 as u16
                    || x == TDH_INTYPE_BOOLEAN.0 as u16 =>
                {
                    if let Some(val) = read_u32_le(slice) {
                        out.match_u32(&prop.name, val, slice);
                        offset += 4 * (prop.count.max(1) as usize);
                    } else {
                        return None;
                    }
                }
                x if x == TDH_INTYPE_UINT64.0 as u16
                    || x == TDH_INTYPE_INT64.0 as u16
                    || x == TDH_INTYPE_HEXINT64.0 as u16
                    || x == TDH_INTYPE_FILETIME.0 as u16 =>
                {
                    if let Some(val) = read_u64_le(slice) {
                        out.match_u64(&prop.name, val);
                        offset += 8 * (prop.count.max(1) as usize);
                    } else {
                        return None;
                    }
                }
                x if x == TDH_INTYPE_GUID.0 as u16 => {
                    let len = 16usize * (prop.count.max(1) as usize);
                    if slice.len() < len {
                        return None;
                    }
                    offset += len;
                }
                x if x == TDH_INTYPE_SID.0 as u16 => {
                    let sid_len = read_sid_len(slice)?;
                    if slice.len() < sid_len {
                        return None;
                    }
                    offset += sid_len;
                }
                x if x == TDH_INTYPE_WBEMSID.0 as u16 => {
                    let header = 2 * pointer_size;
                    if slice.len() < header {
                        return None;
                    }
                    let token_user_ptr = read_ptr_sized(slice, pointer_size)?;
                    if token_user_ptr == 0 {
                        offset += header;
                    } else {
                        let sid_len = read_sid_len(&slice[header..])?;
                        if slice.len() < header + sid_len {
                            return None;
                        }
                        offset += header + sid_len;
                    }
                }
                x if x == TDH_INTYPE_POINTER.0 as u16 => {
                    if let Some(val) = read_ptr_sized(slice, pointer_size) {
                        out.match_ptr(&prop.name, val);
                        offset += pointer_size * (prop.count.max(1) as usize);
                    } else {
                        return None;
                    }
                }
                x if x == TDH_INTYPE_UNICODESTRING.0 as u16 => {
                    let (s, consumed) = read_utf16z(slice)?;
                    out.match_str(&prop.name, s);
                    offset += consumed;
                }
                x if x == TDH_INTYPE_ANSISTRING.0 as u16 => {
                    let (s, consumed) = read_ansiz(slice)?;
                    out.match_str(&prop.name, s);
                    offset += consumed;
                }
                x if x == TDH_INTYPE_BINARY.0 as u16 => {
                    if let Some(flen) = prop.fixed_len {
                        let total = flen.saturating_mul(prop.count.max(1) as usize);
                        if slice.len() < total {
                            return None;
                        }
                        if total == 16 {
                            if let Some(ip6) = read_ip_v6(slice) {
                                out.match_ip(&prop.name, IpAddr::V6(ip6));
                            }
                        } else if total == 4 {
                            if let Some(ip4) = read_ip_v4(slice) {
                                out.match_ip(&prop.name, IpAddr::V4(ip4));
                            }
                        }
                        offset += total;
                    } else {
                        // Variable-length binary field whose length is unknown statically: stop parsing safely.
                        break;
                    }
                }
                _ => {
                    if let Some(flen) = prop.fixed_len {
                        let total = flen.saturating_mul(prop.count.max(1) as usize);
                        if slice.len() < total {
                            return None;
                        }
                        if total == 16 {
                            if let Some(ip6) = read_ip_v6(slice) {
                                out.match_ip(&prop.name, IpAddr::V6(ip6));
                            }
                        }
                        offset += total;
                    } else {
                        break;
                    }
                }
            }
        }

        Some(out)
    }
}

#[cfg(windows)]
#[derive(Debug, Default)]
pub struct DecodedFields {
    // Process fields
    pub process_id: Option<u32>,
    pub parent_process_id: Option<u32>,
    pub create_time: Option<u64>,
    pub exit_code: Option<u32>,
    pub image_name: Option<String>,
    pub command_line: Option<String>,

    // File fields
    pub file_object: Option<u64>,
    pub file_key: Option<u64>,
    pub file_name: Option<String>,
    pub io_size: Option<u64>,
    pub info_class: Option<u32>,
    pub create_options: Option<u32>,

    // Network fields
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub net_size: Option<u32>,

    // DNS fields
    pub query_name: Option<String>,
    pub query_results: Option<String>,
}

#[cfg(windows)]
impl DecodedFields {
    fn match_u16(&mut self, name: &str, val: u16, raw: &[u8]) {
        // Network ports in ETW Kernel-Network are often big-endian in payload.
        let be = raw
            .get(..2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .unwrap_or(val);
        if name.eq_ignore_ascii_case("sport") || name.eq_ignore_ascii_case("LocalPort") {
            self.src_port = Some(be);
        } else if name.eq_ignore_ascii_case("dport") || name.eq_ignore_ascii_case("RemotePort") {
            self.dst_port = Some(be);
        }
    }

    fn match_u32(&mut self, name: &str, val: u32, raw: &[u8]) {
        if name.eq_ignore_ascii_case("ProcessID") || name.eq_ignore_ascii_case("PID") {
            self.process_id = Some(val);
        } else if name.eq_ignore_ascii_case("ParentProcessID")
            || name.eq_ignore_ascii_case("ParentPID")
        {
            self.parent_process_id = Some(val);
        } else if name.eq_ignore_ascii_case("ExitCode") {
            self.exit_code = Some(val);
        } else if name.eq_ignore_ascii_case("IoSize") {
            self.io_size = Some(val as u64);
        } else if name.eq_ignore_ascii_case("InfoClass")
            || name.eq_ignore_ascii_case("FileInformationClass")
        {
            self.info_class = Some(val);
        } else if name.eq_ignore_ascii_case("CreateOptions") {
            self.create_options = Some(val);
        } else if name.eq_ignore_ascii_case("size") {
            self.net_size = Some(val);
        } else if name.eq_ignore_ascii_case("saddr") {
            if let Some(ip) = read_ip_v4(raw) {
                self.src_ip = Some(IpAddr::V4(ip));
            }
        } else if name.eq_ignore_ascii_case("daddr") {
            if let Some(ip) = read_ip_v4(raw) {
                self.dst_ip = Some(IpAddr::V4(ip));
            }
        }
    }

    fn match_u64(&mut self, name: &str, val: u64) {
        if name.eq_ignore_ascii_case("CreateTime") {
            self.create_time = Some(val);
        } else if name.eq_ignore_ascii_case("FileObject") {
            self.file_object = Some(val);
        } else if name.eq_ignore_ascii_case("FileKey") {
            self.file_key = Some(val);
        } else if name.eq_ignore_ascii_case("IoSize") {
            self.io_size = Some(val);
        }
    }

    fn match_ptr(&mut self, name: &str, val: u64) {
        if name.eq_ignore_ascii_case("FileObject") {
            self.file_object = Some(val);
        } else if name.eq_ignore_ascii_case("FileKey") {
            self.file_key = Some(val);
        }
    }

    fn match_ip(&mut self, name: &str, ip: IpAddr) {
        if name.eq_ignore_ascii_case("saddr") {
            self.src_ip = Some(ip);
        } else if name.eq_ignore_ascii_case("daddr") {
            self.dst_ip = Some(ip);
        }
    }

    fn match_str(&mut self, name: &str, val: String) {
        if name.eq_ignore_ascii_case("ImageName") || name.eq_ignore_ascii_case("ImageFileName") {
            self.image_name = Some(val);
        } else if name.eq_ignore_ascii_case("CommandLine") {
            self.command_line = Some(val);
        } else if name.eq_ignore_ascii_case("FileName") || name.eq_ignore_ascii_case("OpenPath") {
            self.file_name = Some(val);
        } else if name.eq_ignore_ascii_case("QueryName") {
            self.query_name = Some(val);
        } else if name.eq_ignore_ascii_case("QueryResults") {
            self.query_results = Some(val);
        }
    }
}

#[cfg(windows)]
type SchemaKey = (u128, u16, u8);

#[cfg(windows)]
thread_local! {
    static LAYOUT_CACHE: RefCell<HashMap<SchemaKey, Option<EventLayout>>> =
        RefCell::new(HashMap::new());
}

/// Resolves and caches the TDH `EventLayout` for an `EVENT_RECORD` schema.
#[cfg(windows)]
pub fn with_cached_layout<R>(
    record: &EVENT_RECORD,
    f: impl FnOnce(Option<&EventLayout>) -> R,
) -> R {
    let key: SchemaKey = (
        record.EventHeader.ProviderId.to_u128(),
        record.EventHeader.EventDescriptor.Id,
        record.EventHeader.EventDescriptor.Version,
    );
    LAYOUT_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        let entry = map
            .entry(key)
            .or_insert_with(|| fetch_layout_from_tdh(record));
        f(entry.as_ref())
    })
}

#[cfg(windows)]
fn fetch_layout_from_tdh(record: &EVENT_RECORD) -> Option<EventLayout> {
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size with null output pointer as documented by TdhGetEventInformation.
    let status = unsafe { TdhGetEventInformation(record, None, None, &mut size) };
    if size == 0 || (status != 122 /* ERROR_INSUFFICIENT_BUFFER */ && status != 0) {
        return None;
    }

    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: `buf` is 8-byte aligned and at least `size` bytes long.
    let status = unsafe {
        TdhGetEventInformation(
            record,
            None,
            Some(buf.as_mut_ptr() as *mut TRACE_EVENT_INFO),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }

    let base = buf.as_ptr() as *const u8;
    // SAFETY: `TdhGetEventInformation` returned 0, guaranteeing a valid `TRACE_EVENT_INFO` header at `base`.
    let tei = unsafe { &*(base as *const TRACE_EVENT_INFO) };
    let prop_count = tei.TopLevelPropertyCount as usize;
    let mut props = Vec::with_capacity(prop_count);

    for i in 0..prop_count {
        // SAFETY: `EventPropertyInfoArray` contains `TopLevelPropertyCount` contiguous elements inside `buf`.
        let epi = unsafe { &*tei.EventPropertyInfoArray.as_ptr().add(i) };
        let name_off = epi.NameOffset as usize;
        if name_off >= size as usize {
            return None;
        }
        // SAFETY: `name_off` is bounds-checked inside `buf`.
        let name_slice =
            unsafe { std::slice::from_raw_parts(base.add(name_off), size as usize - name_off) };
        let (name, _) = read_utf16z(name_slice)?;

        let flags = epi.Flags.0;
        const PROP_STRUCT: i32 = 0x1;
        const PROP_PARAM_LENGTH: i32 = 0x2;
        const PROP_PARAM_COUNT: i32 = 0x4;
        let is_struct = (flags & PROP_STRUCT) != 0;
        let has_param_len = (flags & PROP_PARAM_LENGTH) != 0;
        let has_param_count = (flags & PROP_PARAM_COUNT) != 0;

        // SAFETY: Non-struct top-level property uses `nonStructType` union arm.
        let in_type = if is_struct {
            0
        } else {
            unsafe { epi.Anonymous1.nonStructType.InType }
        };
        // SAFETY: For fixed-length non-struct properties (without PropertyParamLength), `length` holds byte size.
        let raw_len = if is_struct || has_param_len {
            0
        } else {
            (unsafe { epi.Anonymous3.length }) as usize
        };
        let fixed_len = if raw_len > 0 { Some(raw_len) } else { None };
        // SAFETY: Count for non-param arrays (only when PropertyParamCount is unset).
        let raw_count = if has_param_count {
            1
        } else {
            unsafe { epi.Anonymous2.count }
        };
        let count = if raw_count > 0 { raw_count } else { 1 };

        props.push(PropMeta {
            name,
            in_type,
            fixed_len,
            count,
            is_dynamic_or_struct: is_struct || has_param_len || has_param_count,
        });
    }

    Some(EventLayout { props })
}

#[inline]
pub fn read_sid_len(slice: &[u8]) -> Option<usize> {
    // Windows SID layout: Revision (1 byte) + SubAuthorityCount (1 byte) + IdentifierAuthority (6 bytes) + 4 * SubAuthorityCount
    if slice.len() < 8 {
        return None;
    }
    let sub_auth_count = slice[1] as usize;
    let total = 8usize.checked_add(sub_auth_count.checked_mul(4)?)?;
    if total > slice.len() {
        return None;
    }
    Some(total)
}

#[inline]
pub fn read_u16_le(slice: &[u8]) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(..2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
pub fn read_u32_le(slice: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
pub fn read_u64_le(slice: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = slice.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[inline]
pub fn read_ptr_sized(slice: &[u8], pointer_size: usize) -> Option<u64> {
    match pointer_size {
        4 => read_u32_le(slice).map(u64::from),
        8 => read_u64_le(slice),
        _ => None,
    }
}

#[inline]
pub fn read_ip_v4(slice: &[u8]) -> Option<std::net::Ipv4Addr> {
    let b: [u8; 4] = slice.get(..4)?.try_into().ok()?;
    Some(std::net::Ipv4Addr::from(b))
}

#[inline]
pub fn read_ip_v6(slice: &[u8]) -> Option<std::net::Ipv6Addr> {
    let b: [u8; 16] = slice.get(..16)?.try_into().ok()?;
    Some(std::net::Ipv6Addr::from(b))
}

pub fn read_utf16z(slice: &[u8]) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut idx = 0usize;
    while idx + 1 < slice.len() {
        let u = u16::from_le_bytes([slice[idx], slice[idx + 1]]);
        idx += 2;
        if u == 0 {
            return Some((String::from_utf16_lossy(&units), idx));
        }
        units.push(u);
    }
    Some((String::from_utf16_lossy(&units), idx))
}

pub fn read_ansiz(slice: &[u8]) -> Option<(String, usize)> {
    if let Some(pos) = slice.iter().position(|&b| b == 0) {
        let s = String::from_utf8_lossy(&slice[..pos]).into_owned();
        Some((s, pos + 1))
    } else {
        Some((String::from_utf8_lossy(slice).into_owned(), slice.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_checked_readers_work() {
        assert_eq!(read_u16_le(&[0x34, 0x12]), Some(0x1234));
        assert_eq!(read_u16_le(&[0x34]), None);
        assert_eq!(read_u32_le(&[1, 0, 0, 0]), Some(1));
        assert_eq!(read_u64_le(&[2, 0, 0, 0, 0, 0, 0, 0]), Some(2));
        assert_eq!(read_ptr_sized(&[5, 0, 0, 0], 4), Some(5));
        assert_eq!(
            read_ip_v4(&[93, 184, 215, 14]),
            Some(std::net::Ipv4Addr::new(93, 184, 215, 14))
        );
        let utf16: Vec<u8> = "hi\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(read_utf16z(&utf16), Some(("hi".into(), 6)));
        assert_eq!(read_ansiz(b"abc\0rest"), Some(("abc".into(), 4)));
    }
}
