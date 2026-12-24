#[cfg(windows)]
use windows::core::GUID;

/// ETW Session name used by Ephem.
pub const ETW_SESSION_NAME: &str = "Ephem-ETW-v1";

/// Microsoft-Windows-Kernel-Process: `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`
#[cfg(windows)]
pub const GUID_KERNEL_PROCESS: GUID = GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716);

/// Microsoft-Windows-Kernel-File: `{EDD08927-9CC4-4E65-B970-C2560FB5C289}`
#[cfg(windows)]
pub const GUID_KERNEL_FILE: GUID = GUID::from_u128(0xEDD08927_9CC4_4E65_B970_C2560FB5C289);

/// Microsoft-Windows-Kernel-Network: `{7DD42A49-5329-4832-8DFD-43D979153A88}`
#[cfg(windows)]
pub const GUID_KERNEL_NETWORK: GUID = GUID::from_u128(0x7DD42A49_5329_4832_8DFD_43D979153A88);

/// Microsoft-Windows-DNS-Client: `{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`
#[cfg(windows)]
pub const GUID_DNS_CLIENT: GUID = GUID::from_u128(0x1C95126E_7EEA_49A9_A3FE_A378B03DDB4D);

/// Operational keyword masks (verified via `wevtutil gp Microsoft-Windows-Kernel-File /ge:true /gm:true`).
pub const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
pub const WINEVENT_KEYWORD_FILE_NAME: u64 = 0x10;
pub const WINEVENT_KEYWORD_FILE_IO: u64 = 0x20;
pub const WINEVENT_KEYWORD_FILE_CREATE: u64 = 0x80;
pub const WINEVENT_KEYWORD_FILE_READ: u64 = 0x100;
pub const WINEVENT_KEYWORD_FILE_WRITE: u64 = 0x200;
pub const WINEVENT_KEYWORD_FILE_DELETE_PATH: u64 = 0x400;
pub const WINEVENT_KEYWORD_FILE_RENAME_PATH: u64 = 0x800;
pub const WINEVENT_KEYWORD_FILE_CREATE_NEW: u64 = 0x1000;
pub const WINEVENT_KEYWORD_FILE_ALL_TRACKED: u64 = WINEVENT_KEYWORD_FILE_NAME
    | WINEVENT_KEYWORD_FILE_IO
    | WINEVENT_KEYWORD_FILE_CREATE
    | WINEVENT_KEYWORD_FILE_READ
    | WINEVENT_KEYWORD_FILE_WRITE
    | WINEVENT_KEYWORD_FILE_DELETE_PATH
    | WINEVENT_KEYWORD_FILE_RENAME_PATH
    | WINEVENT_KEYWORD_FILE_CREATE_NEW;
pub const WINEVENT_KEYWORD_NETWORK_IPV4: u64 = 0x10;
pub const WINEVENT_KEYWORD_NETWORK_IPV6: u64 = 0x20;
pub const WINEVENT_KEYWORD_DNS_ALL: u64 = 0x8000_0000_0000_0000;

/// Typical event IDs (also matched dynamically via TDH property names).
pub const EVENT_ID_PROCESS_START: u16 = 1;
pub const EVENT_ID_PROCESS_STOP: u16 = 2;
pub const EVENT_ID_DNS_QUERY_COMPLETED: u16 = 3008;
pub const EVENT_ID_DNS_QUERY_RESULT: u16 = 3020;

/// Cross-platform string representation of provider GUIDs for diagnostics.
pub const PROVIDER_DESCRIPTIONS: &[(&str, &str)] = &[
    (
        "Microsoft-Windows-Kernel-Process",
        "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    ),
    (
        "Microsoft-Windows-Kernel-File",
        "{EDD08927-9CC4-4E65-B970-C2560FB5C289}",
    ),
    (
        "Microsoft-Windows-Kernel-Network",
        "{7DD42A49-5329-4832-8DFD-43D979153A88}",
    ),
    (
        "Microsoft-Windows-DNS-Client",
        "{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}",
    ),
];

