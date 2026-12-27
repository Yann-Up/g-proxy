//! Narrow Windows AppContainer loopback-exemption wrapper (`networkisolation.h`).
//!
//! Loopback exemption allows selected AppContainers (Microsoft Store / Xbox / UWP apps) to connect
//! to `127.0.0.1` so they can reach a local system proxy. Only SIDs matching a freshly enumerated
//! `INET_FIREWALL_APP_CONTAINER.appContainerSid` can be added or removed; arbitrary SID strings are
//! rejected before any write.
//!
//! `NetworkIsolationSetAppContainerConfig` replaces the entire loopback-exemption SID list. Set
//! operations therefore run as a read-modify-write sequence: enumerate to confirm the target exists,
//! read current exemptions, add/remove only the requested container SID while preserving every other
//! configured SID, call set once, then re-read and verify both the requested end state and that all
//! previously observed unrelated SIDs are still present.
//!
//! Cross-process race: Windows provides no compare-and-swap or transaction API for this list, and
//! other tools (for example `CheckNetIsolation.exe`) do not share the service mutex. A non-cooperating
//! external writer modifying the list concurrently between our read and set can still lose or
//! overwrite entries; the post-set readback verification detects mismatches visible at readback time
//! and fails truthfully (`ReadbackMismatch`) rather than reporting unverified success.
//!
//! Memory ownership (verified against Microsoft docs and `windows-sys` 0.61.2 bindings):
//! - `NetworkIsolationEnumAppContainers(0, &mut count, &mut ptr)` allocates an array of `count`
//!   `INET_FIREWALL_APP_CONTAINER` elements; release the whole block with
//!   `NetworkIsolationFreeAppContainers(ptr)` (takes only the base pointer, never individual fields).
//! - `NetworkIsolationGetAppContainerConfig(&mut count, &mut ptr)` allocates an array of `count`
//!   `SID_AND_ATTRIBUTES` plus separate heap-allocated binary SIDs; per the official MS sample, free
//!   each `entry.Sid` with `HeapFree(GetProcessHeap(), 0, entry.Sid)` and then free the array itself
//!   with `HeapFree(GetProcessHeap(), 0, ptr)`. The borrowed process heap handle is never closed.
//! - SIDs produced by `ConvertStringSidToSidW` and strings from `ConvertSidToStringSidW` are
//!   `LocalAlloc` allocations wrapped in [`LocalFreeGuard`]. Input SIDs to set stay borrowed from
//!   their guards for the duration of the call (`Attributes = 0`).

use std::collections::BTreeSet;
use std::fmt;

use crate::privilege::acl::{sid_to_string, validated_sid_length};
use crate::privilege::{MAX_SID_BYTES, is_strict_sid_string};

pub const MAX_APP_CONTAINERS: usize = 4096;
pub const MAX_EXEMPT_SIDS: usize = 8192;
pub const MAX_APP_CONTAINER_NAME_UTF16_UNITS: usize = 512;
pub const MAX_APP_CONTAINER_DISPLAY_NAME_UTF16_UNITS: usize = 256;
pub const MAX_APP_CONTAINER_NAME_CHARS: usize = 256;
pub const MAX_APP_CONTAINER_DISPLAY_NAME_CHARS: usize = 256;
pub const MAX_CAPABILITIES_PER_CONTAINER: u32 = 64;

pub const CAP_FLAG_INTERNET_CLIENT: u32 = 0b001;
pub const CAP_FLAG_INTERNET_CLIENT_SERVER: u32 = 0b010;
pub const CAP_FLAG_PRIVATE_NETWORK_CLIENT_SERVER: u32 = 0b100;

const APP_CONTAINER_SID_PREFIX: &str = "S-1-15-2-";
const WELL_KNOWN_CAPABILITY_SIDS: [(&str, u32); 3] = [
    ("S-1-15-3-1", CAP_FLAG_INTERNET_CLIENT),
    ("S-1-15-3-2", CAP_FLAG_INTERNET_CLIENT_SERVER),
    ("S-1-15-3-3", CAP_FLAG_PRIVATE_NETWORK_CLIENT_SERVER),
];

/// Strict canonical AppContainer package SID check (`S-1-15-2-...`, strict numeric form).
pub fn is_valid_app_container_sid(sid: &str) -> bool {
    sid.starts_with(APP_CONTAINER_SID_PREFIX) && is_strict_sid_string(sid)
}

/// Bounded UTF-16 decoding from an in-memory slice of code units (pure, non-mutating, testable).
/// Requires a NUL terminator strictly inside the first `max_units` units; rejects unterminated or
/// invalid UTF-16 input.
pub fn decode_bounded_utf16(units: &[u16], max_units: usize) -> Result<String, UwpLoopbackError> {
    let scan_limit = units.len().min(max_units);
    let nul =
        units[..scan_limit]
            .iter()
            .position(|u| *u == 0)
            .ok_or(UwpLoopbackError::MalformedData(
                "wide string not NUL-terminated within bound",
            ))?;
    String::from_utf16(&units[..nul])
        .map_err(|_| UwpLoopbackError::MalformedData("wide string is not valid UTF-16"))
}

/// Validates and bounds an app container name (package family / container name).
pub fn sanitize_container_name(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.chars().count() > MAX_APP_CONTAINER_NAME_CHARS {
        return None;
    }
    if raw.chars().any(char::is_control) {
        return None;
    }
    Some(raw.to_string())
}

/// Sanitizes an optional display name; malformed/untrusted strings with control characters or
/// overlong content are redacted to `None` rather than propagated.
pub fn sanitize_display_name(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.chars().count() > MAX_APP_CONTAINER_DISPLAY_NAME_CHARS {
        return None;
    }
    if raw.chars().any(char::is_control) {
        return None;
    }
    Some(raw.to_string())
}

/// Computed read-modify-write target list: adds or removes only `target_sid` (case-insensitive SID
/// comparison) and preserves every other entry from `before` in original order.
pub fn compute_loopback_exemption_update(
    before: &[String],
    target_sid: &str,
    enabled: bool,
) -> Result<Vec<String>, UwpLoopbackError> {
    if !is_valid_app_container_sid(target_sid) {
        return Err(UwpLoopbackError::InvalidTargetSid);
    }
    if before.len() > MAX_EXEMPT_SIDS {
        return Err(UwpLoopbackError::LimitExceeded {
            what: "exempt SIDs",
            count: before.len(),
            limit: MAX_EXEMPT_SIDS,
        });
    }
    for sid in before {
        if !is_strict_sid_string(sid) {
            return Err(UwpLoopbackError::MalformedData(
                "existing loopback config contains a non-strict SID; refusing blind rewrite",
            ));
        }
    }
    let mut next = Vec::with_capacity(before.len().saturating_add(1).min(MAX_EXEMPT_SIDS));
    for sid in before {
        if sid.eq_ignore_ascii_case(target_sid) {
            if enabled
                && !next
                    .iter()
                    .any(|s: &String| s.eq_ignore_ascii_case(target_sid))
            {
                next.push(target_sid.to_string());
            }
        } else {
            next.push(sid.clone());
        }
    }
    if enabled && !next.iter().any(|s| s.eq_ignore_ascii_case(target_sid)) {
        next.push(target_sid.to_string());
    }
    if next.len() > MAX_EXEMPT_SIDS {
        return Err(UwpLoopbackError::LimitExceeded {
            what: "updated exempt SIDs",
            count: next.len(),
            limit: MAX_EXEMPT_SIDS,
        });
    }
    Ok(next)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UwpLoopbackError {
    InvalidTargetSid,
    ContainerNotFound,
    LimitExceeded {
        what: &'static str,
        count: usize,
        limit: usize,
    },
    AccessDenied,
    ElevationRequired,
    Api {
        operation: &'static str,
        code: u32,
    },
    MalformedData(&'static str),
    ReadbackMismatch,
}

impl fmt::Display for UwpLoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTargetSid => f.write_str("invalid AppContainer SID format"),
            Self::ContainerNotFound => {
                f.write_str("AppContainer SID not found in fresh enumeration")
            }
            Self::LimitExceeded { what, count, limit } => {
                write!(f, "{what} count {count} exceeds limit {limit}")
            }
            Self::AccessDenied => f.write_str("loopback configuration access denied"),
            Self::ElevationRequired => f.write_str("loopback configuration requires elevation"),
            Self::Api { operation, code } => {
                write!(f, "{operation} failed with Win32 error {code}")
            }
            Self::MalformedData(reason) => write!(f, "malformed loopback data: {reason}"),
            Self::ReadbackMismatch => {
                f.write_str("post-set loopback exemption readback verification mismatch")
            }
        }
    }
}

impl std::error::Error for UwpLoopbackError {}

/// Raw validated AppContainer metadata from enumeration (before joining exemption state).
#[derive(Clone, PartialEq, Eq)]
pub struct AppContainerInfo {
    pub sid: String,
    pub name: String,
    pub display_name: Option<String>,
    pub capability_flags: u32,
}

impl fmt::Debug for AppContainerInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppContainerInfo")
            .field("sid", &self.sid)
            .field("name_chars", &self.name.chars().count())
            .field("has_display_name", &self.display_name.is_some())
            .field("capability_flags", &self.capability_flags)
            .finish()
    }
}

/// One selectable AppContainer candidate with its current loopback-exemption status.
/// `Debug` redacts raw name text to lengths while keeping public SID/status fields.
#[derive(Clone, PartialEq, Eq)]
pub struct AppContainerLoopback {
    pub sid: String,
    pub name: String,
    pub display_name: Option<String>,
    pub exempt: bool,
    pub capability_flags: u32,
}

impl fmt::Debug for AppContainerLoopback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppContainerLoopback")
            .field("sid", &self.sid)
            .field("name_chars", &self.name.chars().count())
            .field("has_display_name", &self.display_name.is_some())
            .field("exempt", &self.exempt)
            .field("capability_flags", &self.capability_flags)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UwpLoopbackList {
    pub containers: Vec<AppContainerLoopback>,
    pub configured_exempt_sid_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UwpLoopbackMutation {
    pub container: AppContainerLoopback,
    pub configured_exempt_sid_count: u32,
}

/// Platform seam for loopback-exemption storage. Implementations must never write HKCU or other
/// per-user registry keys; Windows writes target the system Network Isolation configuration only.
pub trait UwpLoopbackBackend: Send + Sync {
    fn enumerate_app_containers(&self) -> Result<Vec<AppContainerInfo>, UwpLoopbackError>;
    fn get_loopback_exemptions(&self) -> Result<Vec<String>, UwpLoopbackError>;
    fn set_loopback_exemptions(&self, sids: &[String]) -> Result<(), UwpLoopbackError>;
}

fn sorted_dedup_valid_containers(
    raw: Vec<AppContainerInfo>,
) -> Result<Vec<AppContainerInfo>, UwpLoopbackError> {
    if raw.len() > MAX_APP_CONTAINERS {
        return Err(UwpLoopbackError::LimitExceeded {
            what: "app containers",
            count: raw.len(),
            limit: MAX_APP_CONTAINERS,
        });
    }
    let mut cleaned = Vec::with_capacity(raw.len().min(MAX_APP_CONTAINERS));
    for c in raw {
        if !is_valid_app_container_sid(&c.sid) {
            continue;
        }
        let Some(name) = sanitize_container_name(&c.name) else {
            continue;
        };
        let display_name = c.display_name.and_then(|d| sanitize_display_name(&d));
        cleaned.push(AppContainerInfo {
            sid: c.sid,
            name,
            display_name,
            capability_flags: c.capability_flags,
        });
    }
    let mut raw = cleaned;
    raw.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.sid.cmp(&b.sid)));
    let mut seen = BTreeSet::new();
    raw.retain(|c| seen.insert(c.sid.to_ascii_uppercase()));
    Ok(raw)
}

fn validated_exempt_sid_set(sids: &[String]) -> Result<BTreeSet<String>, UwpLoopbackError> {
    if sids.len() > MAX_EXEMPT_SIDS {
        return Err(UwpLoopbackError::LimitExceeded {
            what: "exempt SIDs",
            count: sids.len(),
            limit: MAX_EXEMPT_SIDS,
        });
    }
    let mut out = BTreeSet::new();
    for sid in sids {
        if !is_strict_sid_string(sid) {
            return Err(UwpLoopbackError::MalformedData(
                "loopback config contains an invalid SID string",
            ));
        }
        out.insert(sid.to_ascii_uppercase());
    }
    Ok(out)
}

fn build_loopback_list(
    containers: Vec<AppContainerInfo>,
    exempt_sids: &[String],
) -> Result<UwpLoopbackList, UwpLoopbackError> {
    let exempt = validated_exempt_sid_set(exempt_sids)?;
    let containers = sorted_dedup_valid_containers(containers)?;
    let joined = containers
        .into_iter()
        .map(|c| {
            let exempt_flag = exempt.contains(&c.sid.to_ascii_uppercase());
            AppContainerLoopback {
                sid: c.sid,
                name: c.name,
                display_name: c.display_name,
                exempt: exempt_flag,
                capability_flags: c.capability_flags,
            }
        })
        .collect();
    Ok(UwpLoopbackList {
        containers: joined,
        configured_exempt_sid_count: exempt.len() as u32,
    })
}

/// Read-only enumeration of all bounded valid AppContainers joined with current exemptions.
pub fn list_app_container_loopback(
    backend: &dyn UwpLoopbackBackend,
) -> Result<UwpLoopbackList, UwpLoopbackError> {
    let containers = backend.enumerate_app_containers()?;
    let exempt_sids = backend.get_loopback_exemptions()?;
    build_loopback_list(containers, &exempt_sids)
}

/// Selective read-modify-write exemption update for an enumerated AppContainer SID, followed by
/// re-read verification of requested state and preservation of unrelated exemptions.
pub fn set_app_container_loopback_exemption(
    backend: &dyn UwpLoopbackBackend,
    target_sid: &str,
    enabled: bool,
) -> Result<UwpLoopbackMutation, UwpLoopbackError> {
    if !is_valid_app_container_sid(target_sid) {
        return Err(UwpLoopbackError::InvalidTargetSid);
    }
    let containers = sorted_dedup_valid_containers(backend.enumerate_app_containers()?)?;
    let target = containers
        .into_iter()
        .find(|c| c.sid.eq_ignore_ascii_case(target_sid))
        .ok_or(UwpLoopbackError::ContainerNotFound)?;

    let before = backend.get_loopback_exemptions()?;
    let next = compute_loopback_exemption_update(&before, &target.sid, enabled)?;
    backend.set_loopback_exemptions(&next)?;

    let after = backend.get_loopback_exemptions()?;
    let after_set = validated_exempt_sid_set(&after)?;
    let target_key = target.sid.to_ascii_uppercase();
    if after_set.contains(&target_key) != enabled {
        return Err(UwpLoopbackError::ReadbackMismatch);
    }
    let before_set = validated_exempt_sid_set(&before)?;
    for unrelated in before_set.iter().filter(|sid| **sid != target_key) {
        if !after_set.contains(unrelated) {
            return Err(UwpLoopbackError::ReadbackMismatch);
        }
    }
    Ok(UwpLoopbackMutation {
        container: AppContainerLoopback {
            sid: target.sid,
            name: target.name,
            display_name: target.display_name,
            exempt: after_set.contains(&target_key),
            capability_flags: target.capability_flags,
        },
        configured_exempt_sid_count: after_set.len() as u32,
    })
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use crate::windows::{HandleGuard, LocalFreeGuard};
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ELEVATION_REQUIRED, ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS,
        HANDLE,
    };
    use windows_sys::Win32::NetworkManagement::WindowsFirewall::{
        INET_FIREWALL_APP_CONTAINER, NetworkIsolationEnumAppContainers,
        NetworkIsolationFreeAppContainers, NetworkIsolationGetAppContainerConfig,
        NetworkIsolationSetAppContainerConfig,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSID, SID_AND_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapFree};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const MAX_SID_STRING_CHARS: usize = 128;

    fn map_win32_code(operation: &'static str, code: u32) -> UwpLoopbackError {
        match code {
            ERROR_ACCESS_DENIED => UwpLoopbackError::AccessDenied,
            ERROR_ELEVATION_REQUIRED | ERROR_PRIVILEGE_NOT_HELD => {
                UwpLoopbackError::ElevationRequired
            }
            other => UwpLoopbackError::Api {
                operation,
                code: other,
            },
        }
    }

    struct EnumContainersGuard(*mut INET_FIREWALL_APP_CONTAINER);

    impl Drop for EnumContainersGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer is the non-null base allocation returned by
                // NetworkIsolationEnumAppContainers on this scope and has not been freed elsewhere;
                // NetworkIsolationFreeAppContainers takes the base pointer without a count and frees
                // all nested allocations and the array exactly once.
                unsafe {
                    let _ = NetworkIsolationFreeAppContainers(self.0 as *const _);
                }
            }
        }
    }

    struct ExemptConfigGuard {
        ptr: *mut SID_AND_ATTRIBUTES,
        count: u32,
    }

    impl Drop for ExemptConfigGuard {
        fn drop(&mut self) {
            if self.ptr.is_null() {
                return;
            }
            // SAFETY: per official NetworkIsolationGetAppContainerConfig FreeAppContainerConfig
            // sample, `ptr` is a process-heap array of `count` SID_AND_ATTRIBUTES structs and each
            // non-null `.Sid` is an individual process-heap allocation; HeapFree on the borrowed
            // process heap handle releases each once and never closes the heap handle itself.
            unsafe {
                let heap = GetProcessHeap();
                for i in 0..self.count {
                    let entry = ptr::read(self.ptr.add(i as usize));
                    if !entry.Sid.is_null() {
                        let _ = HeapFree(heap, 0, entry.Sid as *const c_void);
                    }
                }
                let _ = HeapFree(heap, 0, self.ptr.cast::<c_void>());
            }
        }
    }

    /// # Safety
    /// `ptr` must be a valid OS-allocated NUL-terminated wide string pointer (or null, returning
    /// None). Reads at most `max_units` u16 elements, stopping before the terminator.
    unsafe fn bounded_pwstr(ptr: windows_sys::core::PWSTR, max_units: usize) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut units = Vec::with_capacity(64);
        for i in 0..max_units {
            // SAFETY: caller guarantees ptr points to a readable NUL-terminated string; index i is
            // below max_units and loop breaks immediately at the first NUL terminator.
            let u = unsafe { ptr::read(ptr.add(i)) };
            if u == 0 {
                return String::from_utf16(&units).ok();
            }
            units.push(u);
        }
        None
    }

    /// # Safety
    /// `sid` must point to a readable SID structure; bounded to `validated_sid_length`.
    unsafe fn sid_bytes(sid: PSID) -> Option<Vec<u8>> {
        // SAFETY: caller guarantees sid is a readable SID pointer; validated_sid_length checks
        // IsValidSid and GetLengthSid consistency and caps byte length to MAX_SID_BYTES.
        let len = unsafe { validated_sid_length(sid) }.ok()?;
        if !(8..=MAX_SID_BYTES).contains(&len) {
            return None;
        }
        // SAFETY: validated_sid_length proved the SID byte range [sid, sid + len) is well-formed.
        let slice = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) };
        Some(slice.to_vec())
    }

    fn binary_sid_from_string(sid_text: &str) -> Option<Vec<u8>> {
        let wide: Vec<u16> = sid_text.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: wide is a NUL-terminated UTF-16 string alive for the call and &mut sid is a valid
        // writable out-pointer; on success sid receives a fresh LocalAlloc SID wrapped in guard below.
        let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
        if ok == 0 || sid.is_null() {
            return None;
        }
        // SAFETY: sid is a fresh non-null LocalAlloc binary SID allocation exclusively owned here.
        let guard = unsafe { LocalFreeGuard::from_raw_handle(sid) };
        // SAFETY: guard keeps sid alive and non-null for this read.
        unsafe { sid_bytes(guard.as_ptr::<c_void>() as PSID) }
    }

    fn capability_flags_from(
        caps: &windows_sys::Win32::NetworkManagement::WindowsFirewall::INET_FIREWALL_AC_CAPABILITIES,
        well_known: &[(u32, Vec<u8>)],
    ) -> u32 {
        let n = (caps.count as usize).min(MAX_CAPABILITIES_PER_CONTAINER as usize);
        if n == 0 || caps.capabilities.is_null() {
            return 0;
        }
        let mut flags = 0u32;
        for i in 0..n {
            // SAFETY: n is capped by MAX_CAPABILITIES_PER_CONTAINER and count>0 with a non-null
            // capabilities array pointer owned by the live enum allocation; entry struct is Copy and
            // read by value before inspecting its SID pointer.
            let entry = unsafe { ptr::read(caps.capabilities.add(i)) };
            if entry.Sid.is_null() {
                continue;
            }
            // SAFETY: entry.Sid is non-null inside a live OS-owned SID_AND_ATTRIBUTES entry; sid_bytes
            // validates IsValidSid and bounded SID length before copying.
            let Some(bytes) = (unsafe { sid_bytes(entry.Sid) }) else {
                continue;
            };
            for (flag, target) in well_known {
                if &bytes == target {
                    flags |= *flag;
                }
            }
        }
        flags
    }

    fn sid_to_validated_string(sid: PSID) -> Option<String> {
        // SAFETY: caller guarantees sid points to a non-null readable binary SID allocation; sid_to_string
        // re-checks validated_sid_length and LocalFreeGuard + bounded loop converts to String.
        let s = unsafe { sid_to_string(sid) }.ok()?;
        if is_strict_sid_string(&s) && s.len() <= MAX_SID_STRING_CHARS {
            Some(s)
        } else {
            None
        }
    }

    /// Token elevation check for the current process (`TokenIsElevated`). Returns `false` on any
    /// query failure so callers never over-report elevation.
    pub fn is_current_process_elevated() -> bool {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a borrowed process pseudo-handle (never closed);
        // OpenProcessToken writes a fresh owned token handle to &mut token on success (checked non-null).
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return false;
        }
        // SAFETY: token is a fresh non-null owned kernel token handle transferred to HandleGuard once.
        let token_guard = unsafe { HandleGuard::from_raw_handle(token) };
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        // SAFETY: token handle remains open via guard; &mut elev is a valid writable TOKEN_ELEVATION
        // buffer of exact size and &mut returned is a valid u32 out-pointer.
        let ok = unsafe {
            GetTokenInformation(
                token_guard.as_raw(),
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast::<c_void>(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        };
        ok != 0 && returned == size_of::<TOKEN_ELEVATION>() as u32 && elev.TokenIsElevated != 0
    }

    /// Production Win32 backend calling `NetworkIsolation*` APIs. Never touches HKCU or per-user
    /// registry state; callers must run elevated for set operations (service runs as SYSTEM).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WindowsUwpLoopbackBackend;

    impl UwpLoopbackBackend for WindowsUwpLoopbackBackend {
        fn enumerate_app_containers(&self) -> Result<Vec<AppContainerInfo>, UwpLoopbackError> {
            let mut count: u32 = 0;
            let mut ptr_out: *mut INET_FIREWALL_APP_CONTAINER = ptr::null_mut();
            // SAFETY: &mut count and &mut ptr_out are valid stack out-pointers alive for the call;
            // flags 0 avoids expensive/unnecessary binary path computation.
            let rc = unsafe { NetworkIsolationEnumAppContainers(0, &mut count, &mut ptr_out) };
            let guard = EnumContainersGuard(ptr_out);
            if rc != ERROR_SUCCESS {
                return Err(map_win32_code("NetworkIsolationEnumAppContainers", rc));
            }
            if (count as usize) > MAX_APP_CONTAINERS {
                return Err(UwpLoopbackError::LimitExceeded {
                    what: "app containers",
                    count: count as usize,
                    limit: MAX_APP_CONTAINERS,
                });
            }
            if count > 0 && guard.0.is_null() {
                return Err(UwpLoopbackError::MalformedData(
                    "enum succeeded with positive count and null array",
                ));
            }
            let well_known: Vec<(u32, Vec<u8>)> = WELL_KNOWN_CAPABILITY_SIDS
                .iter()
                .filter_map(|(text, flag)| binary_sid_from_string(text).map(|b| (*flag, b)))
                .collect();

            let mut out = Vec::with_capacity((count as usize).min(256));
            for i in 0..count as usize {
                // SAFETY: i < count <= MAX_APP_CONTAINERS and guard.0 is the non-null OS-allocated
                // array of count elements; Copy struct read into local value while guard stays alive.
                let item = unsafe { ptr::read(guard.0.add(i)) };
                if item.appContainerSid.is_null() {
                    continue;
                }
                let sid_psid: PSID = item.appContainerSid.cast::<c_void>();
                let Some(sid) = sid_to_validated_string(sid_psid) else {
                    continue;
                };
                // SAFETY: item.appContainerName is an OS-owned string pointer or null; helper bounds
                // reads to MAX_APP_CONTAINER_NAME_UTF16_UNITS and stops at NUL.
                let Some(name_raw) = (unsafe {
                    bounded_pwstr(item.appContainerName, MAX_APP_CONTAINER_NAME_UTF16_UNITS)
                }) else {
                    continue;
                };
                let Some(name) = sanitize_container_name(&name_raw) else {
                    continue;
                };
                // SAFETY: same bounded OS string contract as appContainerName above.
                let display_name = unsafe {
                    bounded_pwstr(item.displayName, MAX_APP_CONTAINER_DISPLAY_NAME_UTF16_UNITS)
                }
                .and_then(|s| sanitize_display_name(&s));
                let capability_flags = capability_flags_from(&item.capabilities, &well_known);
                out.push(AppContainerInfo {
                    sid,
                    name,
                    display_name,
                    capability_flags,
                });
            }
            Ok(out)
        }

        fn get_loopback_exemptions(&self) -> Result<Vec<String>, UwpLoopbackError> {
            let mut count: u32 = 0;
            let mut ptr_out: *mut SID_AND_ATTRIBUTES = ptr::null_mut();
            // SAFETY: &mut count and &mut ptr_out are valid stack out-pointers for the duration of call.
            let rc = unsafe { NetworkIsolationGetAppContainerConfig(&mut count, &mut ptr_out) };
            let guard = ExemptConfigGuard {
                ptr: ptr_out,
                count: if rc == ERROR_SUCCESS { count } else { 0 },
            };
            if rc != ERROR_SUCCESS {
                return Err(map_win32_code("NetworkIsolationGetAppContainerConfig", rc));
            }
            if (count as usize) > MAX_EXEMPT_SIDS {
                return Err(UwpLoopbackError::LimitExceeded {
                    what: "exempt SIDs",
                    count: count as usize,
                    limit: MAX_EXEMPT_SIDS,
                });
            }
            if count > 0 && guard.ptr.is_null() {
                return Err(UwpLoopbackError::MalformedData(
                    "get config succeeded with positive count and null array",
                ));
            }
            let mut out = Vec::with_capacity(count as usize);
            for i in 0..count as usize {
                // SAFETY: i < count <= MAX_EXEMPT_SIDS and guard.ptr is non-null array of count
                // SID_AND_ATTRIBUTES elements owned by guard during iteration; read Copy struct by value.
                let entry = unsafe { ptr::read(guard.ptr.add(i)) };
                if entry.Sid.is_null() {
                    return Err(UwpLoopbackError::MalformedData(
                        "null SID in loopback config",
                    ));
                }
                let sid = sid_to_validated_string(entry.Sid).ok_or(
                    UwpLoopbackError::MalformedData("unparseable SID in loopback config"),
                )?;
                out.push(sid);
            }
            Ok(out)
        }

        fn set_loopback_exemptions(&self, sids: &[String]) -> Result<(), UwpLoopbackError> {
            if sids.len() > MAX_EXEMPT_SIDS {
                return Err(UwpLoopbackError::LimitExceeded {
                    what: "exempt SIDs",
                    count: sids.len(),
                    limit: MAX_EXEMPT_SIDS,
                });
            }
            for sid in sids {
                if !is_strict_sid_string(sid) {
                    return Err(UwpLoopbackError::InvalidTargetSid);
                }
            }
            let mut sid_guards = Vec::with_capacity(sids.len());
            let mut sid_attrs = Vec::with_capacity(sids.len());
            for text in sids {
                let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
                let mut psid: PSID = ptr::null_mut();
                // SAFETY: wide is a NUL-terminated UTF-16 buffer alive for the call and &mut psid is a
                // valid out-pointer receiving a fresh LocalAlloc SID on success (checked non-null).
                let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) };
                if ok == 0 || psid.is_null() {
                    return Err(UwpLoopbackError::InvalidTargetSid);
                }
                // SAFETY: psid is a fresh non-null LocalAlloc binary SID exclusively owned by guard.
                let guard = unsafe { LocalFreeGuard::from_raw_handle(psid) };
                sid_attrs.push(SID_AND_ATTRIBUTES {
                    Sid: guard.as_ptr::<c_void>(),
                    Attributes: 0,
                });
                sid_guards.push(guard);
            }
            let array_ptr = if sid_attrs.is_empty() {
                ptr::null()
            } else {
                sid_attrs.as_ptr()
            };
            // SAFETY: sid_attrs holds `sids.len()` SID_AND_ATTRIBUTES structs (null only when len==0),
            // and every borrowed binary SID pointer stays alive in sid_guards through the call and
            // until after it returns (guards dropped after sid_attrs in reverse declaration order is
            // not relied upon; explicit drop order below keeps guards alive past this statement).
            let rc =
                unsafe { NetworkIsolationSetAppContainerConfig(sid_attrs.len() as u32, array_ptr) };
            drop(sid_attrs);
            drop(sid_guards);
            if rc != ERROR_SUCCESS {
                return Err(map_win32_code("NetworkIsolationSetAppContainerConfig", rc));
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use windows_impl::{WindowsUwpLoopbackBackend, is_current_process_elevated};

#[cfg(not(windows))]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsUwpLoopbackBackend;

#[cfg(not(windows))]
impl UwpLoopbackBackend for WindowsUwpLoopbackBackend {
    fn enumerate_app_containers(&self) -> Result<Vec<AppContainerInfo>, UwpLoopbackError> {
        Err(UwpLoopbackError::Api {
            operation: "platform",
            code: 50,
        })
    }
    fn get_loopback_exemptions(&self) -> Result<Vec<String>, UwpLoopbackError> {
        Err(UwpLoopbackError::Api {
            operation: "platform",
            code: 50,
        })
    }
    fn set_loopback_exemptions(&self, _sids: &[String]) -> Result<(), UwpLoopbackError> {
        Err(UwpLoopbackError::Api {
            operation: "platform",
            code: 50,
        })
    }
}

#[cfg(not(windows))]
pub fn is_current_process_elevated() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const APP_A: &str =
        "S-1-15-2-101010101-202020202-303030303-404040404-505050505-606060606-707070707";
    const APP_B: &str =
        "S-1-15-2-111111111-222222222-333333333-444444444-555555555-666666666-777777777";
    const OTHER_EXEMPT: &str =
        "S-1-15-2-999999999-888888888-777777777-666666666-555555555-444444444-333333333";

    struct MockBackend {
        containers: Vec<AppContainerInfo>,
        exempt: Vec<String>,
    }

    impl MockBackend {
        fn sample() -> Self {
            Self {
                containers: vec![
                    AppContainerInfo {
                        sid: APP_A.to_string(),
                        name: "Contoso.Store".to_string(),
                        display_name: Some("Contoso Store".to_string()),
                        capability_flags: CAP_FLAG_INTERNET_CLIENT,
                    },
                    AppContainerInfo {
                        sid: APP_B.to_string(),
                        name: "Fabrikam.Xbox".to_string(),
                        display_name: Some("Fabrikam\nBad".to_string()),
                        capability_flags: 0,
                    },
                ],
                exempt: vec![OTHER_EXEMPT.to_string(), APP_A.to_string()],
            }
        }
    }

    impl UwpLoopbackBackend for MockBackend {
        fn enumerate_app_containers(&self) -> Result<Vec<AppContainerInfo>, UwpLoopbackError> {
            Ok(self.containers.clone())
        }

        fn get_loopback_exemptions(&self) -> Result<Vec<String>, UwpLoopbackError> {
            Ok(self.exempt.clone())
        }

        fn set_loopback_exemptions(&self, _sids: &[String]) -> Result<(), UwpLoopbackError> {
            Ok(())
        }
    }

    struct StatefulMock {
        containers: Vec<AppContainerInfo>,
        exempt: Mutex<Vec<String>>,
        set_calls: Mutex<usize>,
        last_set: Mutex<Vec<String>>,
        drop_unrelated: bool,
        ignore_set: bool,
    }

    impl StatefulMock {
        fn new() -> Self {
            Self {
                containers: MockBackend::sample().containers,
                exempt: Mutex::new(vec![OTHER_EXEMPT.to_string(), APP_A.to_string()]),
                set_calls: Mutex::new(0),
                last_set: Mutex::new(Vec::new()),
                drop_unrelated: false,
                ignore_set: false,
            }
        }
    }

    impl UwpLoopbackBackend for StatefulMock {
        fn enumerate_app_containers(&self) -> Result<Vec<AppContainerInfo>, UwpLoopbackError> {
            Ok(self.containers.clone())
        }
        fn get_loopback_exemptions(&self) -> Result<Vec<String>, UwpLoopbackError> {
            Ok(self.exempt.lock().unwrap().clone())
        }
        fn set_loopback_exemptions(&self, sids: &[String]) -> Result<(), UwpLoopbackError> {
            *self.set_calls.lock().unwrap() += 1;
            *self.last_set.lock().unwrap() = sids.to_vec();
            if !self.ignore_set {
                let mut next = sids.to_vec();
                if self.drop_unrelated {
                    next.retain(|s| !s.eq_ignore_ascii_case(OTHER_EXEMPT));
                }
                *self.exempt.lock().unwrap() = next;
            }
            Ok(())
        }
    }

    #[test]
    fn app_container_sid_validation_is_strict_and_scoped() {
        assert!(is_valid_app_container_sid(APP_A));
        assert!(!is_valid_app_container_sid("S-1-5-18"));
        assert!(!is_valid_app_container_sid("S-1-15-3-1"));
        assert!(!is_valid_app_container_sid("s-1-15-2-123"));
        assert!(!is_valid_app_container_sid("S-1-15-2-01"));
        assert!(!is_valid_app_container_sid("S-1-15-2-"));
        assert!(!is_valid_app_container_sid(""));
        assert!(!is_valid_app_container_sid(&format!(
            "S-1-15-2-{}",
            "1".repeat(200)
        )));
    }

    #[test]
    fn utf16_bounded_decode_handles_boundaries_and_malformed_data() {
        let units = [b'h' as u16, b'i' as u16, 0u16];
        assert_eq!(decode_bounded_utf16(&units, 4).unwrap(), "hi");
        assert_eq!(decode_bounded_utf16(&units, 3).unwrap(), "hi");
        assert!(decode_bounded_utf16(&[1u16, 2u16], 2).is_err());
        assert!(decode_bounded_utf16(&[0xD800u16, 0], 4).is_err());
        assert!(decode_bounded_utf16(&[0x0061u16], 0).is_err());
    }

    #[test]
    fn compute_update_preserves_unrelated_entries_and_order() {
        let before = vec![
            OTHER_EXEMPT.to_string(),
            APP_A.to_string(),
            "S-1-15-3-1".to_string(),
        ];
        let next = compute_loopback_exemption_update(&before, APP_B, true).unwrap();
        assert_eq!(
            next,
            vec![
                OTHER_EXEMPT.to_string(),
                APP_A.to_string(),
                "S-1-15-3-1".to_string(),
                APP_B.to_string()
            ]
        );

        let disabled = compute_loopback_exemption_update(&next, APP_A, false).unwrap();
        assert_eq!(
            disabled,
            vec![
                OTHER_EXEMPT.to_string(),
                "S-1-15-3-1".to_string(),
                APP_B.to_string()
            ]
        );

        let dup_before = vec![
            APP_A.to_string(),
            OTHER_EXEMPT.to_string(),
            APP_A.to_string(),
        ];
        let enabled_once = compute_loopback_exemption_update(&dup_before, APP_A, true).unwrap();
        assert_eq!(
            enabled_once,
            vec![APP_A.to_string(), OTHER_EXEMPT.to_string()]
        );
        assert!(compute_loopback_exemption_update(&before, "S-1-5-18", true).is_err());
        assert!(
            compute_loopback_exemption_update(&["not-a-sid".to_string()], APP_A, true).is_err()
        );
    }

    #[test]
    fn list_filters_malformed_entries_redacts_display_and_debug() {
        let mut raw = MockBackend::sample().containers;
        raw.push(AppContainerInfo {
            sid: "S-1-5-18".to_string(),
            name: "NotAppContainer".to_string(),
            display_name: None,
            capability_flags: 0,
        });
        raw.push(AppContainerInfo {
            sid: APP_A.to_string(),
            name: "Duplicate.Sid".to_string(),
            display_name: None,
            capability_flags: 0,
        });
        raw.push(AppContainerInfo {
            sid: APP_B.to_string(),
            name: "Bad\u{7}Name".to_string(),
            display_name: None,
            capability_flags: 0,
        });
        let mock = MockBackend {
            containers: raw,
            ..MockBackend::sample()
        };
        // MockBackend::sample().exempt has APP_A + OTHER_EXEMPT.
        let list = list_app_container_loopback(&mock).unwrap();
        assert_eq!(list.containers.len(), 2);
        assert_eq!(list.containers[0].name, "Contoso.Store");
        assert!(list.containers[0].exempt);
        assert_eq!(list.containers[1].name, "Fabrikam.Xbox");
        assert!(!list.containers[1].exempt);
        assert_eq!(list.containers[1].display_name, None);
        let dbg = format!("{:?}", list.containers[0]);
        assert!(dbg.contains("AppContainerLoopback"));
        assert!(!dbg.contains("Contoso Store"));
        assert!(!dbg.contains("Contoso.Store"));
    }

    #[test]
    fn selective_set_preserves_unrelated_and_verifies_readback() {
        let mock = StatefulMock::new();
        let added = set_app_container_loopback_exemption(&mock, APP_B, true).unwrap();
        assert!(added.container.exempt);
        assert_eq!(added.container.sid, APP_B);
        assert_eq!(added.configured_exempt_sid_count, 3);
        assert_eq!(*mock.set_calls.lock().unwrap(), 1);
        assert!(mock.last_set.lock().unwrap().contains(&APP_B.to_string()));
        assert_eq!(
            mock.exempt.lock().unwrap().clone(),
            vec![
                OTHER_EXEMPT.to_string(),
                APP_A.to_string(),
                APP_B.to_string()
            ]
        );

        let removed = set_app_container_loopback_exemption(&mock, APP_A, false).unwrap();
        assert!(!removed.container.exempt);
        assert_eq!(
            mock.exempt.lock().unwrap().clone(),
            vec![OTHER_EXEMPT.to_string(), APP_B.to_string()]
        );
    }

    #[test]
    fn arbitrary_or_unknown_sid_is_rejected_before_any_set() {
        let mock = StatefulMock::new();
        assert_eq!(
            set_app_container_loopback_exemption(&mock, "S-1-5-18", true).unwrap_err(),
            UwpLoopbackError::InvalidTargetSid
        );
        let unknown =
            "S-1-15-2-121212121-232323232-343434343-454545454-565656565-676767676-787878787";
        assert_eq!(
            set_app_container_loopback_exemption(&mock, unknown, true).unwrap_err(),
            UwpLoopbackError::ContainerNotFound
        );
        assert_eq!(*mock.set_calls.lock().unwrap(), 0);
        assert_eq!(mock.exempt.lock().unwrap().clone().len(), 2);
    }

    #[test]
    fn unverified_or_lost_unrelated_readback_fails_truthfully() {
        let mut mock = StatefulMock::new();
        mock.ignore_set = true;
        assert_eq!(
            set_app_container_loopback_exemption(&mock, APP_B, true).unwrap_err(),
            UwpLoopbackError::ReadbackMismatch
        );
        let mut mock2 = StatefulMock::new();
        mock2.drop_unrelated = true;
        assert_eq!(
            set_app_container_loopback_exemption(&mock2, APP_B, true).unwrap_err(),
            UwpLoopbackError::ReadbackMismatch
        );
    }

    #[test]
    fn limit_exceeded_is_bounded_and_fails_closed() {
        let too_many = vec![OTHER_EXEMPT.to_string(); MAX_EXEMPT_SIDS + 1];
        assert!(compute_loopback_exemption_update(&too_many, APP_A, true).is_err());
        let containers = vec![
            AppContainerInfo {
                sid: APP_A.to_string(),
                name: "ok".to_string(),
                display_name: None,
                capability_flags: 0,
            };
            MAX_APP_CONTAINERS + 1
        ];
        let mock = MockBackend {
            containers,
            ..MockBackend::sample()
        };
        assert!(matches!(
            list_app_container_loopback(&mock),
            Err(UwpLoopbackError::LimitExceeded { .. })
        ));
    }

    #[cfg(windows)]
    #[test]
    fn non_mutating_elevation_probe_runs_without_side_effects() {
        let first = is_current_process_elevated();
        let second = is_current_process_elevated();
        assert_eq!(first, second);
    }
}
