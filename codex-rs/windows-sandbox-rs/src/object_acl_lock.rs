//! Cross-thread, cross-process, and cross-session serialization for DACL
//! mutations.
//!
//! Two different TinyHarness sandbox homes (even across different Windows
//! sessions) can run their refresh gates independently while sharing a common
//! read root, deny-read target, or parent/child subtree. Keying a `Global\`
//! named mutex by volume serial number serializes both same-object writes and
//! parent `SE_FILE_OBJECT` inheritance-propagation writes against concurrent
//! child writes on the same volume, while reporting the target object's
//! `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` key in diagnostics.
//!
//! Note on `Global\` privileges: Windows only requires `SeCreateGlobalPrivilege`
//! for global Section (`CreateFileMappingW`) and `SymbolicLink` objects, not
//! for `Mutex` objects. Unelevated Medium-IL v5/v6 refresh processes can create
//! and open `Global\` mutexes directly, and embedding `S:(ML;;NW;;;ME)` in the
//! creation SDDL atomically sets the Medium mandatory label so High-IL and
//! Medium-IL peers share the mutex without a post-create `SetSecurityInfo`
//! race window while Low-IL processes remain blocked.

use crate::branding::AUTHORIZED_USERS_GROUP;
use crate::branding::SANDBOX_USERS_GROUP;
use crate::token_user::get_user_sid_bytes;
use crate::winutil::resolve_sid_optional;
use crate::winutil::string_from_sid_bytes;
use crate::winutil::to_wide;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use std::ffi::c_void;
use std::io;
use std::marker::PhantomData;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::time::Instant;
use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::WAIT_ABANDONED;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
use windows_sys::Win32::Security::ACCESS_ALLOWED_ACE;
use windows_sys::Win32::Security::ACCESS_DENIED_ACE;
use windows_sys::Win32::Security::ACE_HEADER;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
use windows_sys::Win32::Security::CreateWellKnownSid;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::EqualSid;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::IsValidSid;
use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Security::WinAuthenticatedUserSid;
use windows_sys::Win32::Security::WinBuiltinAdministratorsSid;
use windows_sys::Win32::Security::WinLocalSystemSid;
use windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle;
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_GUID;
use windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_NONE;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::OpenProcessToken;
use windows_sys::Win32::System::Threading::ReleaseMutex;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

/// Narrower than the host's 60 s refresh kill budget so contention fails
/// fast with actionable lock/path diagnostics before the host terminates us.
pub(crate) const OBJECT_ACL_LOCK_TIMEOUT_MS: u32 = 15_000;

const SE_KERNEL_OBJECT: i32 = 6;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// Full `MUTEX_ALL_ACCESS` (`STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | MUTEX_MODIFY_STATE`).
/// Because `Authenticated Users` is granted `GA`, any DENY for a managed sandbox
/// group must cover all of `MUTEX_ALL_ACCESS` (including `WRITE_DAC`,
/// `WRITE_OWNER`, and `DELETE`) so a sandbox account cannot tamper with the
/// mutex DACL.
const MUTEX_ALL_ACCESS_MASK: u32 = 0x001F_0001;
const GENERIC_ALL_MASK: u32 = 0x1000_0000;

#[derive(Debug)]
struct HeldMutex(OwnedHandle);

impl Drop for HeldMutex {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0.as_raw_handle() as HANDLE);
        }
    }
}

/// Holds the volume-scoped cross-session DACL write lock on the thread that
/// acquired it.
#[derive(Debug)]
#[must_use]
pub(crate) struct ObjectAclLock {
    _propagation_mutex: HeldMutex,
    _thread_bound: PhantomData<*mut ()>,
}

impl ObjectAclLock {
    /// Acquires the cross-session DACL serialization lock for `target_handle`,
    /// waiting up to `OBJECT_ACL_LOCK_TIMEOUT_MS`.
    pub(crate) fn acquire(target_handle: HANDLE, display_path: &Path) -> Result<Self> {
        Self::acquire_with_timeout(target_handle, display_path, OBJECT_ACL_LOCK_TIMEOUT_MS)
    }

    /// Acquires the cross-session DACL serialization lock for `target_handle`
    /// within `timeout_ms`.
    pub(crate) fn acquire_with_timeout(
        target_handle: HANDLE,
        display_path: &Path,
        timeout_ms: u32,
    ) -> Result<Self> {
        let total_started = Instant::now();
        let (prop_key, obj_key) = lock_keys_from_handle(target_handle, display_path);
        let prop_mutex_name = propagation_lock_mutex_name(&prop_key);

        // One crash-safe volume-scoped `Global\` mutex serializes both
        // same-object writes and parent `SE_FILE_OBJECT` propagation writes vs
        // concurrent child writes on the same volume, while keeping `obj_key`
        // in diagnostics.
        let propagation_mutex = acquire_named_mutex(
            &prop_mutex_name,
            display_path,
            &obj_key,
            total_started,
            timeout_ms,
        )?;
        Ok(Self {
            _propagation_mutex: propagation_mutex,
            _thread_bound: PhantomData,
        })
    }
}

fn remaining_timeout_ms(started: Instant, total_budget_ms: u32) -> u32 {
    let elapsed_ms = started.elapsed().as_millis();
    u32::try_from(u128::from(total_budget_ms).saturating_sub(elapsed_ms)).unwrap_or(0)
}

fn acquire_named_mutex(
    mutex_name_str: &str,
    display_path: &Path,
    key: &str,
    total_started: Instant,
    total_budget_ms: u32,
) -> Result<HeldMutex> {
    let mutex_name = to_wide(mutex_name_str);
    let sddl = to_wide(mutex_sddl()?);
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            /*stringsdrevision*/ 1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error())
            .context("create per-object ACL mutex security descriptor");
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let handle = unsafe { CreateMutexW(&attributes, /*binitialowner*/ 0, mutex_name.as_ptr()) };
    let create_err = unsafe { GetLastError() };
    let created = if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(handle as _) })
    };
    unsafe { LocalFree(descriptor as HLOCAL) };
    let handle = created.with_context(|| {
        format!(
            "open per-object ACL mutex {mutex_name_str} for {} (key={key})",
            display_path.display()
        )
    })?;
    if create_err == ERROR_ALREADY_EXISTS {
        verify_existing_mutex_security(
            handle.as_raw_handle() as HANDLE,
            mutex_name_str,
            display_path,
            key,
        )?;
    }
    let wait_budget_ms = remaining_timeout_ms(total_started, total_budget_ms);
    match unsafe { WaitForSingleObject(handle.as_raw_handle() as HANDLE, wait_budget_ms) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(HeldMutex(handle)),
        WAIT_TIMEOUT => bail!(
            "timed out waiting for per-object ACL lock on {} (key={key}, mutex={mutex_name_str}, waited={} ms, budget={total_budget_ms} ms)",
            display_path.display(),
            total_started.elapsed().as_millis()
        ),
        _ => Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "wait for per-object ACL mutex {mutex_name_str} on {} (key={key})",
                display_path.display()
            )
        }),
    }
}

#[cfg(test)]
pub(crate) fn object_lock_mutex_name(key: &str) -> String {
    format!(r"Global\TinyHarnessAclObj-v1-{key}")
}

pub(crate) fn propagation_lock_mutex_name(prop_key: &str) -> String {
    format!(r"Global\TinyHarnessAclProp-v1-{prop_key}")
}

fn mutex_sddl() -> Result<String> {
    static COMPLETE_SDDL: OnceLock<String> = OnceLock::new();
    if let Some(cached) = COMPLETE_SDDL.get() {
        return Ok(cached.clone());
    }
    let (sddl, all_groups_present) =
        build_mutex_sddl_with(resolve_sid_optional, string_from_sid_bytes)?;
    // Cache only once both managed sandbox groups are present so neither
    // transient lookup failures nor pre-provisioning absence can stick.
    if all_groups_present {
        let _ = COMPLETE_SDDL.set(sddl.clone());
    }
    Ok(sddl)
}

fn build_mutex_sddl_with<L, F>(lookup_sid: L, format_sid: F) -> Result<(String, bool)>
where
    L: Fn(&str) -> Result<Option<Vec<u8>>>,
    F: Fn(&[u8]) -> std::result::Result<String, String>,
{
    // Grant access across sessions (SYSTEM, Administrators, Authenticated
    // Users — so SYSTEM services, Administrators, and elevated/unelevated
    // UAC tokens of the same user share the Global\ mutex, while
    // `verify_existing_mutex_security_with_groups` still rejects mutexes
    // owned by untrusted other users) while explicitly denying both managed
    // sandbox groups whenever present. Embed `S:(ML;;NW;;;ME)` directly in the
    // creation SDDL so the kernel atomically sets Medium IL at CreateMutexW
    // time with no post-create SetSecurityInfo race window.
    let mut sddl = String::from("D:P");
    let mut all_groups_present = true;
    for group_name in [SANDBOX_USERS_GROUP, AUTHORIZED_USERS_GROUP] {
        match lookup_sid(group_name)
            .with_context(|| format!("resolve {group_name} SID for per-object ACL mutex"))?
        {
            Some(sid_bytes) => {
                let sid_str = format_sid(&sid_bytes).map_err(|err| {
                    anyhow::anyhow!("format {group_name} SID for per-object ACL mutex: {err}")
                })?;
                sddl.push_str(&format!("(D;;GA;;;{sid_str})"));
            }
            None => {
                all_groups_present = false;
            }
        }
    }
    sddl.push_str("(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)S:(ML;;NW;;;ME)");
    Ok((sddl, all_groups_present))
}

fn well_known_sid(sid_type: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> Result<Vec<u8>> {
    let mut size: u32 = 68;
    let mut buf = vec![0_u8; size as usize];
    if unsafe { CreateWellKnownSid(sid_type, null_mut(), buf.as_mut_ptr() as *mut c_void, &mut size) }
        == 0
    {
        return Err(io::Error::last_os_error()).context("create well-known SID");
    }
    buf.truncate(size as usize);
    Ok(buf)
}

fn cached_system_sid() -> Result<&'static [u8]> {
    static SID: OnceLock<Vec<u8>> = OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.as_slice());
    }
    let resolved = well_known_sid(WinLocalSystemSid)?;
    let _ = SID.set(resolved);
    Ok(SID.get().expect("system SID OnceLock initialized").as_slice())
}

fn cached_admins_sid() -> Result<&'static [u8]> {
    static SID: OnceLock<Vec<u8>> = OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.as_slice());
    }
    let resolved = well_known_sid(WinBuiltinAdministratorsSid)?;
    let _ = SID.set(resolved);
    Ok(SID.get().expect("admins SID OnceLock initialized").as_slice())
}

fn cached_auth_users_sid() -> Result<&'static [u8]> {
    static SID: OnceLock<Vec<u8>> = OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.as_slice());
    }
    let resolved = well_known_sid(WinAuthenticatedUserSid)?;
    let _ = SID.set(resolved);
    Ok(SID
        .get()
        .expect("authenticated users SID OnceLock initialized")
        .as_slice())
}

fn cached_current_user_sid() -> Result<&'static [u8]> {
    static SID: OnceLock<Vec<u8>> = OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.as_slice());
    }
    let mut raw_token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
        return Err(io::Error::last_os_error()).context("OpenProcessToken(TOKEN_QUERY)");
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token as _) };
    let resolved = unsafe { get_user_sid_bytes(token.as_raw_handle() as HANDLE) }?;
    let _ = SID.set(resolved);
    Ok(SID
        .get()
        .expect("current user SID OnceLock initialized")
        .as_slice())
}

fn cached_sandbox_group_sids() -> Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    static COMPLETE_GROUP_SIDS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    if let Some((sb, auth)) = COMPLETE_GROUP_SIDS.get() {
        return Ok((Some(sb.clone()), Some(auth.clone())));
    }
    let sb = resolve_sid_optional(SANDBOX_USERS_GROUP)
        .with_context(|| format!("resolve {SANDBOX_USERS_GROUP} SID to verify mutex"))?;
    let auth = resolve_sid_optional(AUTHORIZED_USERS_GROUP)
        .with_context(|| format!("resolve {AUTHORIZED_USERS_GROUP} SID to verify mutex"))?;
    // Cache only once both managed sandbox groups are present so neither
    // transient LSA lookup failures nor pre-provisioning absence can stick.
    if let (Some(sb_sid), Some(auth_sid)) = (&sb, &auth) {
        let _ = COMPLETE_GROUP_SIDS.set((sb_sid.clone(), auth_sid.clone()));
    }
    Ok((sb, auth))
}

fn sid_to_string_lossy(psid: *mut c_void) -> String {
    if psid.is_null() || unsafe { IsValidSid(psid) } == 0 {
        return "<invalid-sid>".to_string();
    }
    let mut wide_ptr: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(psid, &mut wide_ptr) } == 0 || wide_ptr.is_null() {
        return "<unformattable-sid>".to_string();
    }
    let mut len = 0usize;
    unsafe {
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide_ptr, len));
        LocalFree(wide_ptr as HLOCAL);
        s
    }
}

fn sid_matches_any(psid: *mut c_void, candidates: &[&[u8]]) -> bool {
    candidates
        .iter()
        .any(|cand| unsafe { EqualSid(psid, cand.as_ptr() as *mut c_void) } != 0)
}

fn verify_existing_mutex_security(
    mutex_handle: HANDLE,
    mutex_name: &str,
    display_path: &Path,
    key: &str,
) -> Result<()> {
    let (sandbox_users_sid, authorized_users_sid) = cached_sandbox_group_sids()?;
    verify_existing_mutex_security_with_groups(
        mutex_handle,
        mutex_name,
        display_path,
        key,
        sandbox_users_sid.as_deref(),
        authorized_users_sid.as_deref(),
    )
}

fn verify_existing_mutex_security_with_groups(
    mutex_handle: HANDLE,
    mutex_name: &str,
    display_path: &Path,
    key: &str,
    sandbox_users_sid: Option<&[u8]>,
    authorized_users_sid: Option<&[u8]>,
) -> Result<()> {
    let mut owner_sid: *mut c_void = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();
    let code = unsafe {
        GetSecurityInfo(
            mutex_handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if code != ERROR_SUCCESS {
        if !sd.is_null() {
            unsafe { LocalFree(sd as HLOCAL) };
        }
        return Err(io::Error::from_raw_os_error(code as i32)).with_context(|| {
            format!(
                "read security descriptor of existing ACL mutex {mutex_name} for {} (key={key}, Win32 error {code})",
                display_path.display()
            )
        });
    }
    let result = (|| -> Result<()> {
        ensure!(
            !owner_sid.is_null() && unsafe { IsValidSid(owner_sid) } != 0,
            "existing ACL mutex {mutex_name} for {} (key={key}) has missing or invalid owner SID",
            display_path.display()
        );
        let system_sid = cached_system_sid()?;
        let admins_sid = cached_admins_sid()?;
        let auth_users_sid = cached_auth_users_sid()?;
        let current_user_sid = cached_current_user_sid()?;

        // Trust boundary: only SYSTEM, BUILTIN\Administrators, and the current
        // user (supporting elevated/unelevated peers of the same user and
        // SYSTEM services) are accepted as the mutex owner; mutexes pre-created
        // by other non-admin users are rejected fail-closed.
        let trusted_owners = [system_sid, admins_sid, current_user_sid];
        ensure!(
            sid_matches_any(owner_sid, &trusted_owners),
            "existing ACL mutex {mutex_name} for {} (key={key}) has untrusted owner {}",
            display_path.display(),
            sid_to_string_lossy(owner_sid)
        );
        ensure!(
            !dacl.is_null(),
            "existing ACL mutex {mutex_name} for {} (key={key}) has a null DACL",
            display_path.display()
        );

        let trusted_allow_sids = [system_sid, admins_sid, auth_users_sid, current_user_sid];

        let mut denied_sandbox_users = sandbox_users_sid.is_none();
        let mut denied_authorized_users = authorized_users_sid.is_none();
        let ace_count = unsafe { (*dacl).AceCount };
        for index in 0..u32::from(ace_count) {
            let mut p_ace: *mut c_void = null_mut();
            if unsafe { GetAce(dacl as *const ACL, index, &mut p_ace) } == 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!(
                        "read ACE {index} of existing ACL mutex {mutex_name} for {} (key={key})",
                        display_path.display()
                    )
                });
            }
            let hdr = unsafe { &*(p_ace as *const ACE_HEADER) };
            match hdr.AceType {
                ACCESS_DENIED_ACE_TYPE => {
                    let ace = unsafe { &*(p_ace as *const ACCESS_DENIED_ACE) };
                    let sid_ptr = std::ptr::addr_of!(ace.SidStart) as *mut c_void;
                    let covers_mutex_all = (ace.Mask & MUTEX_ALL_ACCESS_MASK)
                        == MUTEX_ALL_ACCESS_MASK
                        || (ace.Mask & GENERIC_ALL_MASK) == GENERIC_ALL_MASK;
                    if covers_mutex_all {
                        if let Some(sb_sid) = sandbox_users_sid
                            && unsafe { EqualSid(sid_ptr, sb_sid.as_ptr() as *mut c_void) } != 0
                        {
                            denied_sandbox_users = true;
                        }
                        if let Some(auth_sid) = authorized_users_sid
                            && unsafe { EqualSid(sid_ptr, auth_sid.as_ptr() as *mut c_void) } != 0
                        {
                            denied_authorized_users = true;
                        }
                    }
                }
                ACCESS_ALLOWED_ACE_TYPE => {
                    let ace = unsafe { &*(p_ace as *const ACCESS_ALLOWED_ACE) };
                    let sid_ptr = std::ptr::addr_of!(ace.SidStart) as *mut c_void;
                    if let Some(sb_sid) = sandbox_users_sid {
                        ensure!(
                            unsafe { EqualSid(sid_ptr, sb_sid.as_ptr() as *mut c_void) } == 0,
                            "existing ACL mutex {mutex_name} for {} (key={key}) grants access to {SANDBOX_USERS_GROUP}",
                            display_path.display()
                        );
                    }
                    if let Some(auth_sid) = authorized_users_sid {
                        ensure!(
                            unsafe { EqualSid(sid_ptr, auth_sid.as_ptr() as *mut c_void) } == 0,
                            "existing ACL mutex {mutex_name} for {} (key={key}) grants access to {AUTHORIZED_USERS_GROUP}",
                            display_path.display()
                        );
                    }
                    ensure!(
                        sid_matches_any(sid_ptr, &trusted_allow_sids),
                        "existing ACL mutex {mutex_name} for {} (key={key}) grants access to untrusted trustee {}",
                        display_path.display(),
                        sid_to_string_lossy(sid_ptr)
                    );
                    if unsafe { EqualSid(sid_ptr, auth_users_sid.as_ptr() as *mut c_void) } != 0 {
                        ensure!(
                            denied_sandbox_users && denied_authorized_users,
                            "existing ACL mutex {mutex_name} for {} (key={key}) allows Authenticated Users before denying managed sandbox groups",
                            display_path.display()
                        );
                    }
                }
                other => {
                    bail!(
                        "existing ACL mutex {mutex_name} for {} (key={key}) contains unexpected ACE type {other}",
                        display_path.display()
                    );
                }
            }
        }
        ensure!(
            denied_sandbox_users && denied_authorized_users,
            "existing ACL mutex {mutex_name} for {} (key={key}) is missing explicit full-access DENY ACEs for managed sandbox groups",
            display_path.display()
        );
        Ok(())
    })();
    if !sd.is_null() {
        unsafe { LocalFree(sd as HLOCAL) };
    }
    result
}

fn lock_keys_from_handle(handle: HANDLE, display_path: &Path) -> (String, String) {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } != 0
        && (info.dwVolumeSerialNumber != 0 || info.nFileIndexHigh != 0 || info.nFileIndexLow != 0)
    {
        let prop_key = if info.dwVolumeSerialNumber != 0 {
            format!("vol-{:08x}", info.dwVolumeSerialNumber)
        } else {
            "shared".to_string()
        };
        let obj_key = format!(
            "vol-{:08x}-idx-{:08x}{:08x}",
            info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
        );
        return (prop_key, obj_key);
    }
    ("shared".to_string(), object_lock_key_from_handle(handle, display_path))
}

pub(crate) fn object_lock_key_from_handle(handle: HANDLE, display_path: &Path) -> String {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } != 0
        && (info.dwVolumeSerialNumber != 0 || info.nFileIndexHigh != 0 || info.nFileIndexLow != 0)
    {
        return format!(
            "vol-{:08x}-idx-{:08x}{:08x}",
            info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
        );
    }
    if let Some(final_path) =
        final_path_for_key(handle, VOLUME_NAME_GUID).or_else(|| final_path_for_key(handle, VOLUME_NAME_NONE))
    {
        let normalized = final_path
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        return format!("path-{:032x}", fnv1a_128(normalized.as_bytes()));
    }
    let fallback = display_path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    format!("lex-{:032x}", fnv1a_128(fallback.as_bytes()))
}

fn final_path_for_key(handle: HANDLE, flags: u32) -> Option<String> {
    let required = unsafe { GetFinalPathNameByHandleW(handle, null_mut(), 0, flags) };
    if required == 0 {
        return None;
    }
    let mut buf = vec![0_u16; required as usize];
    let len = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), required, flags) };
    if len == 0 || len >= required {
        return None;
    }
    String::from_utf16(&buf[..len as usize]).ok()
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    const OFFSET_BASIS: u128 = 0x6c62272e07bb0142_62b821756295c58d;
    const PRIME: u128 = 0x0000000001000000_000000000000013b;
    let mut hash = OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::AUTHORIZED_USERS_GROUP;
    use super::SANDBOX_USERS_GROUP;
    use super::build_mutex_sddl_with;
    use anyhow::anyhow;

    #[test]
    fn mutex_sddl_includes_denies_for_both_present_sandbox_groups() {
        let (sddl, all_present) = build_mutex_sddl_with(
            |name| match name {
                SANDBOX_USERS_GROUP => Ok(Some(vec![1])),
                AUTHORIZED_USERS_GROUP => Ok(Some(vec![2])),
                other => Err(anyhow!("unexpected group {other}")),
            },
            |bytes| match bytes {
                [1] => Ok("S-1-5-21-1-2-3-1001".to_string()),
                [2] => Ok("S-1-5-21-1-2-3-1002".to_string()),
                _ => Err("unexpected SID".to_string()),
            },
        )
        .expect("build SDDL with both groups");
        assert!(all_present);
        assert_eq!(
            sddl,
            "D:P(D;;GA;;;S-1-5-21-1-2-3-1001)(D;;GA;;;S-1-5-21-1-2-3-1002)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)S:(ML;;NW;;;ME)"
        );
    }

    #[test]
    fn mutex_sddl_omits_only_confirmed_missing_group_without_marking_complete() {
        let (sddl, all_present) = build_mutex_sddl_with(
            |name| match name {
                SANDBOX_USERS_GROUP => Ok(Some(vec![1])),
                AUTHORIZED_USERS_GROUP => Ok(None),
                other => Err(anyhow!("unexpected group {other}")),
            },
            |bytes| match bytes {
                [1] => Ok("S-1-5-21-1-2-3-1001".to_string()),
                _ => Err("unexpected SID".to_string()),
            },
        )
        .expect("missing optional group should succeed");
        assert!(!all_present);
        assert_eq!(
            sddl,
            "D:P(D;;GA;;;S-1-5-21-1-2-3-1001)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)S:(ML;;NW;;;ME)"
        );
    }

    #[test]
    fn mutex_sddl_fails_closed_on_sid_lookup_error() {
        let err = build_mutex_sddl_with(
            |name| {
                if name == SANDBOX_USERS_GROUP {
                    Err(anyhow!("LookupAccountNameW failed: 1722"))
                } else {
                    Ok(None)
                }
            },
            |_| Ok("S-1-5-21-1-2-3-1001".to_string()),
        )
        .expect_err("lookup error must fail closed instead of dropping DENY");
        assert!(
            format!("{err:#}").contains("1722"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn mutex_sddl_fails_closed_on_sid_format_error() {
        let err = build_mutex_sddl_with(
            |name| match name {
                SANDBOX_USERS_GROUP => Ok(Some(vec![1])),
                AUTHORIZED_USERS_GROUP => Ok(Some(vec![2])),
                _ => Ok(None),
            },
            |bytes| {
                if bytes == [2] {
                    Err("ConvertSidToStringSidW failed: 1337".to_string())
                } else {
                    Ok("S-1-5-21-1-2-3-1001".to_string())
                }
            },
        )
        .expect_err("SID format error must fail closed instead of dropping DENY");
        assert!(
            format!("{err:#}").contains("1337"),
            "unexpected error: {err:#}"
        );
    }

    fn create_mutex_with_sddl(name: &str, sddl: Option<&str>) -> std::os::windows::io::OwnedHandle {
        use std::os::windows::io::FromRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::HLOCAL;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name_w = super::to_wide(name);
        let mut sd = null_mut();
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 0,
        };
        let attrs_ptr = if let Some(sddl_str) = sddl {
            let sddl_w = super::to_wide(sddl_str);
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl_w.as_ptr(),
                        1,
                        &mut sd,
                        null_mut(),
                    )
                },
                0,
                "ConvertStringSecurityDescriptorToSecurityDescriptorW"
            );
            attrs.lpSecurityDescriptor = sd;
            &attrs as *const SECURITY_ATTRIBUTES
        } else {
            null_mut()
        };
        let handle = unsafe { CreateMutexW(attrs_ptr, 0, name_w.as_ptr()) };
        if !sd.is_null() {
            unsafe { LocalFree(sd as HLOCAL) };
        }
        assert!(!handle.is_null(), "CreateMutexW failed");
        unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle as _) }
    }

    #[test]
    fn verify_existing_mutex_security_rejects_untrusted_everyone_allow() {
        use std::os::windows::io::AsRawHandle;
        use std::path::Path;
        use windows_sys::Win32::Foundation::HANDLE;

        let name = format!(
            r"Local\TinyHarnessAclLockTest-everyone-{}",
            std::process::id()
        );
        let handle = create_mutex_with_sddl(&name, Some("D:P(A;;GA;;;WD)"));
        let err = super::verify_existing_mutex_security(
            handle.as_raw_handle() as HANDLE,
            &name,
            Path::new(r"C:\test\path"),
            "vol-1-idx-2",
        )
        .expect_err("mutex granting Everyone access must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("untrusted trustee"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn verify_existing_mutex_security_rejects_null_dacl() {
        use std::os::windows::io::AsRawHandle;
        use std::path::Path;
        use windows_sys::Win32::Foundation::HANDLE;

        let name = format!(
            r"Local\TinyHarnessAclLockTest-nulldacl-{}",
            std::process::id()
        );
        let handle = create_mutex_with_sddl(&name, Some("D:NO_ACCESS_CONTROL"));
        let err = super::verify_existing_mutex_security(
            handle.as_raw_handle() as HANDLE,
            &name,
            Path::new(r"C:\test\path"),
            "vol-1-idx-3",
        )
        .expect_err("mutex with null DACL must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("null DACL"), "unexpected error: {msg}");
    }

    #[test]
    fn verify_existing_mutex_security_rejects_partial_deny_without_write_dac() {
        use std::os::windows::io::AsRawHandle;
        use std::path::Path;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Foundation::HLOCAL;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::GetLengthSid;

        let sid_str = "S-1-5-21-1-2-3-1001";
        let sid_w = super::to_wide(sid_str);
        let mut psid = null_mut();
        assert_ne!(
            unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) },
            0,
            "ConvertStringSidToSidW"
        );
        let sid_len = unsafe { GetLengthSid(psid) } as usize;
        let sid_bytes = unsafe { std::slice::from_raw_parts(psid as *const u8, sid_len) }.to_vec();
        unsafe { LocalFree(psid as HLOCAL) };

        // DENY only SYNCHRONIZE | MUTEX_MODIFY_STATE (0x00100001), omitting
        // WRITE_DAC / WRITE_OWNER / DELETE while AU has GA.
        let sddl = format!(
            "D:P(D;;0x00100001;;;{sid_str})(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)S:(ML;;NW;;;ME)"
        );
        let name = format!(
            r"Local\TinyHarnessAclLockTest-partialdeny-{}",
            std::process::id()
        );
        let handle = create_mutex_with_sddl(&name, Some(&sddl));
        let err = super::verify_existing_mutex_security_with_groups(
            handle.as_raw_handle() as HANDLE,
            &name,
            Path::new(r"C:\test\path"),
            "vol-1-idx-5",
            Some(&sid_bytes),
            None,
        )
        .expect_err("partial DENY omitting WRITE_DAC must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Authenticated Users before denying")
                || msg.contains("missing explicit full-access DENY"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn verify_existing_mutex_security_accepts_expected_sddl() {
        use std::os::windows::io::AsRawHandle;
        use std::path::Path;
        use windows_sys::Win32::Foundation::HANDLE;

        let sddl = super::mutex_sddl().expect("build mutex SDDL");
        let name = format!(
            r"Local\TinyHarnessAclLockTest-valid-{}",
            std::process::id()
        );
        let handle = create_mutex_with_sddl(&name, Some(&sddl));
        super::verify_existing_mutex_security(
            handle.as_raw_handle() as HANDLE,
            &name,
            Path::new(r"C:\test\path"),
            "vol-1-idx-4",
        )
        .expect("mutex with expected SDDL must pass verification");
    }

    #[test]
    fn acquire_with_timeout_reports_path_key_and_waited_ms_on_contention() -> anyhow::Result<()> {
        use std::fs::OpenOptions;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
        use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

        let temp = tempfile::tempdir()?;
        let root = temp.path().join("ContendedRoot");
        std::fs::create_dir(&root)?;
        let h1 = OpenOptions::new()
            .access_mode(READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&root)?;
        let expected_key = super::object_lock_key_from_handle(h1.as_raw_handle() as HANDLE, &root);
        let lock = super::ObjectAclLock::acquire(h1.as_raw_handle() as HANDLE, &root)?;

        let root_bg = root.clone();
        let err = std::thread::spawn(move || -> anyhow::Result<()> {
            let h2 = OpenOptions::new()
                .access_mode(READ_CONTROL)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&root_bg)?;
            let _lock2 = super::ObjectAclLock::acquire_with_timeout(
                h2.as_raw_handle() as HANDLE,
                &root_bg,
                60,
            )?;
            Ok(())
        })
        .join()
        .expect("join contended thread")
        .expect_err("contended acquire_with_timeout must time out");

        drop(lock);
        let msg = format!("{err:#}");
        assert!(
            msg.contains("ContendedRoot")
                && msg.contains("waited=")
                && msg.contains("budget=60 ms")
                && (msg.contains(&expected_key) || msg.contains("vol-")),
            "timeout error missing diagnostics: {msg}"
        );
        Ok(())
    }
}
