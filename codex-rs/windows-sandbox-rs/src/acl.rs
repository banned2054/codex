use crate::object_acl_lock::ObjectAclLock;
use crate::winutil::resolve_sid;
use crate::winutil::sid_bytes_from_string;
use crate::winutil::to_wide;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::ensure;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::ACCESS_ALLOWED_ACE;
use windows_sys::Win32::Security::ACCESS_DENIED_ACE;
use windows_sys::Win32::Security::ACE_HEADER;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
use windows_sys::Win32::Security::AclSizeInformation;
use windows_sys::Win32::Security::Authorization::ACCESS_MODE;
use windows_sys::Win32::Security::Authorization::EXPLICIT_ACCESS_W;
use windows_sys::Win32::Security::Authorization::GRANT_ACCESS;
use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
use windows_sys::Win32::Security::Authorization::SET_ACCESS;
use windows_sys::Win32::Security::Authorization::SetEntriesInAclW;
use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
use windows_sys::Win32::Security::Authorization::TRUSTEE_IS_SID;
use windows_sys::Win32::Security::Authorization::TRUSTEE_IS_UNKNOWN;
use windows_sys::Win32::Security::Authorization::TRUSTEE_W;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::DeleteAce;
use windows_sys::Win32::Security::EqualSid;
use windows_sys::Win32::Security::GENERIC_MAPPING;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::GetAclInformation;
use windows_sys::Win32::Security::IsValidAcl;
use windows_sys::Win32::Security::MapGenericMask;
use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::CreateFileW;
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::Storage::FileSystem::FILE_APPEND_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
#[cfg(test)]
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_DELETE_CHILD;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
#[cfg(test)]
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_EXECUTE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_EA;
use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle;
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_NONE;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
const SE_KERNEL_OBJECT: u32 = 6;
const OBJECT_INHERIT_ACE_FLAG: u8 = 0x01;
const CONTAINER_INHERIT_ACE_FLAG: u8 = 0x02;
const NO_PROPAGATE_INHERIT_ACE_FLAG: u8 = 0x04;
const INHERIT_ONLY_ACE: u8 = 0x08;
const INHERITED_ACE: u8 = 0x10;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_ALLOWED_COMPOUND_ACE_TYPE: u8 = 4;
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 11;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;
const GENERIC_READ_MASK: u32 = 0x8000_0000;
const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
const GENERIC_EXECUTE_MASK: u32 = 0x2000_0000;
const GENERIC_ALL_MASK: u32 = 0x1000_0000;
const DENY_ACCESS: i32 = 3;
// TrustedInstaller is a deterministic service SID, not a machine-local account SID.
const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const STANDARD_USER_MUTATION_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | FILE_DELETE_CHILD
    | WRITE_DAC
    | WRITE_OWNER;

fn acl_api_result(path: &Path, operation: &str, code: u32) -> Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(anyhow!("{operation} failed for {}: {code}", path.display()))
    }
}

/// The DACL of `path` is null, so writing only the requested deny would
/// replace implicit full access with an empty ACL and lock the owner out.
///
/// Callers that report repair guidance to users downcast this to name the
/// concrete directory instead of suggesting a plain re-run.
#[derive(Debug)]
pub(crate) struct NullDaclReplaceRefused {
    pub(crate) path: std::path::PathBuf,
}

impl std::fmt::Display for NullDaclReplaceRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "refusing to replace the null DACL of {} with a deny-only DACL",
            self.path.display()
        )
    }
}

impl std::error::Error for NullDaclReplaceRefused {}

/// Fetch DACL via handle-based query; caller must LocalFree the returned SD.
///
/// # Safety
/// Caller must free the returned security descriptor with `LocalFree` and pass an existing path.
pub unsafe fn fetch_dacl_handle(path: &Path) -> Result<(*mut ACL, *mut c_void)> {
    // Rust's file opening supports extended-length paths without changing the
    // caller's spelling or resolving links before the existing reparse checks.
    let handle = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .with_context(|| format!("open ACL target {}", path.display()))?;
    read_file_dacl(&handle, path)
}

unsafe fn read_file_dacl(handle: &std::fs::File, path: &Path) -> Result<(*mut ACL, *mut c_void)> {
    read_handle_dacl(handle.as_raw_handle() as HANDLE, path)
}

unsafe fn read_handle_dacl(handle: HANDLE, path: &Path) -> Result<(*mut ACL, *mut c_void)> {
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let code = GetSecurityInfo(
        handle,
        1, // SE_FILE_OBJECT
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    if code != ERROR_SUCCESS {
        if !p_sd.is_null() {
            LocalFree(p_sd as HLOCAL);
        }
        return Err(anyhow!(
            "GetSecurityInfo failed for {}: {}",
            path.display(),
            code
        ));
    }
    Ok((p_dacl, p_sd))
}

fn file_generic_mapping() -> GENERIC_MAPPING {
    GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    }
}

unsafe fn map_file_mask(mask: u32) -> u32 {
    let mapping = file_generic_mapping();
    let mut mapped = mask;
    MapGenericMask(&mut mapped, &mapping);
    mask | mapped
}

fn handle_file_attributes(handle: HANDLE, path: &Path) -> Result<u32> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("inspect ACL target handle {}", path.display()));
    }
    Ok(info.dwFileAttributes)
}

/// Fast mask-based check: does an ACE for provided SIDs grant the desired mask? Skips inherit-only.
/// When `require_all_bits` is true, all bits in `desired_mask` must be present; otherwise any bit suffices.
pub unsafe fn dacl_mask_allows(
    p_dacl: *mut ACL,
    psids: &[*mut c_void],
    desired_mask: u32,
    require_all_bits: bool,
) -> bool {
    dacl_mask_allows_with_scope(
        p_dacl,
        psids,
        desired_mask,
        require_all_bits,
        AceScope::Effective,
    )
}

#[derive(Clone, Copy)]
enum AceScope {
    Effective,
    Explicit,
    EffectiveOrChildFile,
}

unsafe fn dacl_mask_allows_with_scope(
    p_dacl: *mut ACL,
    psids: &[*mut c_void],
    desired_mask: u32,
    require_all_bits: bool,
    scope: AceScope,
) -> bool {
    if p_dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return false;
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    for i in 0..(info.AceCount as usize) {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i as u32, &mut p_ace) == 0 {
            continue;
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE {
            continue; // not ACCESS_ALLOWED
        }
        if (hdr.AceFlags & INHERIT_ONLY_ACE) != 0
            && (!matches!(scope, AceScope::EffectiveOrChildFile)
                || (hdr.AceFlags & OBJECT_INHERIT_ACE_FLAG) == 0)
        {
            continue;
        }
        // SET_ACCESS cannot replace an ACE inherited from an ancestor, so it cannot make
        // an explicit-only repair converge when that inherited ACE contains stale rights.
        if matches!(scope, AceScope::Explicit) && (hdr.AceFlags & INHERITED_ACE) != 0 {
            continue;
        }
        let base = p_ace as usize;
        let sid_ptr =
            (base + std::mem::size_of::<ACE_HEADER>() + std::mem::size_of::<u32>()) as *mut c_void;
        let mut matched = false;
        for sid in psids {
            if EqualSid(sid_ptr, *sid) != 0 {
                matched = true;
                break;
            }
        }
        if !matched {
            continue;
        }
        let ace = &*(p_ace as *const ACCESS_ALLOWED_ACE);
        let mut mask = ace.Mask;
        MapGenericMask(&mut mask, &mapping);
        if (require_all_bits && (mask & desired_mask) == desired_mask)
            || (!require_all_bits && (mask & desired_mask) != 0)
        {
            return true;
        }
    }
    false
}

/// Path-based wrapper around the mask check (single DACL fetch).
pub fn path_mask_allows(
    path: &Path,
    psids: &[*mut c_void],
    desired_mask: u32,
    require_all_bits: bool,
) -> Result<bool> {
    path_mask_allows_with_scope(
        path,
        psids,
        desired_mask,
        require_all_bits,
        AceScope::Effective,
    )
}

/// Whether a broad standard-user principal has an allow ACE that can mutate
/// the path. This is intentionally conservative and does not evaluate deny
/// ACEs against a concrete token.
pub fn path_has_standard_user_mutation_allow(path: &Path) -> Result<bool> {
    path_has_standard_user_mutation_allow_with_scope(path, AceScope::Effective)
}

/// Whether a broad standard-user principal has an allow ACE that can mutate
/// the path or a directly inherited child file.
pub fn path_or_child_file_has_standard_user_mutation_allow(path: &Path) -> Result<bool> {
    path_has_standard_user_mutation_allow_with_scope(path, AceScope::EffectiveOrChildFile)
}

fn path_has_standard_user_mutation_allow_with_scope(path: &Path, scope: AceScope) -> Result<bool> {
    // These canonical labels map to fixed SIDs before any localized account lookup.
    let mut users = resolve_sid("Users")?;
    let mut authenticated_users = resolve_sid("Authenticated Users")?;
    let mut everyone = resolve_sid("Everyone")?;
    let sids = [
        users.as_mut_ptr().cast(),
        authenticated_users.as_mut_ptr().cast(),
        everyone.as_mut_ptr().cast(),
    ];
    unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(path)?;
        let result = if dacl.is_null() {
            Ok(true)
        } else if IsValidAcl(dacl) == 0 {
            Err(anyhow!("invalid DACL for {}", path.display()))
        } else {
            Ok(dacl_mask_allows_with_scope(
                dacl,
                &sids,
                STANDARD_USER_MUTATION_MASK,
                /*require_all_bits*/ false,
                scope,
            ))
        };
        if !descriptor.is_null() {
            LocalFree(descriptor as HLOCAL);
        }
        result
    }
}

/// Whether the path owner is one of the conservative administrator-controlled
/// principals used by the Windows system-config shadow check.
pub fn path_has_trusted_system_owner(path: &Path) -> Result<bool> {
    // These canonical labels map to fixed SIDs before any localized account lookup.
    let mut administrators = resolve_sid("Administrators")?;
    let mut system = resolve_sid("SYSTEM")?;
    let mut trusted_installer = sid_bytes_from_string(TRUSTED_INSTALLER_SID)?;
    let trusted_sids = [
        administrators.as_mut_ptr().cast(),
        system.as_mut_ptr().cast(),
        trusted_installer.as_mut_ptr().cast(),
    ];
    path_owner_matches(path, &trusted_sids)
}

fn path_owner_matches(path: &Path, trusted_sids: &[*mut c_void]) -> Result<bool> {
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let code = unsafe {
        GetNamedSecurityInfoW(
            to_wide(path).as_ptr(),
            1, // SE_FILE_OBJECT
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if code != ERROR_SUCCESS {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as HLOCAL) };
        }
        return Err(anyhow!(
            "GetNamedSecurityInfoW failed for {}: {code}",
            path.display()
        ));
    }
    if owner.is_null() {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as HLOCAL) };
        }
        return Err(anyhow!("missing owner for {}", path.display()));
    }
    let matches = trusted_sids
        .iter()
        .any(|trusted_sid| unsafe { EqualSid(owner, *trusted_sid) } != 0);
    if !descriptor.is_null() {
        unsafe { LocalFree(descriptor as HLOCAL) };
    }
    Ok(matches)
}

fn path_mask_allows_with_scope(
    path: &Path,
    psids: &[*mut c_void],
    desired_mask: u32,
    require_all_bits: bool,
    scope: AceScope,
) -> Result<bool> {
    unsafe {
        let (p_dacl, sd) = fetch_dacl_handle(path)?;
        let has = dacl_mask_allows_with_scope(p_dacl, psids, desired_mask, require_all_bits, scope);
        if !sd.is_null() {
            LocalFree(sd as HLOCAL);
        }
        Ok(has)
    }
}

pub unsafe fn dacl_has_write_allow_for_sid(p_dacl: *mut ACL, psid: *mut c_void) -> bool {
    if p_dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return false;
    }
    let count = info.AceCount as usize;
    for i in 0..count {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i as u32, &mut p_ace) == 0 {
            continue;
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE {
            continue; // ACCESS_ALLOWED_ACE_TYPE
        }
        // Ignore ACEs that are inherit-only (do not apply to the current object)
        if (hdr.AceFlags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        let ace = &*(p_ace as *const ACCESS_ALLOWED_ACE);
        let mask = ace.Mask;
        let base = p_ace as usize;
        let sid_ptr =
            (base + std::mem::size_of::<ACE_HEADER>() + std::mem::size_of::<u32>()) as *mut c_void;
        let eq = EqualSid(sid_ptr, psid);
        if eq != 0 && (mask & FILE_GENERIC_WRITE) != 0 {
            return true;
        }
    }
    false
}

pub unsafe fn dacl_has_write_deny_for_sid(p_dacl: *mut ACL, psid: *mut c_void) -> bool {
    if p_dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return false;
    }
    let deny_write_mask = FILE_GENERIC_WRITE
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | GENERIC_WRITE_MASK
        | DELETE
        | FILE_DELETE_CHILD;
    for i in 0..info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i, &mut p_ace) == 0 {
            continue;
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_DENIED_ACE_TYPE {
            continue; // ACCESS_DENIED_ACE_TYPE
        }
        if (hdr.AceFlags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        let ace = &*(p_ace as *const ACCESS_DENIED_ACE);
        let base = p_ace as usize;
        let sid_ptr =
            (base + std::mem::size_of::<ACE_HEADER>() + std::mem::size_of::<u32>()) as *mut c_void;
        if EqualSid(sid_ptr, psid) != 0 && (ace.Mask & deny_write_mask) != 0 {
            return true;
        }
    }
    false
}

pub unsafe fn dacl_has_read_deny_for_sid(p_dacl: *mut ACL, psid: *mut c_void) -> bool {
    dacl_has_deny_mask(
        p_dacl,
        DenyAceScope::EffectiveForSid(psid),
        FILE_GENERIC_READ | GENERIC_READ_MASK,
    )
}

/// Union of the deny masks that apply to `psid` on the object itself.
///
/// Inherit-only ACEs apply to children rather than the object, so they are
/// skipped; inherited ACEs do apply and are included. A null DACL denies
/// nothing. A DACL that cannot be inspected is an error: reporting "no deny"
/// would let a caller skip a required restriction.
#[cfg(test)]
pub(crate) unsafe fn dacl_effective_deny_mask_for_sid(
    p_dacl: *mut ACL,
    psid: *mut c_void,
) -> Result<u32> {
    if p_dacl.is_null() {
        return Ok(0);
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return Err(anyhow!("GetAclInformation failed: {}", unsafe {
            GetLastError()
        }));
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut denied_mask = 0;
    for i in 0..info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i, &mut p_ace) == 0 {
            return Err(anyhow!("GetAce failed for ACE index {i}: {}", unsafe {
                GetLastError()
            }));
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_DENIED_ACE_TYPE || (hdr.AceFlags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        let ace = &*(p_ace as *const ACCESS_DENIED_ACE);
        if EqualSid(std::ptr::addr_of!(ace.SidStart) as *mut c_void, psid) == 0 {
            continue;
        }
        let mut mapped = ace.Mask;
        MapGenericMask(&mut mapped, &mapping);
        denied_mask |= ace.Mask | mapped;
    }
    Ok(denied_mask)
}

/// Whether `p_dacl` effectively denies all bits of `mask` for `psid` in
/// Windows ACE evaluation order and, on a container, holds an explicit
/// propagating deny so children created later stay denied too.
///
/// Windows evaluates DACL entries from index 0 and stops as soon as all
/// requested bits are granted. An explicit ALLOW placed ahead of an inherited
/// DENY (for `psid` or for any other principal the account belongs to, such as
/// `Users` or the account's own SID) would still grant access. This check
/// therefore walks the DACL in order and requires every bit of `mask` to be
/// denied for `psid` before any effective ALLOW ACE can grant that bit.
///
/// On a container, an inherited-only deny is also insufficient: the directory
/// itself must hold an explicit (`!INHERITED_ACE`), effective
/// (`!INHERIT_ONLY_ACE`), propagating (`OI | CI` without
/// `NO_PROPAGATE_INHERIT_ACE`) deny covering `mask` ahead of any competing
/// allow. On a file, Windows strips inheritance flags from inherited ACEs, so
/// any effective deny (explicit or inherited) that precedes every competing
/// allow counts as coverage.
pub(crate) unsafe fn dacl_has_propagating_deny_covering(
    p_dacl: *mut ACL,
    psid: *mut c_void,
    mask: u32,
    container: bool,
) -> Result<bool> {
    if p_dacl.is_null() {
        return Ok(false);
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return Err(anyhow!("GetAclInformation failed: {}", unsafe {
            GetLastError()
        }));
    }
    let mapping = file_generic_mapping();
    let mut required_mask = mask;
    MapGenericMask(&mut required_mask, &mapping);

    let mut denied_before_allow: u32 = 0;
    let mut allowed_before_deny: u32 = 0;
    let mut has_explicit_propagating_deny = false;

    for i in 0..info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i, &mut p_ace) == 0 {
            return Err(anyhow!("GetAce failed for ACE index {i}: {}", unsafe {
                GetLastError()
            }));
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if (hdr.AceFlags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        match hdr.AceType {
            ACCESS_DENIED_ACE_TYPE => {
                let ace = &*(p_ace as *const ACCESS_DENIED_ACE);
                if EqualSid(std::ptr::addr_of!(ace.SidStart) as *mut c_void, psid) == 0 {
                    continue;
                }
                let ace_mask = map_file_mask(ace.Mask);
                denied_before_allow |= ace_mask & !allowed_before_deny;
                if container
                    && (hdr.AceFlags & INHERITED_ACE) == 0
                    && (hdr.AceFlags & (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG))
                        == (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG)
                    && (hdr.AceFlags & NO_PROPAGATE_INHERIT_ACE_FLAG) == 0
                    && (ace_mask & required_mask) == required_mask
                    && (required_mask & allowed_before_deny) == 0
                {
                    has_explicit_propagating_deny = true;
                }
            }
            ACCESS_ALLOWED_ACE_TYPE => {
                let ace = &*(p_ace as *const ACCESS_ALLOWED_ACE);
                let ace_mask = map_file_mask(ace.Mask);
                allowed_before_deny |= ace_mask & !denied_before_allow;
            }
            // Conditional and object DENY ACEs may evaluate to false at runtime,
            // so they must not count as provably denying `psid`, nor can they
            // grant access.
            ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {}
            // Conditional, object, compound, or unrecognized ALLOW/DACL ACEs
            // ahead of a later DENY cannot be statically ruled out from
            // granting access to the authorized token; fail closed by treating
            // every not-yet-denied bit as potentially allowed before any later
            // deny.
            ACCESS_ALLOWED_COMPOUND_ACE_TYPE
            | ACCESS_ALLOWED_OBJECT_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
            | _ => {
                allowed_before_deny |= !denied_before_allow;
            }
        }
    }

    let all_denied = (denied_before_allow & required_mask) == required_mask;
    if container {
        Ok(has_explicit_propagating_deny && all_denied)
    } else {
        Ok(all_denied)
    }
}

/// Checks whether the DACL on an already-verified handle satisfies the
/// permanent deny invariant.
pub(crate) unsafe fn handle_has_permanent_deny(
    handle: HANDLE,
    display_path: &Path,
    psid: *mut c_void,
    mask: u32,
    container: bool,
) -> Result<bool> {
    let (dacl, descriptor) = read_handle_dacl(handle, display_path)?;
    let covered = dacl_has_propagating_deny_covering(dacl, psid, mask, container);
    if !descriptor.is_null() {
        LocalFree(descriptor as HLOCAL);
    }
    covered
}

/// Ensures an effective permanent deny ACE for `psid` covering `mask` directly
/// on an already-opened, already-verified handle (never reopening by path).
///
/// On a container, writes an explicit `OI | CI` deny; on a file, writes an
/// explicit non-inheriting deny. Any existing explicit non-inherit-only deny
/// for `psid` is consolidated into the new deny so `SetEntriesInAclW` always
/// inserts it at the head of the DACL ahead of every ALLOW ACE. Re-verifies
/// the resulting DACL on the same handle after writing.
pub(crate) unsafe fn ensure_deny_mask_ace_on_handle(
    handle: HANDLE,
    display_path: &Path,
    psid: *mut c_void,
    mask: u32,
    container: bool,
) -> Result<bool> {
    let _acl_lock = ObjectAclLock::acquire(handle, display_path)?;
    let (dacl, descriptor) = read_handle_dacl(handle, display_path)?;
    let result = (|| -> Result<bool> {
        if dacl.is_null() {
            // Replacing a null DACL with only this deny would revoke the
            // implicit access the owner still needs to repair it.
            return Err(anyhow::Error::new(NullDaclReplaceRefused {
                path: display_path.to_path_buf(),
            }));
        }
        if dacl_has_propagating_deny_covering(dacl, psid, mask, container)? {
            return Ok(false);
        }

        // Remove any existing explicit non-inherit-only DENY ACE for `psid`
        // (folding its mask into `merged_mask`) so `SetEntriesInAclW` cannot
        // merge into an out-of-order position after an explicit ALLOW ACE and
        // instead always places the explicit DENY at the front of the DACL.
        let mut merged_mask = mask;
        let original_count = (*dacl).AceCount;
        for index in (0..u32::from(original_count)).rev() {
            let mut p_ace: *mut c_void = std::ptr::null_mut();
            if GetAce(dacl as *const ACL, index, &mut p_ace) == 0 {
                return Err(anyhow!("GetAce failed for ACE index {index}: {}", unsafe {
                    GetLastError()
                }));
            }
            let hdr = &*(p_ace as *const ACE_HEADER);
            if hdr.AceType != ACCESS_DENIED_ACE_TYPE
                || (hdr.AceFlags & INHERITED_ACE) != 0
                || (hdr.AceFlags & INHERIT_ONLY_ACE) != 0
            {
                continue;
            }
            let ace = &*(p_ace as *const ACCESS_DENIED_ACE);
            if EqualSid(std::ptr::addr_of!(ace.SidStart) as *mut c_void, psid) != 0 {
                merged_mask |= ace.Mask;
                if DeleteAce(dacl, index) == 0 {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("reorder explicit deny ACE on {}", display_path.display()));
                }
            }
        }

        let trustee = TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: psid as *mut u16,
        };
        let mut explicit: EXPLICIT_ACCESS_W = std::mem::zeroed();
        explicit.grfAccessPermissions = merged_mask;
        explicit.grfAccessMode = DENY_ACCESS;
        explicit.grfInheritance = if container {
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
        } else {
            0
        };
        explicit.Trustee = trustee;
        let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
        let result = acl_api_result(
            display_path,
            "SetEntriesInAclW",
            SetEntriesInAclW(1, &explicit, dacl, &mut p_new_dacl),
        )
        .and_then(|()| {
            ensure!(
                dacl_has_propagating_deny_covering(p_new_dacl, psid, mask, container)?,
                "constructed DACL for {} still does not effectively deny target principal",
                display_path.display()
            );
            // Use `SE_KERNEL_OBJECT` so Windows calls `NtSetSecurityObject`
            // directly on `handle` without walking or propagating inheritable
            // ACEs to existing directory children. New files created in a
            // container still inherit the `OI | CI` ACE at creation time, while
            // existing children are only updated individually through verified
            // single-link handles.
            let code = SetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT as i32,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_new_dacl,
                std::ptr::null_mut(),
            );
            acl_api_result(display_path, "SetSecurityInfo", code)
        })
        .and_then(|()| {
            ensure!(
                handle_has_permanent_deny(handle, display_path, psid, mask, container)?,
                "post-write DACL verification failed for {}: target principal is not effectively denied",
                display_path.display()
            );
            Ok(true)
        });
        if !p_new_dacl.is_null() {
            LocalFree(p_new_dacl as HLOCAL);
        }
        result
    })();
    if !descriptor.is_null() {
        LocalFree(descriptor as HLOCAL);
    }
    result
}

/// Ensures an explicit effective deny ACE with `mask` for `psid` on `path`,
/// binding metadata inspection, verification, and DACL update to one handle
/// opened without following a reparse point on the final component.
///
/// An already-covered path is still accepted without `WRITE_DAC` by falling
/// back to a read-only handle when the write open fails.
///
/// # Safety
/// Caller must pass a valid SID pointer and an existing non-reparse path.
#[cfg(test)]
pub(crate) unsafe fn ensure_deny_mask_ace_with_inheritance(
    path: &Path,
    psid: *mut c_void,
    mask: u32,
) -> Result<bool> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let handle = match OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
        .share_mode(share)
        .custom_flags(flags)
        .open(path)
    {
        Ok(handle) => handle,
        Err(write_error) => {
            let read_handle = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
                .share_mode(share)
                .custom_flags(flags)
                .open(path)
                .with_context(|| format!("open deny ACL target {}", path.display()))?;
            let attrs = handle_file_attributes(read_handle.as_raw_handle() as HANDLE, path)?;
            ensure!(
                (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                "refusing to modify ACL on reparse point {}",
                path.display()
            );
            let container = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if handle_has_permanent_deny(
                read_handle.as_raw_handle() as HANDLE,
                path,
                psid,
                mask,
                container,
            )? {
                return Ok(false);
            }
            return Err(write_error)
                .with_context(|| format!("open deny ACL target for update {}", path.display()));
        }
    };
    let attrs = handle_file_attributes(handle.as_raw_handle() as HANDLE, path)?;
    ensure!(
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
        "refusing to modify ACL on reparse point {}",
        path.display()
    );
    let container = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    ensure_deny_mask_ace_on_handle(
        handle.as_raw_handle() as HANDLE,
        path,
        psid,
        mask,
        container,
    )
}

enum DenyAceScope {
    EffectiveForSid(*mut c_void),
    Any,
}

unsafe fn dacl_has_deny_mask(p_dacl: *mut ACL, scope: DenyAceScope, deny_mask: u32) -> bool {
    if p_dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return false;
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    for i in 0..info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i, &mut p_ace) == 0 {
            continue;
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_DENIED_ACE_TYPE {
            continue; // ACCESS_DENIED_ACE_TYPE
        }
        let ace = &*(p_ace as *const ACCESS_DENIED_ACE);
        if let DenyAceScope::EffectiveForSid(psid) = scope
            && ((hdr.AceFlags & INHERIT_ONLY_ACE) != 0
                || EqualSid(std::ptr::addr_of!(ace.SidStart) as *mut c_void, psid) == 0)
        {
            continue;
        }
        let mut denied_mask = ace.Mask;
        MapGenericMask(&mut denied_mask, &mapping);
        if ((ace.Mask | denied_mask) & deny_mask) != 0 {
            return true;
        }
    }
    false
}

// Grant DELETE on each inheriting descendant instead of FILE_DELETE_CHILD on
// its parent. A parent delete-child grant would bypass a direct deny-write ACE
// on protected children such as `.git` or an explicit read-only subpath.
const WRITE_ALLOW_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

unsafe fn dacl_allow_mask_needs_refresh(
    p_dacl: *mut ACL,
    psid: *mut c_void,
    allow_mask: u32,
    disallow_mask: u32,
) -> bool {
    !dacl_mask_allows(p_dacl, &[psid], allow_mask, /*require_all_bits*/ true)
        || dacl_mask_allows_with_scope(
            p_dacl,
            &[psid],
            disallow_mask,
            /*require_all_bits*/ false,
            AceScope::Explicit,
        )
}

/// Returns whether any provided SID needs its writable-root allow ACE refreshed.
pub fn path_write_aces_need_refresh(path: &Path, psids: &[*mut c_void]) -> Result<bool> {
    unsafe {
        let (p_dacl, p_sd) = fetch_dacl_handle(path)?;
        let needs_refresh = psids.iter().any(|psid| {
            dacl_allow_mask_needs_refresh(p_dacl, *psid, WRITE_ALLOW_MASK, FILE_DELETE_CHILD)
        });
        if !p_sd.is_null() {
            LocalFree(p_sd as HLOCAL);
        }
        Ok(needs_refresh)
    }
}

unsafe fn ensure_allow_mask_aces_with_inheritance_impl(
    path: &Path,
    sids: &[*mut c_void],
    allow_mask: u32,
    disallow_mask: u32,
    access_mode: ACCESS_MODE,
    inheritance: u32,
) -> Result<bool> {
    // Only directories need MAXIMUM_ALLOWED to suppress child ACL propagation.
    // On active EXE/DLL files, it can request access that causes sharing violations.
    let root_only_dir = inheritance == 0
        && path
            .metadata()
            .with_context(|| format!("inspect ACL target {}", path.display()))?
            .is_dir();
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let (write_handle, write_open_error) = if root_only_dir {
        (
            Some(
                OpenOptions::new()
                    .access_mode(MAXIMUM_ALLOWED)
                    .share_mode(share)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(path)
                    .context("open ACL target for root-only update (MAXIMUM_ALLOWED)")?,
            ),
            None,
        )
    } else {
        match OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .share_mode(share)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
        {
            Ok(handle) => (Some(handle), None),
            Err(err) => (None, Some(err)),
        }
    };
    // A root-only grant must preserve existing permissions and deny ACEs.
    let access_mode = if inheritance == 0 {
        GRANT_ACCESS
    } else {
        access_mode
    };

    let _acl_lock = match write_handle.as_ref() {
        Some(handle) => Some(ObjectAclLock::acquire(handle.as_raw_handle() as HANDLE, path)?),
        None => None,
    };

    let (p_dacl, p_sd) = match write_handle.as_ref() {
        Some(handle) => {
            let mut security_descriptor: *mut c_void = std::ptr::null_mut();
            let mut acl: *mut ACL = std::ptr::null_mut();
            let code = GetSecurityInfo(
                handle.as_raw_handle() as HANDLE,
                /*objecttype*/ 1,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut acl,
                std::ptr::null_mut(),
                &mut security_descriptor,
            );
            if code != ERROR_SUCCESS {
                if !security_descriptor.is_null() {
                    LocalFree(security_descriptor as HLOCAL);
                }
                let op = if root_only_dir {
                    "read ACL for root-only update"
                } else {
                    "GetSecurityInfo"
                };
                return Err(anyhow!("{op} on {}: {code}", path.display()));
            }
            (acl, security_descriptor)
        }
        None => fetch_dacl_handle(path)?,
    };
    let mut entries: Vec<EXPLICIT_ACCESS_W> = Vec::new();
    for sid in sids {
        // A new allow can outrank another trustee's inherited deny, including a
        // file-only deny on children. Without the complete token, preserve every deny.
        if access_mode == GRANT_ACCESS
            && dacl_has_deny_mask(
                p_dacl,
                DenyAceScope::Any,
                allow_mask
                    | GENERIC_READ_MASK
                    | GENERIC_WRITE_MASK
                    | GENERIC_EXECUTE_MASK
                    | GENERIC_ALL_MASK,
            )
        {
            continue;
        }
        if !dacl_allow_mask_needs_refresh(p_dacl, *sid, allow_mask, disallow_mask)
            || inheritance == 0 && p_dacl.is_null()
        {
            continue;
        }
        entries.push(EXPLICIT_ACCESS_W {
            grfAccessPermissions: allow_mask,
            grfAccessMode: access_mode,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: *sid as *mut u16,
            },
        });
    }
    let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
    // Collect errors before releasing either allocation so every update path
    // shares the same cleanup, including failure to open the write handle.
    let result = (|| -> Result<bool> {
        if entries.is_empty() {
            return Ok(false);
        }
        let handle = match write_handle {
            Some(handle) => handle,
            None => {
                let err = write_open_error
                    .unwrap_or_else(|| std::io::Error::other("missing ACL write handle"));
                return Err(err)
                    .context("open ACL target for update (READ_CONTROL | WRITE_DAC)");
            }
        };
        let code2 = SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            p_dacl,
            &mut p_new_dacl,
        );
        if code2 != ERROR_SUCCESS {
            return Err(anyhow!("SetEntriesInAclW failed: {code2}"));
        }
        let code3 = SetSecurityInfo(
            handle.as_raw_handle() as _,
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_new_dacl,
            std::ptr::null_mut(),
        );
        if code3 != ERROR_SUCCESS {
            return Err(anyhow!("SetSecurityInfo failed: {code3}"));
        }
        Ok(true)
    })();
    if !p_new_dacl.is_null() {
        LocalFree(p_new_dacl as HLOCAL);
    }
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}

/// Ensure all provided SIDs have an allow ACE with the requested mask on the path.
/// Returns true if any ACE was added.
/// Zero inheritance preserves existing ACEs without propagating changes to descendants.
///
/// # Safety
/// Caller must pass valid SID pointers and an existing path; free the returned security descriptor with `LocalFree`.
pub unsafe fn ensure_allow_mask_aces_with_inheritance(
    path: &Path,
    sids: &[*mut c_void],
    allow_mask: u32,
    inheritance: u32,
) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance_impl(
        path,
        sids,
        allow_mask,
        /*disallow_mask*/ 0,
        SET_ACCESS,
        inheritance,
    )
}

/// Ensure read/execute grants without replacing existing entries or overriding denies.
/// Returns true if any ACE was added.
///
/// # Safety
/// Caller must pass valid SID pointers and an existing path.
pub(crate) unsafe fn grant_read_execute_aces(
    path: &Path,
    sids: &[*mut c_void],
    inheritance: u32,
) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance_impl(
        path,
        sids,
        FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        /*disallow_mask*/ 0,
        GRANT_ACCESS,
        inheritance,
    )
}

/// Ensure all provided SIDs have an allow ACE with the requested mask on the path.
/// Returns true if any ACE was added.
///
/// # Safety
/// Caller must pass valid SID pointers and an existing path; free the returned security descriptor with `LocalFree`.
pub unsafe fn ensure_allow_mask_aces(
    path: &Path,
    sids: &[*mut c_void],
    allow_mask: u32,
) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance(
        path,
        sids,
        allow_mask,
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
    )
}

/// Ensure all provided SIDs have a write-capable allow ACE on the path.
/// Returns true if any ACE was added.
///
/// # Safety
/// Caller must pass valid SID pointers and an existing path; free the returned security descriptor with `LocalFree`.
pub unsafe fn ensure_allow_write_aces(path: &Path, sids: &[*mut c_void]) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance_impl(
        path,
        sids,
        WRITE_ALLOW_MASK,
        FILE_DELETE_CHILD,
        SET_ACCESS,
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
    )
}

/// Adds an allow ACE granting read/write/execute to the given SID on the target path.
///
/// # Safety
/// Caller must ensure `psid` points to a valid SID and `path` refers to an existing file or directory.
pub unsafe fn add_allow_ace(path: &Path, psid: *mut c_void) -> Result<bool> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let handle = match OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(handle) => handle,
        Err(write_error) => {
            let (p_dacl, p_sd) = fetch_dacl_handle(path)?;
            let already = dacl_has_write_allow_for_sid(p_dacl, psid);
            if !p_sd.is_null() {
                LocalFree(p_sd as HLOCAL);
            }
            if already {
                return Ok(false);
            }
            return Err(write_error)
                .with_context(|| format!("open ACL target for allow update {}", path.display()));
        }
    };
    let _acl_lock = ObjectAclLock::acquire(handle.as_raw_handle() as HANDLE, path)?;
    let (p_dacl, p_sd) = read_file_dacl(&handle, path)?;
    // Already has write? Skip costly DACL rewrite.
    if dacl_has_write_allow_for_sid(p_dacl, psid) {
        if !p_sd.is_null() {
            LocalFree(p_sd as HLOCAL);
        }
        return Ok(false);
    }
    let mut added = false;
    // Always ensure write is present: if an allow ACE exists without write, add one with write+RX.
    let trustee = TRUSTEE_W {
        pMultipleTrustee: std::ptr::null_mut(),
        MultipleTrusteeOperation: 0,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: psid as *mut u16,
    };
    let mut explicit: EXPLICIT_ACCESS_W = std::mem::zeroed();
    explicit.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE;
    explicit.grfAccessMode = 2; // SET_ACCESS
    explicit.grfInheritance = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    explicit.Trustee = trustee;
    let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
    let code2 = SetEntriesInAclW(1, &explicit, p_dacl, &mut p_new_dacl);
    if code2 == ERROR_SUCCESS {
        let code3 = SetSecurityInfo(
            handle.as_raw_handle() as _,
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_new_dacl,
            std::ptr::null_mut(),
        );
        if code3 == ERROR_SUCCESS {
            added = !dacl_has_write_allow_for_sid(p_dacl, psid);
        }
        if !p_new_dacl.is_null() {
            LocalFree(p_new_dacl as HLOCAL);
        }
    }
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    Ok(added)
}

/// Adds a deny ACE to prevent write/append/delete for the given SID on the target path.
///
/// # Safety
/// Caller must ensure `psid` points to a valid SID and `path` refers to an existing file or directory.
pub unsafe fn add_deny_write_ace(path: &Path, psid: *mut c_void) -> Result<bool> {
    add_deny_ace(path, psid, DenyAceKind::Write)
}

#[derive(Clone, Copy)]
enum DenyAceKind {
    Read,
    Write,
}

impl DenyAceKind {
    fn mask(self) -> u32 {
        match self {
            Self::Read => FILE_GENERIC_READ | GENERIC_READ_MASK,
            Self::Write => {
                FILE_GENERIC_WRITE
                    | FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
                    | GENERIC_WRITE_MASK
                    | DELETE
                    | FILE_DELETE_CHILD
            }
        }
    }

    unsafe fn already_present(self, p_dacl: *mut ACL, psid: *mut c_void) -> bool {
        match self {
            Self::Read => dacl_has_read_deny_for_sid(p_dacl, psid),
            Self::Write => dacl_has_write_deny_for_sid(p_dacl, psid),
        }
    }
}

unsafe fn deny_ace_already_present(
    handle: &std::fs::File,
    path: &Path,
    psid: *mut c_void,
    kind: DenyAceKind,
) -> Result<bool> {
    let (mut p_dacl, mut p_sd) = (std::ptr::null_mut(), std::ptr::null_mut());
    let code = GetSecurityInfo(
        handle.as_raw_handle() as _,
        1,
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    let result =
        acl_api_result(path, "GetSecurityInfo", code).map(|()| kind.already_present(p_dacl, psid));
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}

unsafe fn add_deny_ace(path: &Path, psid: *mut c_void, kind: DenyAceKind) -> Result<bool> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let handle = match OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(handle) => handle,
        Err(write_error) => {
            let read_handle = OpenOptions::new()
                .access_mode(READ_CONTROL)
                .share_mode(share)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .with_context(|| format!("open deny ACL target {}", path.display()))?;
            if matches!(kind, DenyAceKind::Read) {
                ensure_handle_is_not_filesystem_root(&read_handle, path)?;
            }
            if deny_ace_already_present(&read_handle, path, psid, kind)? {
                return Ok(false);
            }
            return Err(write_error)
                .context("open deny ACL target for update (READ_CONTROL | WRITE_DAC)");
        }
    };
    if matches!(kind, DenyAceKind::Read) {
        ensure_handle_is_not_filesystem_root(&handle, path)?;
    }
    let _acl_lock = ObjectAclLock::acquire(handle.as_raw_handle() as HANDLE, path)?;
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let code = GetSecurityInfo(
        handle.as_raw_handle() as _,
        1,
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    if code != ERROR_SUCCESS {
        if !p_sd.is_null() {
            LocalFree(p_sd as HLOCAL);
        }
        return Err(anyhow!(
            "GetSecurityInfo failed for {}: {code}",
            path.display()
        ));
    }
    let result = if kind.already_present(p_dacl, psid) {
        Ok(false)
    } else {
        let trustee = TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: psid as *mut u16,
        };
        let mut explicit: EXPLICIT_ACCESS_W = std::mem::zeroed();
        explicit.grfAccessPermissions = kind.mask();
        explicit.grfAccessMode = DENY_ACCESS;
        explicit.grfInheritance = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
        explicit.Trustee = trustee;
        let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
        let code2 = SetEntriesInAclW(1, &explicit, p_dacl, &mut p_new_dacl);
        let result = if let Err(err) = acl_api_result(path, "SetEntriesInAclW", code2) {
            Err(err)
        } else {
            let code3 = SetSecurityInfo(
                handle.as_raw_handle() as _,
                1,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_new_dacl,
                std::ptr::null_mut(),
            );
            acl_api_result(path, "SetSecurityInfo", code3).map(|()| true)
        };
        if !p_new_dacl.is_null() {
            LocalFree(p_new_dacl as HLOCAL);
        }
        result
    };
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}

fn ensure_handle_is_not_filesystem_root(handle: &std::fs::File, path: &Path) -> Result<()> {
    let mut buffer = [0_u16; 2];
    let length = unsafe {
        GetFinalPathNameByHandleW(
            handle.as_raw_handle() as _,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            VOLUME_NAME_NONE,
        )
    };
    if length == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("resolve deny-read ACL target {}", path.display()));
    }
    ensure!(
        length != 1 || buffer[0] != b'\\' as u16,
        "refusing to apply a deny-read ACE to filesystem root {}",
        path.display()
    );
    Ok(())
}

/// Adds a deny ACE to prevent reads for the given SID on the target path.
///
/// `SetEntriesInAclW` places newly-created deny ACEs before allow ACEs, which
/// keeps the resulting DACL in the order Windows expects for denies to win.
/// The ACE is inheritable so a deny applied to a materialized directory also
/// covers files and directories later created underneath it.
///
/// # Safety
/// Caller must ensure `psid` points to a valid SID and `path` refers to an existing file or directory.
pub unsafe fn add_deny_read_ace(path: &Path, psid: *mut c_void) -> Result<bool> {
    add_deny_ace(path, psid, DenyAceKind::Read)
}

#[cfg(test)]
#[path = "acl_tests.rs"]
mod tests;

/// Removes explicit allow ACEs for one SID and propagates the updated inherited ACL.
///
/// # Safety
/// Caller must pass a valid SID pointer and have authority to edit the target DACL.
pub unsafe fn revoke_ace(path: &Path, psid: *mut c_void) -> Result<()> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let (write_handle, write_open_error) = match OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(handle) => (Some(handle), None),
        Err(err) => (None, Some(err)),
    };
    let _acl_lock = match write_handle.as_ref() {
        Some(handle) => Some(ObjectAclLock::acquire(handle.as_raw_handle() as HANDLE, path)?),
        None => None,
    };
    let (p_dacl, p_sd) = match write_handle.as_ref() {
        Some(handle) => read_file_dacl(handle, path)?,
        None => fetch_dacl_handle(path)?,
    };
    if p_dacl.is_null() {
        // A null DACL has no ACE to revoke; replacing it with an empty ACL would deny access.
        if !p_sd.is_null() {
            LocalFree(p_sd as HLOCAL);
        }
        return Ok(());
    }
    let trustee = TRUSTEE_W {
        pMultipleTrustee: std::ptr::null_mut(),
        MultipleTrusteeOperation: 0,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: psid as *mut u16,
    };
    let mut explicit: EXPLICIT_ACCESS_W = std::mem::zeroed();
    explicit.grfAccessPermissions = 0;
    explicit.grfAccessMode = 4; // REVOKE_ACCESS
    explicit.grfInheritance = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    explicit.Trustee = trustee;
    let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
    let result = acl_api_result(
        path,
        "SetEntriesInAclW",
        SetEntriesInAclW(1, &explicit, p_dacl, &mut p_new_dacl),
    )
    .and_then(|()| {
        // REVOKE_ACCESS only removes ACEs. An unchanged ACL must not propagate inheritance.
        if (*p_new_dacl).AceCount == (*p_dacl).AceCount {
            return Ok(());
        }
        let handle = match write_handle {
            Some(handle) => handle,
            None => {
                let err = write_open_error
                    .unwrap_or_else(|| std::io::Error::other("missing ACL write handle"));
                return Err(err)
                    .with_context(|| format!("open ACL target for revoke {}", path.display()));
            }
        };
        let code = SetSecurityInfo(
            handle.as_raw_handle() as _,
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_new_dacl,
            std::ptr::null_mut(),
        );
        acl_api_result(path, "SetSecurityInfo", code)
    });
    if !p_new_dacl.is_null() {
        LocalFree(p_new_dacl as HLOCAL);
    }
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}

/// Removes the explicit read-deny ACEs added for this SID by `add_deny_read_ace`.
/// Keeps inherited ACEs, grants and denies for other masks or SIDs.
///
/// A target that is confirmed gone carries no ACE to remove, so opening it and
/// getting exactly `ERROR_FILE_NOT_FOUND` or `ERROR_PATH_NOT_FOUND` reports
/// success. No other failure is treated that way: a target that exists but
/// cannot be opened or updated may still hold its deny ACE, so those errors are
/// returned with the path instead of letting the caller forget the entry.
///
/// # Safety
/// Caller must pass a valid SID pointer and own the read-deny entries at `path`.
pub(crate) unsafe fn revoke_read_deny_aces(path: &Path, psid: *mut c_void) -> Result<()> {
    let handle = match OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(handle) => handle,
        // Match the raw codes only. `ErrorKind::NotFound` also covers a missing
        // drive and unreachable network locations, none of which proves the
        // deny ACE is gone.
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(code)
                    if code == ERROR_FILE_NOT_FOUND as i32
                        || code == ERROR_PATH_NOT_FOUND as i32
            ) =>
        {
            return Ok(());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("open stale read-deny ACL target {}", path.display()));
        }
    };
    ensure_handle_is_not_filesystem_root(&handle, path)?;
    let _acl_lock = ObjectAclLock::acquire(handle.as_raw_handle() as HANDLE, path)?;
    let (dacl, descriptor) = read_file_dacl(&handle, path)?;
    let result = (|| -> Result<()> {
        if dacl.is_null() {
            return Ok(());
        }
        let original_count = (*dacl).AceCount;
        // Walk backwards so removing one ACE preserves the remaining indices and order.
        for index in (0..u32::from(original_count)).rev() {
            let mut entry = std::ptr::null_mut();
            if GetAce(dacl, index, &mut entry) == 0 {
                return Err(std::io::Error::last_os_error()).context("read stale deny ACL entry");
            }
            let header = &*entry.cast::<ACE_HEADER>();
            if header.AceType != ACCESS_DENIED_ACE_TYPE || header.AceFlags & INHERITED_ACE != 0 {
                continue;
            }
            let ace = &*entry.cast::<ACCESS_DENIED_ACE>();
            // Windows can store the generic read bit or its mapped file-read mask.
            if (ace.Mask == DenyAceKind::Read.mask() || ace.Mask == FILE_GENERIC_READ)
                && EqualSid(std::ptr::addr_of!(ace.SidStart) as *mut c_void, psid) != 0
                && DeleteAce(dacl, index) == 0
            {
                return Err(std::io::Error::last_os_error()).context("remove stale read-deny ACE");
            }
        }
        if (*dacl).AceCount != original_count {
            let code = SetSecurityInfo(
                handle.as_raw_handle() as _,
                1,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            acl_api_result(path, "SetSecurityInfo", code)?;
        }
        Ok(())
    })();
    if !descriptor.is_null() {
        LocalFree(descriptor as HLOCAL);
    }
    result
}

/// Grants RX to the null device for the given SID to support stdout/stderr redirection.
///
/// # Safety
/// Caller must ensure `psid` is a valid SID pointer.
pub unsafe fn allow_null_device(psid: *mut c_void) {
    let desired = 0x00020000 | 0x00040000; // READ_CONTROL | WRITE_DAC
    let h = CreateFileW(
        to_wide(r"\\\\.\\NUL").as_ptr(),
        desired,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        std::ptr::null_mut(),
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        std::ptr::null_mut(),
    );
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return;
    }
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let code = GetSecurityInfo(
        h,
        SE_KERNEL_OBJECT as i32,
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    if code == ERROR_SUCCESS {
        let trustee = TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: psid as *mut u16,
        };
        let mut explicit: EXPLICIT_ACCESS_W = std::mem::zeroed();
        explicit.grfAccessPermissions =
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE;
        explicit.grfAccessMode = 2; // SET_ACCESS
        explicit.grfInheritance = 0;
        explicit.Trustee = trustee;
        let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
        let code2 = SetEntriesInAclW(1, &explicit, p_dacl, &mut p_new_dacl);
        if code2 == ERROR_SUCCESS {
            let _ = SetSecurityInfo(
                h,
                SE_KERNEL_OBJECT as i32,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_new_dacl,
                std::ptr::null_mut(),
            );
            if !p_new_dacl.is_null() {
                LocalFree(p_new_dacl as HLOCAL);
            }
        }
    }
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    CloseHandle(h);
}
const CONTAINER_INHERIT_ACE: u32 = 0x2;
const OBJECT_INHERIT_ACE: u32 = 0x1;
