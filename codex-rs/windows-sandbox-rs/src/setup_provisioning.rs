//! Privileged sandbox setup shared by the setup helper and the service's ProvisionOnly path.
//! Full and read-ACL setup remain helper entrypoints; only they may launch a read-ACL child.
//! Command-line account provisioning cannot enter the service's admitted Core path.

mod firewall;
mod service;
pub use service::provision_sandbox_in_process;
mod read_acl_mutex;

use crate::DirectoryOpenDisposition;
use crate::SETUP_VERSION;
use crate::SetupErrorCode;
use crate::SetupErrorReport;
use crate::SetupFailure;
use crate::SetupRuntime;
use crate::acquire_sandbox_setup_lock;
use crate::add_deny_write_ace;
use crate::convert_string_sid_to_sid;
use crate::deny_read_state::sync_persistent_authorized_read_grants;
use crate::ensure_allow_mask_aces_with_inheritance;
use crate::ensure_allow_write_aces;
use crate::extract_setup_failure;
use crate::hide_newly_created_users;
use crate::install_wfp_filters_with_tcp_loopback;
use crate::local_user_flags;
use crate::log_note;
use crate::log_writer;
use crate::open_directory_no_reparse;
use crate::path_mask_allows;
use crate::path_write_aces_need_refresh;
use crate::resolve_sid;
use crate::sandbox_bin_dir;
use crate::sandbox_dir;
use crate::sandbox_secrets_dir;
use crate::set_local_user_flags;
use crate::setup_acl_error::WriteAclOperation;
use crate::setup_acl_error::record_acl_failure;
use crate::setup_error_path;
use crate::setup_log_writer;
use crate::string_from_sid_bytes;
use crate::sync_persistent_deny_read_acls;
use crate::to_wide;
use crate::workspace_write_cap_sid_for_root;
use crate::workspace_write_root_overlaps_path;
use crate::write_file_atomically;
use crate::write_setup_error_report;
use anyhow::Context;
use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use codex_otel::StatsigMetricsSettings;
use serde::Deserialize;
use serde::Serialize;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::OwnedHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::sync::mpsc;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::NetworkManagement::NetManagement::UF_ACCOUNTDISABLE;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::ACE_HEADER;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::Authorization::EXPLICIT_ACCESS_W;
use windows_sys::Win32::Security::Authorization::GRANT_ACCESS;
use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT;
use windows_sys::Win32::Security::Authorization::SetEntriesInAclW;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
use windows_sys::Win32::Security::Authorization::TRUSTEE_IS_SID;
use windows_sys::Win32::Security::Authorization::TRUSTEE_W;
use windows_sys::Win32::Security::CONTAINER_INHERIT_ACE;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::DeleteAce;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::OBJECT_INHERIT_ACE;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_EXECUTE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_TRAVERSE;
use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::System::Threading::INFINITE;

const DENY_ACCESS: i32 = 3;
#[cfg(test)]
const WRITE_ROOT_ALLOW_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

mod sandbox_users;
mod setup_runtime_bin;
use read_acl_mutex::acquire_read_acl_mutex;
use read_acl_mutex::read_acl_mutex_exists;
use sandbox_users::ProvisionedGroups;
use sandbox_users::commit_setup_marker;
use sandbox_users::ensure_sandbox_groups;
use sandbox_users::prepare_setup_marker;
use sandbox_users::provision_sandbox_users;
use sandbox_users::resolve_sandbox_users_group_sid;
use sandbox_users::sid_bytes_to_psid;

// Legacy omits runtime; readers default its absence to Legacy.
#[derive(Debug, Clone, Deserialize, Serialize)]
struct Payload {
    version: u32,
    offline_username: String,
    online_username: String,
    codex_home: PathBuf,
    command_cwd: PathBuf,
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
    #[serde(default)]
    deny_read_paths: Vec<PathBuf>,
    #[serde(default)]
    deny_write_paths: Vec<PathBuf>,
    /// Approved-read roots for this command, honored only at setup protocol 7.
    /// An empty list (including its absence in legacy payloads) means an
    /// ordinary execution keyed to the sandbox group.
    #[serde(default)]
    authorized_read_paths: Vec<PathBuf>,
    proxy_ports: Vec<u16>,
    #[serde(default)]
    allow_local_binding: bool,
    #[serde(default)]
    allow_tcp_loopback: bool,
    #[serde(default)]
    otel: Option<StatsigMetricsSettings>,
    real_user: String,
    #[serde(default)]
    user_profile: Option<PathBuf>,
    #[serde(default)]
    mode: SetupMode,
    #[serde(default, skip_serializing_if = "SetupRuntime::is_legacy")]
    runtime: SetupRuntime,
    #[serde(default)]
    refresh_only: bool,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
enum SetupMode {
    #[default]
    Full,
    InteractiveProvision,
    ProvisionOnly,
    ReadAclsOnly,
}

impl SetupMode {
    fn provisions_accounts(self, refresh_only: bool) -> bool {
        match self {
            Self::ProvisionOnly | Self::InteractiveProvision => true,
            Self::Full => !refresh_only,
            Self::ReadAclsOnly => false,
        }
    }
}

#[derive(Clone, Copy)]
enum DaclInheritance {
    Inherited,
    Protected,
}

fn log_line(log: &mut dyn Write, msg: &str) -> Result<()> {
    let ts = chrono::Utc::now().to_rfc3339();
    writeln!(log, "[{ts}] {msg}").map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperLogFailed,
            format!("failed to write setup log line: {err}"),
        ))
    })?;
    Ok(())
}

fn workspace_write_cap_sids_for_path(
    codex_home: &Path,
    command_cwd: &Path,
    write_roots: &[PathBuf],
    path: &Path,
) -> Result<Vec<String>> {
    let mut sid_strs = Vec::new();
    for root in write_roots {
        if workspace_write_root_overlaps_path(root, path) {
            sid_strs.push(workspace_write_cap_sid_for_root(
                codex_home,
                command_cwd,
                root,
            )?);
        }
    }
    if sid_strs.is_empty() {
        if write_roots.is_empty() {
            sid_strs.push(workspace_write_cap_sid_for_root(
                codex_home,
                command_cwd,
                command_cwd,
            )?);
        } else {
            for root in write_roots {
                sid_strs.push(workspace_write_cap_sid_for_root(
                    codex_home,
                    command_cwd,
                    root,
                )?);
            }
        }
    }
    Ok(sid_strs)
}

fn spawn_read_acl_helper(payload: &Payload, _log: &mut dyn Write) -> Result<()> {
    let mut read_payload = payload.clone();
    read_payload.mode = SetupMode::ReadAclsOnly;
    read_payload.refresh_only = true;
    let payload_json = serde_json::to_vec(&read_payload)?;
    let payload_b64 = BASE64.encode(payload_json);
    let exe = std::env::current_exe().context("locate setup helper")?;
    let mut command = Command::new(&exe);
    crate::launch_environment::configure_command(&mut command, &payload_b64)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .spawn()
        .context("spawn read ACL helper")?;
    Ok(())
}

struct ReadAclSubjects<'a> {
    sandbox_group_psid: *mut c_void,
    rx_psids: &'a [*mut c_void],
}

/// Owns the PSIDs of the built-in principals whose allow ACEs carry the
/// ordinary read face (`Users`, `Authenticated Users`, `Everyone`).
///
/// The background read-ACL helper and the approved-read baseline must agree on
/// exactly which principals already satisfy a read root, so both resolve the
/// same three SIDs through this owner. The PSIDs are released on drop.
struct BuiltinReadPrincipals {
    psids: Vec<*mut c_void>,
}

impl BuiltinReadPrincipals {
    fn resolve() -> Result<Self> {
        let mut psids = Vec::with_capacity(3);
        for name in ["Users", "Authenticated Users", "Everyone"] {
            let resolved = resolve_sid(name)
                .map_err(|err| anyhow::anyhow!("resolve built-in principal {name} failed: {err}"))
                .and_then(|sid| sid_bytes_to_psid(&sid));
            match resolved {
                Ok(psid) => psids.push(psid),
                Err(err) => {
                    for psid in psids {
                        unsafe {
                            LocalFree(psid as HLOCAL);
                        }
                    }
                    return Err(err);
                }
            }
        }
        Ok(Self { psids })
    }

    fn psids(&self) -> &[*mut c_void] {
        &self.psids
    }
}

impl Drop for BuiltinReadPrincipals {
    fn drop(&mut self) {
        for psid in self.psids.drain(..) {
            if !psid.is_null() {
                unsafe {
                    LocalFree(psid as HLOCAL);
                }
            }
        }
    }
}

fn apply_read_acls(
    read_roots: &[PathBuf],
    subjects: &ReadAclSubjects<'_>,
    log: &mut dyn Write,
    refresh_errors: &mut Vec<String>,
    access_mask: u32,
    access_label: &str,
    inheritance: u32,
) -> Result<()> {
    for root in read_roots {
        if !root.exists() {
            log_line(
                log,
                &format!("{access_label} root {} missing; skipping", root.display()),
            )?;
            continue;
        }
        let builtin_has = read_mask_allows_or_log(
            root,
            subjects.rx_psids,
            /*label*/ None,
            access_mask,
            access_label,
            refresh_errors,
            log,
        )?;
        if builtin_has {
            continue;
        }
        let sandbox_has = read_mask_allows_or_log(
            root,
            &[subjects.sandbox_group_psid],
            Some("sandbox_group"),
            access_mask,
            access_label,
            refresh_errors,
            log,
        )?;
        if sandbox_has {
            continue;
        }
        log_line(
            log,
            &format!(
                "granting {access_label} ACE to {} for sandbox users",
                root.display()
            ),
        )?;
        let result = unsafe {
            ensure_allow_mask_aces_with_inheritance(
                root,
                &[subjects.sandbox_group_psid],
                access_mask,
                inheritance,
            )
        };
        if let Err(err) = result {
            refresh_errors.push(format!(
                "grant {access_label} ACE failed on {} for sandbox_group: {err}",
                root.display()
            ));
            log_line(
                log,
                &format!(
                    "grant {access_label} ACE failed on {} for sandbox_group: {err}",
                    root.display()
                ),
            )?;
        }
    }
    Ok(())
}

fn read_mask_allows_or_log(
    root: &Path,
    psids: &[*mut c_void],
    label: Option<&str>,
    read_mask: u32,
    access_label: &str,
    refresh_errors: &mut Vec<String>,
    log: &mut dyn Write,
) -> Result<bool> {
    match path_mask_allows(root, psids, read_mask, /*require_all_bits*/ true) {
        Ok(has) => Ok(has),
        Err(e) => {
            let label_suffix = label
                .map(|value| format!(" for {value}"))
                .unwrap_or_default();
            refresh_errors.push(format!(
                "{access_label} mask check failed on {}{}: {}",
                root.display(),
                label_suffix,
                e
            ));
            log_line(
                log,
                &format!(
                    "{access_label} mask check failed on {}{}: {}; continuing",
                    root.display(),
                    label_suffix,
                    e
                ),
            )?;
            Ok(false)
        }
    }
}

/// Verified, handle-pinned `.sandbox-secrets` directory returned after locking
/// and validating its permanent deny ACLs.
///
/// Holding this handle without `FILE_SHARE_DELETE` prevents replacing or
/// renaming `.sandbox-secrets` between locking and publishing credentials, and
/// lets `write_secrets` publish `sandbox_users.json` directly through the
/// pinned handle without ever reopening the directory or file by path.
pub(super) struct LockedSecretsDir(OwnedHandle);

impl LockedSecretsDir {
    pub(super) fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

fn is_confirmed_not_found(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io_err| {
            matches!(
                io_err.raw_os_error(),
                Some(code)
                    if code == ERROR_FILE_NOT_FOUND as i32
                        || code == ERROR_PATH_NOT_FOUND as i32
            )
        })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedHandleKind {
    Directory,
    RegularSingleLinkFile,
}

fn verify_non_reparse_handle(
    handle: HANDLE,
    display_path: &Path,
    expected: ExpectedHandleKind,
) -> Result<()> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("inspect handle {}", display_path.display()));
    }
    anyhow::ensure!(
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
        "refusing to modify ACL on reparse point {}",
        display_path.display()
    );
    let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    match expected {
        ExpectedHandleKind::Directory => {
            anyhow::ensure!(
                is_dir,
                "expected directory at {}",
                display_path.display()
            );
        }
        ExpectedHandleKind::RegularSingleLinkFile => {
            anyhow::ensure!(
                !is_dir,
                "refusing to modify ACL on unexpected subdirectory inside secrets directory {}",
                display_path.display()
            );
            anyhow::ensure!(
                info.nNumberOfLinks == 1,
                "refusing to modify ACL on file with multiple hard links (links={}) {}",
                info.nNumberOfLinks,
                display_path.display()
            );
        }
    }
    Ok(())
}

/// Validates every direct child of an already-opened secrets directory handle.
///
/// `.sandbox-secrets` uses a flat file layout (`sandbox_users.json`,
/// `protected_paths.json`, and short-lived atomic-write temp files). Rejecting
/// reparse points, subdirectories, and multi-link files BEFORE any directory
/// ACL write guarantees that Windows `SetSecurityInfo` automatic inheritance
/// cannot propagate into uninspected nested descendants or alter an outside
/// file through a hard link.
fn validate_secrets_children_on_handle(
    dir_handle: BorrowedHandle<'_>,
    secrets_dir: &Path,
) -> Result<()> {
    let children = crate::no_reparse_dir::enumerate_directory_children_by_handle(dir_handle)?;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    for (child_name, child_attrs) in children {
        let child_display = secrets_dir.join(&child_name);
        anyhow::ensure!(
            (child_attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            "refusing to modify ACL on reparse point {}",
            child_display.display()
        );
        anyhow::ensure!(
            (child_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0,
            "refusing to modify ACL on unexpected subdirectory inside secrets directory {}",
            child_display.display()
        );
        let child_handle = crate::no_reparse_dir::open_child_no_reparse(
            dir_handle,
            &child_name,
            FILE_READ_ATTRIBUTES,
            share,
        )?;
        verify_non_reparse_handle(
            child_handle.as_raw_handle() as HANDLE,
            &child_display,
            ExpectedHandleKind::RegularSingleLinkFile,
        )?;
    }
    Ok(())
}

/// Opens a secrets directory handle for handle-bound ACL inspection/mutation
/// and handle-bound child enumeration.
///
/// `ProvisionOnly` uses `open_directory_no_reparse_sync`, which rejects reparse
/// points on every path component. Interactive/refresh modes open with
/// `FILE_FLAG_OPEN_REPARSE_POINT` and reject a reparse point on the secrets
/// directory itself while still binding enumeration and ACL updates to one
/// verified handle.
fn open_secrets_dir_handle(
    dir: &Path,
    setup_mode: SetupMode,
    desired_access: u32,
    share: u32,
    allow_create: bool,
) -> Result<OwnedHandle> {
    let handle = match setup_mode {
        SetupMode::ProvisionOnly => crate::no_reparse_dir::open_directory_no_reparse_sync(
            dir,
            desired_access,
            share,
            if allow_create {
                DirectoryOpenDisposition::OpenOrCreate
            } else {
                DirectoryOpenDisposition::OpenExisting
            },
        )?,
        SetupMode::Full | SetupMode::InteractiveProvision | SetupMode::ReadAclsOnly => {
            if allow_create {
                std::fs::create_dir_all(dir)?;
            }
            let file = OpenOptions::new()
                .access_mode(desired_access | SYNCHRONIZE)
                .share_mode(share)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(dir)
                .with_context(|| format!("open secrets directory {}", dir.display()))?;
            OwnedHandle::from(file)
        }
    };
    verify_non_reparse_handle(
        handle.as_raw_handle() as HANDLE,
        dir,
        ExpectedHandleKind::Directory,
    )?;
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
fn apply_rebuilt_sandbox_dacl(
    dir: &Path,
    handle: Option<BorrowedHandle<'_>>,
    real_user: &str,
    sandbox_group_sid: &[u8],
    sandbox_group_access_mode: i32,
    sandbox_group_mask: u32,
    real_user_mask: u32,
    extra_entries: &[(&[u8], i32, u32)],
    dacl_inheritance: DaclInheritance,
    propagate_to_children: bool,
) -> Result<()> {
    let system_sid = resolve_sid("SYSTEM")?;
    let admins_sid = resolve_sid("Administrators")?;
    let real_sid = resolve_sid(real_user)?;
    let mut entries: Vec<(Vec<u8>, u32, i32)> = vec![
        (
            sandbox_group_sid.to_vec(),
            sandbox_group_mask,
            sandbox_group_access_mode,
        ),
        (
            system_sid,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
            GRANT_ACCESS,
        ),
        (
            admins_sid,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
            GRANT_ACCESS,
        ),
        (real_sid, real_user_mask, GRANT_ACCESS),
    ];
    for (sid_bytes, access_mode, mask) in extra_entries {
        entries.push((sid_bytes.to_vec(), *mask, *access_mode));
    }
    unsafe {
        let _acl_lock = match handle {
            Some(directory) => Some(crate::object_acl_lock::ObjectAclLock::acquire(
                directory.as_raw_handle() as HANDLE,
                dir,
            )?),
            None => None,
        };
        let mut eas: Vec<EXPLICIT_ACCESS_W> = Vec::new();
        let mut sids: Vec<*mut c_void> = Vec::new();
        let mut inherited_sd: *mut c_void = std::ptr::null_mut();
        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        let result = (|| -> Result<()> {
            for (sid_bytes, mask, access_mode) in entries.iter().map(|(s, m, a)| (s, *m, *a)) {
                let sid_str = string_from_sid_bytes(sid_bytes).map_err(anyhow::Error::msg)?;
                let sid_w = to_wide(OsStr::new(&sid_str));
                let mut psid: *mut c_void = std::ptr::null_mut();
                if ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) == 0 {
                    return Err(anyhow::anyhow!(
                        "ConvertStringSidToSidW failed: {}",
                        GetLastError()
                    ));
                }
                sids.push(psid);
                eas.push(EXPLICIT_ACCESS_W {
                    grfAccessPermissions: mask,
                    grfAccessMode: access_mode,
                    grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                    Trustee: TRUSTEE_W {
                        pMultipleTrustee: std::ptr::null_mut(),
                        MultipleTrusteeOperation: 0,
                        TrusteeForm: TRUSTEE_IS_SID,
                        TrusteeType: TRUSTEE_IS_SID,
                        ptstrName: psid as *mut u16,
                    },
                });
            }
            // When updating via `SE_KERNEL_OBJECT` (no automatic propagation)
            // with `DaclInheritance::Inherited`, Windows does not re-merge
            // parent-inherited ACEs automatically. Preserve the directory's
            // existing `INHERITED_ACE` entries as the base ACL (after stripping
            // all old explicit entries) so `SetEntriesInAclW` places the
            // rebuilt explicit DENYs and ALLOWs ahead of inherited entries.
            let mut base_dacl: *mut ACL = std::ptr::null_mut();
            if !propagate_to_children && matches!(dacl_inheritance, DaclInheritance::Inherited) {
                let directory = handle.ok_or_else(|| {
                    anyhow::anyhow!(
                        "non-propagating DACL rebuild requires a verified directory handle"
                    )
                })?;
                let mut existing_dacl: *mut ACL = std::ptr::null_mut();
                let get_res = GetSecurityInfo(
                    directory.as_raw_handle() as _,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut existing_dacl,
                    std::ptr::null_mut(),
                    &mut inherited_sd,
                );
                if get_res != 0 {
                    return Err(anyhow::anyhow!(
                        "GetSecurityInfo sandbox dir failed: {get_res}"
                    ));
                }
                if !existing_dacl.is_null() {
                    const INHERITED_ACE_FLAG: u8 = 0x10;
                    let count = (*existing_dacl).AceCount;
                    for index in (0..u32::from(count)).rev() {
                        let mut p_ace: *mut c_void = std::ptr::null_mut();
                        if GetAce(existing_dacl as *const ACL, index, &mut p_ace) == 0 {
                            return Err(anyhow::anyhow!(
                                "GetAce sandbox dir failed: {}",
                                GetLastError()
                            ));
                        }
                        let hdr = &*(p_ace as *const ACE_HEADER);
                        if (hdr.AceFlags & INHERITED_ACE_FLAG) == 0
                            && DeleteAce(existing_dacl, index) == 0
                        {
                            return Err(anyhow::anyhow!(
                                "DeleteAce sandbox dir failed: {}",
                                GetLastError()
                            ));
                        }
                    }
                    base_dacl = existing_dacl;
                }
            }
            let set = SetEntriesInAclW(
                eas.len() as u32,
                eas.as_ptr(),
                base_dacl,
                &mut new_dacl,
            );
            if set != 0 {
                return Err(anyhow::anyhow!(
                    "SetEntriesInAclW sandbox dir failed: {set}",
                ));
            }
            let security_information = match dacl_inheritance {
                DaclInheritance::Inherited => DACL_SECURITY_INFORMATION,
                DaclInheritance::Protected => {
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
                }
            };
            let (res, api) = match handle {
                Some(directory) => {
                    // When `propagate_to_children` is false (`.sandbox-secrets`),
                    // `SE_KERNEL_OBJECT` writes the DACL directly via
                    // `NtSetSecurityObject` without walking existing children,
                    // preventing automatic inheritance from reaching any
                    // concurrently added hard link or subdirectory; new files
                    // still inherit the `OI | CI` ACEs at creation time and
                    // existing files are repaired individually on verified
                    // single-link handles.
                    let object_type = if propagate_to_children {
                        SE_FILE_OBJECT
                    } else {
                        SE_KERNEL_OBJECT
                    };
                    (
                        SetSecurityInfo(
                            directory.as_raw_handle() as _,
                            object_type,
                            security_information,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            new_dacl,
                            std::ptr::null_mut(),
                        ),
                        "SetSecurityInfo",
                    )
                }
                None => {
                    anyhow::ensure!(
                        propagate_to_children,
                        "non-propagating DACL rebuild requires a verified directory handle"
                    );
                    let path_w = to_wide(dir.as_os_str());
                    (
                        SetNamedSecurityInfoW(
                            path_w.as_ptr() as *mut u16,
                            SE_FILE_OBJECT,
                            security_information,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            new_dacl,
                            std::ptr::null_mut(),
                        ),
                        "SetNamedSecurityInfoW",
                    )
                }
            };
            if res != 0 {
                return Err(anyhow::anyhow!("{api} sandbox dir failed: {res}"));
            }
            Ok(())
        })();
        if !new_dacl.is_null() {
            LocalFree(new_dacl as HLOCAL);
        }
        if !inherited_sd.is_null() {
            LocalFree(inherited_sd as HLOCAL);
        }
        for sid in sids {
            if !sid.is_null() {
                LocalFree(sid as HLOCAL);
            }
        }
        result
    }
}

#[allow(clippy::too_many_arguments)]
fn lock_sandbox_dir(
    dir: &Path,
    real_user: &str,
    sandbox_group_sid: &[u8],
    sandbox_group_access_mode: i32,
    sandbox_group_mask: u32,
    real_user_mask: u32,
    dacl_inheritance: DaclInheritance,
    setup_mode: SetupMode,
) -> Result<()> {
    // ProvisionOnly accepts another user's CODEX_HOME; keep its ACL mutation
    // bound to a no-reparse handle without changing interactive setup behavior.
    let directory = match setup_mode {
        SetupMode::Full | SetupMode::InteractiveProvision | SetupMode::ReadAclsOnly => {
            std::fs::create_dir_all(dir)?;
            None
        }
        SetupMode::ProvisionOnly => Some(open_directory_no_reparse(
            dir,
            // SetSecurityInfo can reject a WRITE_DAC-only directory handle.
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            DirectoryOpenDisposition::OpenOrCreate,
        )?),
    };
    apply_rebuilt_sandbox_dacl(
        dir,
        directory.as_ref().map(AsHandle::as_handle),
        real_user,
        sandbox_group_sid,
        sandbox_group_access_mode,
        sandbox_group_mask,
        real_user_mask,
        &[],
        dacl_inheritance,
        /*propagate_to_children*/ true,
    )
}

pub fn main() -> Result<()> {
    let mut setup_mode = None;
    let ret = real_main(&mut setup_mode);
    if let Err(e) = &ret {
        // Best-effort: log unexpected top-level errors.
        if let Ok(codex_home) = std::env::var("CODEX_HOME") {
            let sbx_dir = sandbox_dir(Path::new(&codex_home));
            let _ = std::fs::create_dir_all(&sbx_dir);
            // An unparsed payload must not enable writes to an existing log.
            let mode = setup_mode.unwrap_or(SetupMode::ProvisionOnly);
            if let Ok(mut f) = open_setup_log(&sbx_dir, mode) {
                let _ = writeln!(
                    f,
                    "[{}] top-level error: {}",
                    chrono::Utc::now().to_rfc3339(),
                    e
                );
            }
        }
    }
    ret
}

fn open_setup_log(sbx_dir: &Path, mode: SetupMode) -> Result<Box<dyn Write>> {
    match mode {
        SetupMode::ProvisionOnly => Ok(Box::new(setup_log_writer(sbx_dir)?)),
        SetupMode::Full | SetupMode::InteractiveProvision | SetupMode::ReadAclsOnly => {
            log_writer(sbx_dir)
                .map(|log| Box::new(log) as Box<dyn Write>)
                .context("open daily sandbox log")
        }
    }
}

fn real_main(setup_mode: &mut Option<SetupMode>) -> Result<()> {
    let mut args = std::env::args().collect::<Vec<_>>();
    if args.len() != 2 {
        return Err(anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperRequestArgsFailed,
            "expected payload argument",
        )));
    }
    let payload_b64 = args.remove(1);
    let payload_b64 = if payload_b64 == crate::launch_environment::ARG {
        crate::environment_transport::decode(std::env::vars_os()).map_err(|err| {
            anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperRequestArgsFailed,
                format!("failed to read payload environment: {err}"),
            ))
        })?
    } else {
        payload_b64
    };
    let payload_json = BASE64.decode(payload_b64).map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperRequestArgsFailed,
            format!("failed to decode payload b64: {err}"),
        ))
    })?;
    let payload: Payload = serde_json::from_slice(&payload_json).map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperRequestArgsFailed,
            format!("failed to parse payload json: {err}"),
        ))
    })?;
    *setup_mode = Some(payload.mode);
    validate_network_mode(&payload)?;
    validate_payload_version(&payload)?;
    // Only this entry parses command-line JSON. Keep admission locked through
    // the entire account-provisioning operation, including initial Full setup.
    // The in-process adapter enters separately after authenticated service admission.
    let _setup_guard = if payload.mode.provisions_accounts(payload.refresh_only) {
        let guard = acquire_sandbox_setup_lock(INFINITE)?;
        anyhow::ensure!(
            payload.runtime == SetupRuntime::Legacy && !crate::registered_core_requested(),
            "registered Core requires service-owned provisioning"
        );
        anyhow::ensure!(
            crate::runtime_ownership::load_installation()?
                .is_none_or(|record| record.runtime.is_none()),
            "registered Core owns these sandbox accounts; helper provisioning is not permitted"
        );
        Some(guard)
    } else {
        None
    };
    run_payload(&payload)
}

fn run_payload(payload: &Payload) -> Result<()> {
    validate_network_mode(payload)?;
    let sbx_dir = sandbox_dir(&payload.codex_home);
    std::fs::create_dir_all(&sbx_dir).map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxDirCreateFailed,
            format!("failed to create sandbox dir {}: {err}", sbx_dir.display()),
        ))
    })?;
    let mut log = open_setup_log(&sbx_dir, payload.mode).map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperLogFailed,
            format!("open log in {} failed: {err}", sbx_dir.display()),
        ))
    })?;
    // Approved-read requests are validated against the trusted protected-path
    // manifest before anything mutates ACLs, so a rejected request leaves no
    // ACE changes behind.
    let result = validate_authorized_execution(payload)
        .and_then(|()| run_setup(payload, &mut log, &sbx_dir));
    if let Err(err) = &result {
        let _ = log_line(&mut log, &format!("setup error: {err:?}"));
        log_note(&format!("setup error: {err:?}"), Some(sbx_dir.as_path()));
        let report = error_report(err);
        let write_report = match payload.mode {
            SetupMode::ProvisionOnly => serde_json::to_vec_pretty(&report)
                .map_err(anyhow::Error::from)
                .and_then(|json| {
                    write_file_atomically(&setup_error_path(&payload.codex_home), &json)
                }),
            SetupMode::Full | SetupMode::InteractiveProvision | SetupMode::ReadAclsOnly => {
                write_setup_error_report(&payload.codex_home, &report)
            }
        };
        if let Err(write_err) = write_report {
            let _ = log_line(
                &mut log,
                &format!("setup error report write failed: {write_err}"),
            );
            log_note(
                &format!("setup error report write failed: {write_err}"),
                Some(sbx_dir.as_path()),
            );
        }
    }
    result
}

/// Builds the report the host reads from `setup_error.json` after a failed setup.
///
/// A structured failure keeps its own code and message. Any other error becomes
/// `HelperUnknownError` carrying its complete `anyhow` chain: the host shows
/// only this message, so every stage and path down to the OS error must be in
/// it rather than just the outermost context.
fn error_report(err: &anyhow::Error) -> SetupErrorReport {
    let failure = extract_setup_failure(err)
        .map(|f| SetupFailure::new(f.code, f.message.clone()))
        .unwrap_or_else(|| {
            SetupFailure::new(SetupErrorCode::HelperUnknownError, format!("{err:#}"))
        });
    SetupErrorReport {
        code: failure.code,
        message: failure.message,
    }
}

/// Refuses approved-read requests that fail the trusted protected-path checks.
/// Ordinary requests pass through untouched.
fn validate_authorized_execution(payload: &Payload) -> Result<()> {
    if payload.authorized_read_paths.is_empty() {
        return Ok(());
    }
    crate::authorized_paths::validate_authorized_read_paths(
        &payload.codex_home,
        &payload.authorized_read_paths,
    )
    .map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperAuthorizedReadRejected,
            format!("{err:#}"),
        ))
    })
}

fn run_setup(payload: &Payload, log: &mut dyn Write, sbx_dir: &Path) -> Result<()> {
    let writes_setup_marker = !payload.refresh_only && payload.mode != SetupMode::ReadAclsOnly;
    let marker = if writes_setup_marker {
        Some(prepare_setup_marker(
            &payload.codex_home,
            &payload.real_user,
            payload.mode,
        )?)
    } else {
        None
    };
    match payload.mode {
        SetupMode::ReadAclsOnly => run_read_acl_only(payload, log),
        SetupMode::InteractiveProvision | SetupMode::ProvisionOnly => {
            run_provision_only(payload, log, sbx_dir)
        }
        SetupMode::Full => run_setup_full(payload, log, sbx_dir),
    }?;
    if let Some(marker) = marker {
        commit_setup_marker(
            marker,
            &payload.codex_home,
            &payload.offline_username,
            &payload.online_username,
            &payload.proxy_ports,
            payload.allow_local_binding,
            payload.allow_tcp_loopback,
        )?;
    }
    Ok(())
}

fn run_read_acl_only(payload: &Payload, log: &mut dyn Write) -> Result<()> {
    let _read_acl_guard = match acquire_read_acl_mutex()? {
        Some(guard) => guard,
        None => {
            log_line(log, "read ACL helper already running; skipping")?;
            return Ok(());
        }
    };
    log_line(log, "read-acl-only mode: applying read ACLs")?;
    let sandbox_group_sid = resolve_sandbox_users_group_sid()?;
    let sandbox_group_psid = sid_bytes_to_psid(&sandbox_group_sid)?;
    let mut refresh_errors: Vec<String> = Vec::new();
    if !payload.read_roots.is_empty() {
        let builtin_principals = BuiltinReadPrincipals::resolve()?;
        let subjects = ReadAclSubjects {
            sandbox_group_psid,
            rx_psids: builtin_principals.psids(),
        };
        apply_read_acls(
            &payload.read_roots,
            &subjects,
            log,
            &mut refresh_errors,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            "read",
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        )?;
    }
    unsafe {
        if !sandbox_group_psid.is_null() {
            LocalFree(sandbox_group_psid as HLOCAL);
        }
    }
    if !refresh_errors.is_empty() {
        log_line(
            log,
            &format!("read ACL run completed with errors: {refresh_errors:?}"),
        )?;
        if payload.refresh_only {
            anyhow::bail!("read ACL run had errors");
        }
    }
    log_line(log, "read ACL run completed")?;
    Ok(())
}

fn provision_sandbox(
    payload: &Payload,
    log: &mut dyn Write,
    sbx_dir: &Path,
) -> Result<ProvisionedGroups> {
    let _setup_lock = acquire_sandbox_setup_lock(INFINITE)?;
    let groups = ensure_sandbox_groups(log)?;
    // Establish and verify `.sandbox-secrets` permanent protection BEFORE
    // rotating account passwords or publishing `sandbox_users.json`, and retain
    // the pinned directory handle across credential publish and post-publish
    // verification so no path re-open can redirect the write.
    let locked_secrets = lock_persistent_sandbox_dirs_with_authorized_sid(
        payload,
        &groups.sandbox_group_sid,
        Some(&groups.authorized_group_sid),
        log,
    )?;

    let mut repairing_disabled_accounts = false;
    for username in [
        payload.offline_username.as_str(),
        payload.online_username.as_str(),
        crate::branding::AUTHORIZED_OFFLINE_USERNAME,
        crate::branding::AUTHORIZED_ONLINE_USERNAME,
    ] {
        if local_user_flags(username)?.is_some_and(|flags| flags & UF_ACCOUNTDISABLE != 0) {
            repairing_disabled_accounts = true;
        }
    }
    // Interrupted cleanup can leave one account missing and the other disabled. Keep any
    // replacement disabled too until this repair has restored the network restrictions.
    let new_user_flags = if repairing_disabled_accounts {
        UF_ACCOUNTDISABLE
    } else {
        0
    };
    let provision_result = provision_sandbox_users(
        &payload.codex_home,
        &locked_secrets,
        &payload.offline_username,
        &payload.online_username,
        new_user_flags,
        log,
    );
    if let Err(err) = provision_result {
        if extract_setup_failure(&err).is_some() {
            return Err(err);
        }
        return Err(anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperUserProvisionFailed,
            format!("provision sandbox users failed: {err}"),
        )));
    }
    // Re-verify `.sandbox-secrets` and the newly published `sandbox_users.json`
    // on the same pinned handle immediately after writing credentials, before
    // network setup runs.
    let authorized_group = AuthorizedSecretsGroup::from_sid_bytes(&groups.authorized_group_sid)?;
    verify_or_repair_authorized_secrets_deny_on_handle(
        locked_secrets.as_handle(),
        SecretsDirAccess::ReadWrite,
        &sandbox_secrets_dir(&payload.codex_home),
        &authorized_group,
        log,
        "post-credentials publish",
        &secrets_deny_ops(),
    )?;
    drop(locked_secrets);
    let users = vec![
        payload.offline_username.clone(),
        payload.online_username.clone(),
        crate::branding::AUTHORIZED_OFFLINE_USERNAME.to_string(),
        crate::branding::AUTHORIZED_ONLINE_USERNAME.to_string(),
    ];
    hide_newly_created_users(&users, sbx_dir);
    let offline_sid = resolve_sid(&payload.offline_username).map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSidResolveFailed,
            format!(
                "resolve SID for offline user {} failed: {err}",
                payload.offline_username
            ),
        ))
    })?;
    let offline_sid_str = string_from_sid_bytes(&offline_sid).map_err(anyhow::Error::msg)?;
    configure_offline_sandbox_network(payload, &offline_sid_str, log)?;
    let authorized_offline_sid = resolve_sid(crate::branding::AUTHORIZED_OFFLINE_USERNAME)
        .map_err(|err| {
            anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSidResolveFailed,
                format!(
                    "resolve SID for authorized offline user {} failed: {err}",
                    crate::branding::AUTHORIZED_OFFLINE_USERNAME
                ),
            ))
        })?;
    let authorized_offline_sid_str =
        string_from_sid_bytes(&authorized_offline_sid).map_err(anyhow::Error::msg)?;
    configure_authorized_offline_network(payload, &authorized_offline_sid_str, log)?;
    let wfp_result = install_wfp_filters_with_tcp_loopback(
        &payload.codex_home,
        &payload.offline_username,
        payload.allow_tcp_loopback,
        payload.otel.as_ref(),
        |message| {
            let _ = log_line(log, message);
        },
    );
    if payload.allow_tcp_loopback {
        wfp_result?;
    } else if repairing_disabled_accounts {
        // Ordinary setup keeps its best-effort WFP behavior. Recovery must not reopen logons
        // after cleanup removed protections unless restoring those protections succeeded.
        wfp_result?;
    }
    if repairing_disabled_accounts {
        for username in [
            payload.offline_username.as_str(),
            payload.online_username.as_str(),
            crate::branding::AUTHORIZED_OFFLINE_USERNAME,
            crate::branding::AUTHORIZED_ONLINE_USERNAME,
        ] {
            let flags = local_user_flags(username)?.ok_or_else(|| {
                anyhow::anyhow!("sandbox user {username} disappeared during repair")
            })?;
            set_local_user_flags(username, flags & !UF_ACCOUNTDISABLE)?;
        }
    }
    Ok(groups)
}

/// Mirrors the offline network restrictions onto the approved-read offline
/// account so an approved-read command with the offline identity stays blocked
/// from non-loopback traffic. The approved-read online account needs no rules,
/// matching the online sandbox account.
fn configure_authorized_offline_network(
    payload: &Payload,
    authorized_offline_sid_str: &str,
    log: &mut dyn Write,
) -> Result<()> {
    let names = &firewall::AUTHORIZED_OFFLINE_RULE_NAMES;
    let proxy_allowlist_result = firewall::ensure_offline_proxy_allowlist_for_rules(
        names,
        authorized_offline_sid_str,
        &payload.proxy_ports,
        payload.allow_local_binding,
        payload.allow_tcp_loopback,
        log,
    );
    if let Err(err) = proxy_allowlist_result {
        if extract_setup_failure(&err).is_some() {
            return Err(err);
        }
        return Err(anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperFirewallRuleCreateOrAddFailed,
            format!("ensure authorized offline proxy allowlist failed: {err}"),
        )));
    }
    let firewall_result = firewall::ensure_offline_network_blocks_for_rules(
        names,
        authorized_offline_sid_str,
        payload.allow_tcp_loopback,
        log,
    );
    if let Err(err) = firewall_result {
        if extract_setup_failure(&err).is_some() {
            return Err(err);
        }
        return Err(anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperFirewallRuleCreateOrAddFailed,
            format!("ensure authorized offline network blocks failed: {err}"),
        )));
    }
    Ok(())
}

fn configure_offline_sandbox_network(
    payload: &Payload,
    offline_sid_str: &str,
    log: &mut dyn Write,
) -> Result<()> {
    let proxy_allowlist_result = firewall::ensure_offline_proxy_allowlist(
        offline_sid_str,
        &payload.proxy_ports,
        payload.allow_local_binding,
        payload.allow_tcp_loopback,
        log,
    );
    if let Err(err) = proxy_allowlist_result {
        if extract_setup_failure(&err).is_some() {
            return Err(err);
        }
        return Err(anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperFirewallRuleCreateOrAddFailed,
            format!("ensure offline proxy allowlist failed: {err}"),
        )));
    }
    let firewall_result =
        firewall::ensure_offline_network_blocks(offline_sid_str, payload.allow_tcp_loopback, log);
    if let Err(err) = firewall_result {
        if extract_setup_failure(&err).is_some() {
            return Err(err);
        }
        return Err(anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperFirewallRuleCreateOrAddFailed,
            format!("ensure offline network blocks failed: {err}"),
        )));
    }
    Ok(())
}

/// Deny mask applied to the sandbox and approved-read groups on
/// `.sandbox-secrets`. It mirrors the sandbox group's historical deny so the
/// approved-read accounts cannot read credentials or the protected-path
/// manifest even while they hold approved-read grants elsewhere.
const SANDBOX_SECRETS_DENY_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

/// The resolved approved-read group principal for one payload.
///
/// Owns its Windows `LocalAlloc` PSID and frees it on drop.
#[cfg_attr(test, derive(Debug))]
struct AuthorizedGroupPrincipal {
    sid_bytes: Vec<u8>,
    sid_str: String,
    psid: *mut c_void,
}

impl AuthorizedGroupPrincipal {
    fn from_sid_bytes(sid: &[u8]) -> Result<Self> {
        let sid_str = string_from_sid_bytes(sid).map_err(|err| {
            anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSidResolveFailed,
                format!("format authorized users group SID failed: {err}"),
            ))
        })?;
        let psid = sid_bytes_to_psid(sid).map_err(|err| {
            anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSidResolveFailed,
                format!("convert authorized users group SID to PSID failed: {err}"),
            ))
        })?;
        Ok(Self {
            sid_bytes: sid.to_vec(),
            sid_str,
            psid,
        })
    }
}

impl Drop for AuthorizedGroupPrincipal {
    fn drop(&mut self) {
        if !self.psid.is_null() {
            unsafe {
                LocalFree(self.psid as HLOCAL);
            }
        }
    }
}

/// Resolution result for the approved-read group.
///
/// Resolution is protocol-version-independent whenever the permanent secrets
/// deny is enforced (including v5/v6 elevated provisioning and directory DACL
/// rebuilds), and is shared as one strict lookup between v7 grant/deny
/// reconciliation and secrets verification.
#[cfg_attr(test, derive(Debug))]
enum AuthorizedSecretsGroup {
    /// Group exists: enforce permanent deny and (for v7) reconcile grants/denies.
    Provisioned(AuthorizedGroupPrincipal),
    /// Windows confirmed `ERROR_NONE_MAPPED` (the group has never been created).
    Missing,
}

impl AuthorizedSecretsGroup {
    fn resolve() -> Result<Self> {
        Self::resolve_with(crate::resolve_sid_optional)
    }

    fn from_sid_bytes(sid: &[u8]) -> Result<Self> {
        Ok(Self::Provisioned(AuthorizedGroupPrincipal::from_sid_bytes(
            sid,
        )?))
    }

    /// Production and test entry point.
    ///
    /// Only a definite "no such account" (`Ok(None)` from `ERROR_NONE_MAPPED`)
    /// maps to `Missing`. Any other lookup failure is an error: treating it as
    /// `Missing` would skip either temporary-grant revocation or the permanent
    /// secrets deny.
    fn resolve_with<F>(lookup: F) -> Result<Self>
    where
        F: FnOnce(&str) -> Result<Option<Vec<u8>>>,
    {
        match lookup(crate::branding::AUTHORIZED_USERS_GROUP) {
            Ok(Some(sid)) => Self::from_sid_bytes(&sid),
            Ok(None) => Ok(Self::Missing),
            Err(err) => Err(anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSidResolveFailed,
                format!("resolve authorized users group SID failed: {err}"),
            ))),
        }
    }

    fn principal(&self) -> Option<&AuthorizedGroupPrincipal> {
        match self {
            Self::Provisioned(principal) => Some(principal),
            Self::Missing => None,
        }
    }
}

/// Handle-bound deny-ACE operations for the permanent approved-read secrets deny.
struct SecretsDenyOps {
    ensure_deny_on_handle: unsafe fn(HANDLE, &Path, *mut c_void, u32, bool) -> Result<bool>,
    has_deny_on_handle: unsafe fn(HANDLE, &Path, *mut c_void, u32, bool) -> Result<bool>,
}

fn secrets_deny_ops() -> SecretsDenyOps {
    SecretsDenyOps {
        ensure_deny_on_handle: crate::acl::ensure_deny_mask_ace_on_handle,
        has_deny_on_handle: crate::acl::handle_has_permanent_deny,
    }
}

enum SecretsDirAccess<'a> {
    ReadWrite,
    ReadOnly(&'a anyhow::Error),
}

/// Repairs and verifies the permanent approved-read deny on an already-opened,
/// verified `.sandbox-secrets` directory handle and every direct child opened
/// relative to that handle without following reparse points.
fn verify_or_repair_authorized_secrets_deny_on_handle(
    dir_handle: BorrowedHandle<'_>,
    dir_access: SecretsDirAccess<'_>,
    secrets_dir: &Path,
    authorized_group: &AuthorizedSecretsGroup,
    log: &mut dyn Write,
    context: &str,
    ops: &SecretsDenyOps,
) -> Result<()> {
    let psid = match authorized_group {
        AuthorizedSecretsGroup::Provisioned(principal) => principal.psid,
        AuthorizedSecretsGroup::Missing => {
            log_line(
                log,
                &format!(
                    "{context}: authorized users group missing on {}; skipping deny check",
                    secrets_dir.display()
                ),
            )?;
            return Ok(());
        }
    };
    let started = std::time::Instant::now();
    let mut written = 0_usize;
    let mut unchanged = 0_usize;

    let fail_target = |target: &Path, err: anyhow::Error, log: &mut dyn Write| -> anyhow::Error {
        let guidance = secrets_deny_repair_guidance(&err);
        let message = format!(
            "{context}: authorized users deny is missing on {} and could not be repaired after {} ms: {err:#}. \
             {guidance}",
            target.display(),
            started.elapsed().as_millis()
        );
        let _ = log_line(log, &message);
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxLockFailed,
            message,
        ))
    };

    // Validate every direct child (rejecting reparse points and multi-link
    // files) BEFORE modifying `.sandbox-secrets`'s DACL so `SetSecurityInfo`
    // automatic inheritance cannot alter an outside file's ACL through a hard
    // link planted inside `.sandbox-secrets`.
    if let Err(err) = validate_secrets_children_on_handle(dir_handle, secrets_dir) {
        return Err(fail_target(secrets_dir, err, log));
    }

    let dir_applied = match dir_access {
        SecretsDirAccess::ReadWrite => unsafe {
            (ops.ensure_deny_on_handle)(
                dir_handle.as_raw_handle() as HANDLE,
                secrets_dir,
                psid,
                SANDBOX_SECRETS_DENY_MASK,
                /*container*/ true,
            )
        },
        SecretsDirAccess::ReadOnly(write_err) => {
            match unsafe {
                (ops.has_deny_on_handle)(
                    dir_handle.as_raw_handle() as HANDLE,
                    secrets_dir,
                    psid,
                    SANDBOX_SECRETS_DENY_MASK,
                    /*container*/ true,
                )
            } {
                Ok(true) => Ok(false),
                Ok(false) => Err(anyhow::anyhow!("{write_err:#}")),
                Err(err) => Err(err),
            }
        }
    };
    match dir_applied {
        Ok(true) => {
            written += 1;
            log_line(
                log,
                &format!(
                    "{context}: applied permanent deny-read ACE for authorized users on secrets dir {}",
                    secrets_dir.display()
                ),
            )?;
        }
        Ok(false) => {
            unchanged += 1;
        }
        Err(err) => return Err(fail_target(secrets_dir, err, log)),
    }

    let children =
        crate::no_reparse_dir::enumerate_directory_children_by_handle(dir_handle).map_err(
            |err| {
                anyhow::Error::new(SetupFailure::new(
                    SetupErrorCode::HelperSandboxLockFailed,
                    format!(
                        "{context}: could not enumerate {} to verify the authorized users deny: {err:#}",
                        secrets_dir.display()
                    ),
                ))
            },
        )?;

    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    for (child_name, child_attrs) in children {
        let child_display = secrets_dir.join(&child_name);
        if (child_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(fail_target(
                &child_display,
                anyhow::anyhow!(
                    "refusing to modify ACL on reparse point {}",
                    child_display.display()
                ),
                log,
            ));
        }
        if (child_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(fail_target(
                &child_display,
                anyhow::anyhow!(
                    "refusing to modify ACL on unexpected subdirectory inside secrets directory {}",
                    child_display.display()
                ),
                log,
            ));
        }
        let child_applied = match crate::no_reparse_dir::open_child_no_reparse(
            dir_handle,
            &child_name,
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
            share,
        ) {
            Ok(child_handle) => {
                let raw = child_handle.as_raw_handle() as HANDLE;
                verify_non_reparse_handle(
                    raw,
                    &child_display,
                    ExpectedHandleKind::RegularSingleLinkFile,
                )
                .and_then(|()| unsafe {
                    (ops.ensure_deny_on_handle)(
                        raw,
                        &child_display,
                        psid,
                        SANDBOX_SECRETS_DENY_MASK,
                        /*container*/ false,
                    )
                })
            }
            Err(write_err) => {
                match crate::no_reparse_dir::open_child_no_reparse(
                    dir_handle,
                    &child_name,
                    FILE_READ_ATTRIBUTES | READ_CONTROL,
                    share,
                ) {
                    Ok(read_handle) => {
                        let raw = read_handle.as_raw_handle() as HANDLE;
                        verify_non_reparse_handle(
                            raw,
                            &child_display,
                            ExpectedHandleKind::RegularSingleLinkFile,
                        )
                        .and_then(|()| {
                            if unsafe {
                                (ops.has_deny_on_handle)(
                                    raw,
                                    &child_display,
                                    psid,
                                    SANDBOX_SECRETS_DENY_MASK,
                                    /*container*/ false,
                                )
                            }? {
                                Ok(false)
                            } else {
                                Err(write_err)
                            }
                        })
                    }
                    Err(_) => Err(write_err),
                }
            }
        };
        match child_applied {
            Ok(true) => {
                written += 1;
                log_line(
                    log,
                    &format!(
                        "{context}: applied permanent deny-read ACE for authorized users on child {}",
                        child_display.display()
                    ),
                )?;
            }
            Ok(false) => {
                unchanged += 1;
            }
            Err(err) => return Err(fail_target(&child_display, err, log)),
        }
    }

    if written == 0 {
        log_line(
            log,
            &format!(
                "{context}: authorized users already denied on {} ({unchanged} targets unchanged, skipped writes) ({} ms)",
                secrets_dir.display(),
                started.elapsed().as_millis()
            ),
        )?;
    } else {
        log_line(
            log,
            &format!(
                "{context}: permanent deny-read ACEs for authorized users on {}: written={written} unchanged={unchanged} ({} ms)",
                secrets_dir.display(),
                started.elapsed().as_millis()
            ),
        )?;
    }
    Ok(())
}

/// Repairs and verifies the permanent approved-read deny on an existing
/// secrets directory and its deployed children, opening the directory and each
/// child through verified no-reparse handles.
#[cfg_attr(not(test), allow(dead_code))]
fn verify_or_repair_authorized_secrets_deny(
    secrets_dir: &Path,
    authorized_group: &AuthorizedSecretsGroup,
    setup_mode: SetupMode,
    log: &mut dyn Write,
    context: &str,
    ops: &SecretsDenyOps,
) -> Result<()> {
    verify_or_repair_authorized_secrets_deny_with_missing_policy(
        secrets_dir,
        authorized_group,
        setup_mode,
        /*allow_missing*/ false,
        log,
        context,
        ops,
    )
}

fn verify_or_repair_authorized_secrets_deny_with_missing_policy(
    secrets_dir: &Path,
    authorized_group: &AuthorizedSecretsGroup,
    setup_mode: SetupMode,
    allow_missing: bool,
    log: &mut dyn Write,
    context: &str,
    ops: &SecretsDenyOps,
) -> Result<()> {
    if matches!(authorized_group, AuthorizedSecretsGroup::Missing) {
        log_line(
            log,
            &format!(
                "{context}: authorized users group missing on {}; skipping deny check",
                secrets_dir.display()
            ),
        )?;
        return Ok(());
    }
    let write_access =
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC;
    let read_access = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let (dir_handle, write_error) = match open_secrets_dir_handle(
        secrets_dir,
        setup_mode,
        write_access,
        share,
        /*allow_create*/ false,
    ) {
        Ok(handle) => (handle, None),
        Err(write_err) => {
            if allow_missing && is_confirmed_not_found(&write_err) {
                log_line(
                    log,
                    &format!(
                        "{context}: secrets dir {} missing; skipping authorized deny repair",
                        secrets_dir.display()
                    ),
                )?;
                return Ok(());
            }
            match open_secrets_dir_handle(
                secrets_dir,
                setup_mode,
                read_access,
                share,
                /*allow_create*/ false,
            ) {
                Ok(handle) => (handle, Some(write_err)),
                Err(read_err) => {
                    if allow_missing && is_confirmed_not_found(&read_err) {
                        log_line(
                            log,
                            &format!(
                                "{context}: secrets dir {} missing; skipping authorized deny repair",
                                secrets_dir.display()
                            ),
                        )?;
                        return Ok(());
                    }
                    let message = format!(
                        "{context}: could not open {} to verify the authorized users deny: {write_err:#}",
                        secrets_dir.display()
                    );
                    log_line(log, &message)?;
                    return Err(anyhow::Error::new(SetupFailure::new(
                        SetupErrorCode::HelperSandboxLockFailed,
                        message,
                    )));
                }
            }
        }
    };
    let dir_access = match write_error.as_ref() {
        Some(err) => SecretsDirAccess::ReadOnly(err),
        None => SecretsDirAccess::ReadWrite,
    };
    verify_or_repair_authorized_secrets_deny_on_handle(
        dir_handle.as_handle(),
        dir_access,
        secrets_dir,
        authorized_group,
        log,
        context,
        ops,
    )
}

/// Actionable repair guidance for one failed permanent-deny write.
///
/// A null DACL is a distinct case: setup refuses to replace it with a
/// deny-only DACL, so repeating setup would fail the same way until someone
/// repairs the directory ACL itself.
fn secrets_deny_repair_guidance(err: &anyhow::Error) -> &'static str {
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<crate::acl::NullDaclReplaceRefused>()
            .is_some()
    }) {
        "This directory's DACL is null, so setup will not replace it with a deny-only ACL. \
         An administrator must repair the directory's ACL first (for example by restoring a \
         non-null DACL on the directory), then re-run Windows sandbox setup elevated."
    } else {
        "Re-run Windows sandbox setup elevated (or repair through the sandbox provisioning service), then retry."
    }
}

/// Runs the refresh-time check for the permanent approved-read secrets deny
/// using the already-resolved authorized group shared with `sync_authorized_read_acls`.
///
/// Every version 7 refresh-only payload reaches this before any runner entry
/// point; provisioning and non-refresh full payloads apply the same deny during
/// `lock_persistent_sandbox_dirs` regardless of protocol version. The directory
/// is only verified, never created: creation belongs to the provisioning path.
fn ensure_persistent_authorized_secrets_deny_with(
    payload: &Payload,
    authorized_group: &AuthorizedSecretsGroup,
    log: &mut dyn Write,
    context: &str,
    ops: &SecretsDenyOps,
) -> Result<()> {
    if payload.version != SETUP_VERSION {
        return Ok(());
    }
    let secrets_dir = sandbox_secrets_dir(&payload.codex_home);
    // Never probe with `Path::exists()`, which collapses access-denied,
    // invalid-name, or broken-reparse errors into `false`. Open directly and
    // skip only on a confirmed OS not-found error.
    verify_or_repair_authorized_secrets_deny_with_missing_policy(
        &secrets_dir,
        authorized_group,
        payload.mode,
        /*allow_missing*/ true,
        log,
        context,
        ops,
    )
}

fn lock_persistent_sandbox_dirs_with_authorized_sid(
    payload: &Payload,
    sandbox_group_sid: &[u8],
    known_authorized_group_sid: Option<&[u8]>,
    log: &mut dyn Write,
) -> Result<LockedSecretsDir> {
    // Rebuilding `.sandbox-secrets` must keep/apply the permanent authorized
    // group deny across all protocol versions (v5, v6, and v7) whenever the
    // authorized group exists. Otherwise regular elevated v5/v6 provisioning
    // would skip or wipe the permanent deny.
    let authorized_secrets_group = match known_authorized_group_sid {
        Some(sid) => AuthorizedSecretsGroup::from_sid_bytes(sid)?,
        None => AuthorizedSecretsGroup::resolve().map_err(|err| {
            anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSidResolveFailed,
                format!("resolve authorized users group for sandbox secrets failed: {err:#}"),
            ))
        })?,
    };
    lock_persistent_sandbox_dirs_with_group(
        payload,
        sandbox_group_sid,
        &authorized_secrets_group,
        log,
        &secrets_deny_ops(),
    )
}

fn lock_persistent_sandbox_dirs_with_group(
    payload: &Payload,
    sandbox_group_sid: &[u8],
    authorized_secrets_group: &AuthorizedSecretsGroup,
    log: &mut dyn Write,
    ops: &SecretsDenyOps,
) -> Result<LockedSecretsDir> {
    lock_sandbox_dir(
        &sandbox_dir(&payload.codex_home),
        &payload.real_user,
        sandbox_group_sid,
        GRANT_ACCESS,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
        DaclInheritance::Inherited,
        payload.mode,
    )
    .map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxLockFailed,
            format!(
                "lock sandbox dir {} failed: {err}",
                sandbox_dir(&payload.codex_home).display()
            ),
        ))
    })?;
    let secrets_dir = sandbox_secrets_dir(&payload.codex_home);
    // Omit `FILE_SHARE_DELETE` so `.sandbox-secrets` cannot be renamed or
    // swapped while its handle is pinned through DACL lock, credential publish,
    // and post-publish verification.
    let secrets_handle = open_secrets_dir_handle(
        &secrets_dir,
        payload.mode,
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        /*allow_create*/ true,
    )
    .map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxLockFailed,
            format!(
                "lock sandbox secrets dir {} failed: {err:#}",
                secrets_dir.display()
            ),
        ))
    })?;
    // Reject reparse points and multi-link files BEFORE rebuilding the
    // directory DACL so Windows automatic inheritance cannot alter an outside
    // file's ACL through a hard link planted inside `.sandbox-secrets`.
    validate_secrets_children_on_handle(secrets_handle.as_handle(), &secrets_dir).map_err(
        |err| {
            anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSandboxLockFailed,
                format!(
                    "lock sandbox secrets dir {} failed child validation: {err:#}",
                    secrets_dir.display()
                ),
            ))
        },
    )?;
    let mut extra_entries: Vec<(&[u8], i32, u32)> = Vec::new();
    if let Some(principal) = authorized_secrets_group.principal() {
        extra_entries.push((
            principal.sid_bytes.as_slice(),
            DENY_ACCESS,
            SANDBOX_SECRETS_DENY_MASK,
        ));
    }
    // Rebuild `.sandbox-secrets`'s DACL WITHOUT automatic propagation to
    // existing children (`SE_KERNEL_OBJECT`), so even a child created
    // concurrently after `validate_secrets_children_on_handle` cannot be
    // mutated by automatic inheritance. Existing flat files are repaired
    // individually below through verified single-link handles.
    apply_rebuilt_sandbox_dacl(
        &secrets_dir,
        Some(secrets_handle.as_handle()),
        &payload.real_user,
        sandbox_group_sid,
        DENY_ACCESS,
        SANDBOX_SECRETS_DENY_MASK,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
        &extra_entries,
        DaclInheritance::Inherited,
        /*propagate_to_children*/ false,
    )
    .map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxLockFailed,
            format!(
                "lock sandbox secrets dir {} failed: {err:#}",
                secrets_dir.display()
            ),
        ))
    })?;
    // Because directory-wide propagation is disabled on `.sandbox-secrets`,
    // repair and verify every existing direct child individually through
    // verified single-link handles for BOTH the sandbox group and the
    // authorized users group.
    let sandbox_group_target = AuthorizedSecretsGroup::from_sid_bytes(sandbox_group_sid)?;
    verify_or_repair_authorized_secrets_deny_on_handle(
        secrets_handle.as_handle(),
        SecretsDirAccess::ReadWrite,
        &secrets_dir,
        &sandbox_group_target,
        log,
        "setup provisioning (sandbox group)",
        ops,
    )
    .map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxLockFailed,
            format!(
                "lock sandbox secrets dir {} for sandbox users failed: {err:#}",
                secrets_dir.display()
            ),
        ))
    })?;
    verify_or_repair_authorized_secrets_deny_on_handle(
        secrets_handle.as_handle(),
        SecretsDirAccess::ReadWrite,
        &secrets_dir,
        authorized_secrets_group,
        log,
        "setup provisioning",
        ops,
    )
    .map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxLockFailed,
            format!(
                "lock sandbox secrets dir {} for authorized users failed: {err:#}",
                secrets_dir.display()
            ),
        ))
    })?;
    let legacy_users = sandbox_dir(&payload.codex_home).join("sandbox_users.json");
    if legacy_users.exists() {
        let _ = std::fs::remove_file(&legacy_users);
    }
    Ok(LockedSecretsDir(secrets_handle))
}

fn lock_sandbox_bin_dir(payload: &Payload, sandbox_group_sid: &[u8]) -> Result<()> {
    if payload.runtime == SetupRuntime::Registered {
        return Ok(());
    }
    // The owner's unelevated refresh must be able to reapply this protected DACL.
    lock_sandbox_dir(
        &sandbox_bin_dir(&payload.codex_home),
        &payload.real_user,
        sandbox_group_sid,
        GRANT_ACCESS,
        FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | WRITE_DAC,
        DaclInheritance::Protected,
        payload.mode,
    )
    .map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSandboxLockFailed,
            format!(
                "lock sandbox bin dir {} failed: {err:#}",
                sandbox_bin_dir(&payload.codex_home).display()
            ),
        ))
    })
}

fn run_provision_only(payload: &Payload, log: &mut dyn Write, sbx_dir: &Path) -> Result<()> {
    let groups = provision_sandbox(payload, log, sbx_dir)?;
    lock_sandbox_bin_dir(payload, &groups.sandbox_group_sid)?;
    log_note("setup provisioning binary completed", Some(sbx_dir));
    Ok(())
}

/// Applies the approved-read ACL surface for one payload using the caller's
/// already-resolved authorized group principal.
///
/// Every version 7 payload reconciles the authorized principal in addition to
/// the sandbox group: its deny set is the full deny list minus the approved
/// reads, and its grant bookkeeping revokes approved-read RX ACEs that the
/// payload no longer authorizes. A payload without approved reads therefore
/// restores the authorized principal completely (full deny again, grants
/// revoked). Legacy version 5/6 payloads keep the single-principal behavior.
///
/// Only a confirmed `AuthorizedSecretsGroup::Missing` (`ERROR_NONE_MAPPED`)
/// skips an empty-list restore; lookup failures are rejected upfront by the
/// shared strict resolution before reaching this function.
fn sync_authorized_read_acls_with(
    payload: &Payload,
    authorized_group: &AuthorizedSecretsGroup,
    disjoint_deny_psids: &[*mut c_void],
    log: &mut dyn Write,
) -> Result<()> {
    if payload.version != SETUP_VERSION {
        return Ok(());
    }
    let authorized_execution = !payload.authorized_read_paths.is_empty();
    let principal = match authorized_group {
        AuthorizedSecretsGroup::Provisioned(principal) => principal,
        AuthorizedSecretsGroup::Missing => {
            if !authorized_execution {
                log_line(
                    log,
                    "authorized users group missing; skipping authorized deny sync",
                )?;
                return Ok(());
            }
            return Err(anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSidResolveFailed,
                format!(
                    "resolve authorized users group SID failed: {} does not exist",
                    crate::branding::AUTHORIZED_USERS_GROUP
                ),
            )));
        }
    };
    reconcile_authorized_read_acls(payload, &principal.sid_str, principal.psid)?;
    if authorized_execution {
        grant_authorized_baseline_read_roots(payload, principal.psid, disjoint_deny_psids, log)?;
    }
    Ok(())
}

fn reconcile_authorized_read_acls(
    payload: &Payload,
    principal_sid: &str,
    principal_psid: *mut c_void,
) -> Result<()> {
    // Clear previous grants before restoring denies. Remove stale read-deny
    // ACEs before adding grants so the existing deny-preservation check sees
    // the remaining deny set.
    unsafe {
        sync_persistent_authorized_read_grants(
            &payload.codex_home,
            principal_sid,
            &[],
            principal_psid,
        )
    }
    .context("revoke previous approved-read grants")?;

    let desired_deny = crate::authorized_paths::without_sandbox_secrets_paths(
        &payload.codex_home,
        &crate::authorized_paths::authorized_deny_read_paths(
            &payload.deny_read_paths,
            &payload.authorized_read_paths,
        ),
    );
    unsafe {
        sync_persistent_deny_read_acls(
            &payload.codex_home,
            principal_sid,
            &desired_deny,
            principal_psid,
        )
    }
    .context("apply authorized-principal deny-read ACLs")?;

    if !payload.authorized_read_paths.is_empty() {
        // `.sandbox-secrets` carries a permanent deny for this principal and
        // must never enter the grant bookkeeping; an empty-set reconcile must
        // not try to revoke an ACE this code does not own.
        let approved = crate::authorized_paths::without_sandbox_secrets_paths(
            &payload.codex_home,
            &payload.authorized_read_paths,
        );
        unsafe {
            sync_persistent_authorized_read_grants(
                &payload.codex_home,
                principal_sid,
                &approved,
                principal_psid,
            )
        }
        .context("apply approved-read grants")?;
    }
    Ok(())
}

/// Baseline ACL operations the approved-read grant path depends on.
///
/// Function pointers keep the production calls identical to the direct ACL
/// helpers while letting tests drive the check and grant outcomes without a
/// second privileged principal.
struct BaselineAclOps {
    inspect: unsafe fn(
        &Path,
        *mut c_void,
        &[*mut c_void],
        &[*mut c_void],
        u32,
    ) -> Result<crate::acl::BaselineReadRootInspection>,
    grant: unsafe fn(
        &Path,
        *mut c_void,
        &[*mut c_void],
        &[*mut c_void],
        u32,
    ) -> Result<Option<crate::acl::BaselineAllowRollback>>,
    rollback: unsafe fn(&crate::acl::BaselineAllowRollback, *mut c_void) -> Result<()>,
}

const BASELINE_READ_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

fn baseline_acl_ops() -> BaselineAclOps {
    BaselineAclOps {
        inspect: crate::acl::inspect_baseline_read_root,
        grant: crate::acl::grant_baseline_read_ace_preserving_denies,
        rollback: crate::acl::rollback_baseline_read_ace,
    }
}

/// Grants the baseline read surface to the authorized principal so an
/// approved-read command keeps the ordinary read face on the same roots the
/// sandbox group would receive.
///
/// Each root is inspected from a single security descriptor. A root is skipped
/// only when built-in principals already cover the full required scope (`self`
/// on files; `self`, propagating `OI`, and propagating `CI` on directories)
/// with no non-disjoint read-intersecting deny.
///
/// When fallback is needed, policy denies are always preserved: any existing
/// non-disjoint deny (whether on the authorized group, a built-in principal, an
/// authorized account's own SID, another group, or a conditional/object deny,
/// explicit or inherited) is never overwritten with `SET_ACCESS` or outranked
/// by inserting an explicit `GRANT_ACCESS` allow ahead of an inherited deny,
/// and after any `GRANT_ACCESS` write the resulting DACL is re-inspected in ACE
/// order to verify effective read access before claiming success.
fn grant_authorized_baseline_read_roots(
    payload: &Payload,
    authorized_group_psid: *mut c_void,
    disjoint_deny_psids: &[*mut c_void],
    log: &mut dyn Write,
) -> Result<()> {
    let builtin_principals = BuiltinReadPrincipals::resolve()?;
    grant_authorized_baseline_read_roots_with_disjoint(
        payload,
        authorized_group_psid,
        builtin_principals.psids(),
        disjoint_deny_psids,
        log,
        &baseline_acl_ops(),
    )
}

#[cfg(test)]
fn grant_authorized_baseline_read_roots_with(
    payload: &Payload,
    authorized_group_psid: *mut c_void,
    builtin_psids: &[*mut c_void],
    log: &mut dyn Write,
    ops: &BaselineAclOps,
) -> Result<()> {
    grant_authorized_baseline_read_roots_with_disjoint(
        payload,
        authorized_group_psid,
        builtin_psids,
        &[],
        log,
        ops,
    )
}

fn grant_authorized_baseline_read_roots_with_disjoint(
    payload: &Payload,
    authorized_group_psid: *mut c_void,
    builtin_psids: &[*mut c_void],
    disjoint_deny_psids: &[*mut c_void],
    log: &mut dyn Write,
    ops: &BaselineAclOps,
) -> Result<()> {
    let started = std::time::Instant::now();
    let mut satisfied = 0_usize;
    let mut written = 0_usize;
    let mut failed = 0_usize;

    // Any failed root aborts the run; the failure is recorded and returned
    // through this helper so the summary line still reflects it.
    let mut run = || -> Result<()> {
        for root in &payload.read_roots {
            let root_started = std::time::Instant::now();
            // Do not probe with `Path::exists()`, which collapses access-denied
            // or invalid-name metadata errors into `false`. Open via `inspect`
            // directly and skip only on a confirmed OS not-found error.
            let inspection = match unsafe {
                (ops.inspect)(
                    root,
                    authorized_group_psid,
                    builtin_psids,
                    disjoint_deny_psids,
                    BASELINE_READ_MASK,
                )
            } {
                Ok(inspection) => inspection,
                Err(err) if is_confirmed_not_found(&err) => {
                    log_line(
                        log,
                        &format!("baseline read root {} missing; skipping", root.display()),
                    )?;
                    continue;
                }
                Err(err) => {
                    failed += 1;
                    let message = format!(
                        "baseline read root {} ACL inspection failed after {} ms: {err}",
                        root.display(),
                        root_started.elapsed().as_millis()
                    );
                    log_line(log, &message)?;
                    return Err(anyhow::anyhow!(message));
                }
            };
            if inspection.authorized_has_deny {
                // Preserve the policy deny: never overwrite it with SET_ACCESS
                // and never outrank an inherited policy deny with an explicit
                // allow. Because the root remains denied, fail closed instead
                // of reporting it as satisfied.
                failed += 1;
                let message = format!(
                    "baseline read root {} has an existing deny for authorized users; \
                     preserving policy deny instead of overwriting after {} ms",
                    root.display(),
                    root_started.elapsed().as_millis()
                );
                log_line(log, &message)?;
                return Err(anyhow::anyhow!(message));
            }
            if inspection.builtin_covers_required_scope
                && !inspection.builtin_has_deny
                && !inspection.other_has_deny
            {
                satisfied += 1;
                log_line(
                    log,
                    &format!(
                        "baseline read root {} already readable to built-in principals (RX allow across required inheritance scope, no built-in or authorized-group deny intersection); skipped ({} ms)",
                        root.display(),
                        root_started.elapsed().as_millis()
                    ),
                )?;
                continue;
            }
            if inspection.effective_access_satisfied {
                satisfied += 1;
                log_line(
                    log,
                    &format!(
                        "baseline read ACE on {} already satisfied for authorized users; unchanged ({} ms)",
                        root.display(),
                        root_started.elapsed().as_millis()
                    ),
                )?;
                continue;
            }
            if inspection.builtin_has_deny || inspection.other_has_deny {
                // Preserve any potentially applicable deny (explicit OR
                // inherited, whether on a built-in group, an authorized
                // account's own SID, another group, or a conditional/object
                // deny): writing an explicit GRANT_ACCESS allow would place the
                // new allow ahead of an inherited deny in Windows ACE order and
                // defeat the existing read-deny policy.
                let deny_label = if inspection.builtin_has_deny {
                    if inspection.builtin_has_explicit_deny {
                        "an explicit built-in deny"
                    } else {
                        "an inherited built-in deny"
                    }
                } else {
                    "an existing potentially applicable deny"
                };
                failed += 1;
                let message = format!(
                    "baseline read root {} has {deny_label} blocking authorized users; \
                     preserving deny after {} ms",
                    root.display(),
                    root_started.elapsed().as_millis()
                );
                log_line(log, &message)?;
                return Err(anyhow::anyhow!(message));
            }

            let granted = unsafe {
                (ops.grant)(
                    root,
                    authorized_group_psid,
                    builtin_psids,
                    disjoint_deny_psids,
                    BASELINE_READ_MASK,
                )
            };
            let rollback_state = match granted {
                Ok(state) => state,
                Err(err) => {
                    failed += 1;
                    let message = format!(
                        "grant baseline read ACE failed on {} for authorized users after {} ms: {err}",
                        root.display(),
                        root_started.elapsed().as_millis()
                    );
                    log_line(log, &message)?;
                    // An incomplete approved-read surface must not pass silently.
                    return Err(anyhow::anyhow!(message));
                }
            };
            let wrote = rollback_state.is_some();
            let rollback_if_written =
                |state: &Option<crate::acl::BaselineAllowRollback>, reason: &str| -> String {
                    let Some(state) = state else {
                        return reason.to_string();
                    };
                    match unsafe { (ops.rollback)(state, authorized_group_psid) } {
                        Ok(()) => {
                            format!("{reason}; rolled back newly written baseline allow ACE")
                        }
                        Err(rollback_err) => {
                            format!(
                                "{reason}; rollback of baseline allow ACE failed: {rollback_err:#}"
                            )
                        }
                    }
                };
            let post = match unsafe {
                (ops.inspect)(
                    root,
                    authorized_group_psid,
                    builtin_psids,
                    disjoint_deny_psids,
                    BASELINE_READ_MASK,
                )
            } {
                Ok(post) => post,
                Err(err) => {
                    failed += 1;
                    let message = rollback_if_written(
                        &rollback_state,
                        &format!(
                            "baseline read root {} post-grant verification failed after {} ms: {err}",
                            root.display(),
                            root_started.elapsed().as_millis()
                        ),
                    );
                    log_line(log, &message)?;
                    return Err(anyhow::anyhow!(message));
                }
            };
            if post.authorized_has_deny
                || post.builtin_has_deny
                || post.other_has_deny
                || !post.effective_access_satisfied
            {
                failed += 1;
                let message = rollback_if_written(
                    &rollback_state,
                    &format!(
                        "baseline read root {} is still denied or lacks required RX scope for authorized users after fallback grant ({} ms)",
                        root.display(),
                        root_started.elapsed().as_millis()
                    ),
                );
                log_line(log, &message)?;
                return Err(anyhow::anyhow!(message));
            }
            drop(rollback_state);
            if wrote {
                written += 1;
                log_line(
                    log,
                    &format!(
                        "granted baseline read ACE to {} for authorized users ({} ms)",
                        root.display(),
                        root_started.elapsed().as_millis()
                    ),
                )?;
            } else {
                satisfied += 1;
                log_line(
                    log,
                    &format!(
                        "baseline read ACE on {} already satisfied for authorized users; unchanged ({} ms)",
                        root.display(),
                        root_started.elapsed().as_millis()
                    ),
                )?;
            }
        }
        Ok(())
    };
    let result = run();
    let summary = format!(
        "baseline read roots: satisfied={satisfied} written={written} failed={failed} total={} ms",
        started.elapsed().as_millis()
    );
    log_line(log, &summary)?;
    result
}

fn run_setup_full(payload: &Payload, log: &mut dyn Write, sbx_dir: &Path) -> Result<()> {
    let refresh_only = payload.refresh_only;
    let provisioned_groups = if !refresh_only {
        Some(provision_sandbox(payload, log, sbx_dir)?)
    } else {
        None
    };

    let sandbox_group_sid = match &provisioned_groups {
        Some(groups) => groups.sandbox_group_sid.clone(),
        None => resolve_sandbox_users_group_sid().map_err(|err| {
            anyhow::Error::new(SetupFailure::new(
                SetupErrorCode::HelperSidResolveFailed,
                format!("resolve sandbox users group SID failed: {err}"),
            ))
        })?,
    };
    let sandbox_group_psid = sid_bytes_to_psid(&sandbox_group_sid).map_err(|err| {
        anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperSidResolveFailed,
            format!("convert sandbox users group SID to PSID failed: {err}"),
        ))
    })?;
    let sandbox_group_sid_str =
        string_from_sid_bytes(&sandbox_group_sid).map_err(anyhow::Error::msg)?;

    let mut refresh_errors: Vec<String> = Vec::new();

    // Deny-read ACEs must be present before the sandboxed command starts. Apply
    // them synchronously here instead of delegating them to the background
    // helper used for read grants.
    //
    // `.sandbox-secrets` never enters deny-read bookkeeping for either
    // principal: its deny is permanent and owned by the directory lock, so a
    // later profile change must not try to revoke it through the state file.
    let tracked_deny_read_paths = crate::authorized_paths::without_sandbox_secrets_paths(
        &payload.codex_home,
        &payload.deny_read_paths,
    );
    let applied_deny_read_paths = unsafe {
        sync_persistent_deny_read_acls(
            &payload.codex_home,
            &sandbox_group_sid_str,
            &tracked_deny_read_paths,
            sandbox_group_psid,
        )
    }
    .context("apply deny-read ACLs")?;
    if !applied_deny_read_paths.is_empty() {
        log_line(
            log,
            &format!("applied {} deny-read ACLs", applied_deny_read_paths.len()),
        )?;
    }

    // Resolve the authorized group ONCE with strict `ERROR_NONE_MAPPED`
    // distinction and share it across both grant/deny reconciliation and the
    // permanent secrets verification so a transient lookup error cannot skip
    // revoking temporary approved-read grants while still letting refresh succeed.
    let authorized_group = if payload.version == SETUP_VERSION {
        match &provisioned_groups {
            Some(groups) => AuthorizedSecretsGroup::from_sid_bytes(&groups.authorized_group_sid)?,
            None => AuthorizedSecretsGroup::resolve()?,
        }
    } else {
        AuthorizedSecretsGroup::Missing
    };
    sync_authorized_read_acls_with(payload, &authorized_group, &[sandbox_group_psid], log)?;
    // Repair the permanent authorized-group deny on the secrets directory
    // before any runner can start. Both refresh-only and non-refresh full
    // payloads run this after grant reconciliation above: revoking a historical
    // grant removes every ACE for the trustee on that path, so the permanent
    // deny must be (re)verified/repaired afterwards.
    if refresh_only {
        ensure_persistent_authorized_secrets_deny_with(
            payload,
            &authorized_group,
            log,
            "setup refresh/verify",
            &secrets_deny_ops(),
        )?;
    }
    // Write ACEs and the runtime read face follow the payload: an approved-read
    // execution runs under the authorized account, so both principals need the
    // same baseline surface. Ordinary payloads leave the authorized group
    // untouched apart from the deny/grant reconciliation above.
    let authorized_principal = authorized_group.principal();
    let authorized_execution = payload.version == SETUP_VERSION
        && !payload.authorized_read_paths.is_empty()
        && authorized_principal.is_some();
    let authorized_write_principal = if authorized_execution {
        authorized_principal
    } else {
        None
    };

    if let Some(user_profile) = payload.user_profile.as_deref()
        && user_profile.is_absolute()
    {
        let mut cwd_components = payload.command_cwd.components();
        let cwd_is_under_profile = user_profile.components().all(|profile_component| {
            cwd_components.next().is_some_and(|cwd_component| {
                cwd_component
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&profile_component.as_os_str().to_string_lossy())
            })
        });
        if cwd_is_under_profile {
            match unsafe {
                ensure_allow_mask_aces_with_inheritance(
                    user_profile,
                    &[sandbox_group_psid],
                    FILE_READ_ATTRIBUTES,
                    /*inheritance*/ 0,
                )
            } {
                Ok(true) => {
                    log_line(
                        log,
                        &format!(
                            "granted non-inheriting read-attributes ACE on user profile {}",
                            user_profile.display()
                        ),
                    )?;
                }
                Ok(false) => {}
                Err(err) => {
                    log_line(
                        log,
                        &format!(
                            "failed to grant non-inheriting read-attributes ACE on user profile {}: {err:#}; continuing setup",
                            user_profile.display()
                        ),
                    )?;
                }
            }
        }
    }

    if payload.read_roots.is_empty() {
        log_line(log, "no read roots to grant; skipping read ACL helper")?;
    } else {
        match read_acl_mutex_exists() {
            Ok(true) => {
                log_line(log, "read ACL helper already running; skipping spawn")?;
            }
            Ok(false) => {
                spawn_read_acl_helper(payload, log).map_err(|err| {
                    anyhow::Error::new(SetupFailure::new(
                        SetupErrorCode::HelperReadAclHelperSpawnFailed,
                        format!("spawn read ACL helper failed: {err}"),
                    ))
                })?;
            }
            Err(err) => {
                log_line(
                    log,
                    &format!("read ACL mutex check failed: {err}; spawning anyway"),
                )?;
                spawn_read_acl_helper(payload, log).map_err(|spawn_err| {
                    anyhow::Error::new(SetupFailure::new(
                        SetupErrorCode::HelperReadAclHelperSpawnFailed,
                        format!(
                            "spawn read ACL helper failed after mutex error {err}: {spawn_err}"
                        ),
                    ))
                })?;
            }
        }
    }

    if refresh_only {
        let authorized_runtime_psid = authorized_write_principal.map(|principal| principal.psid);
        setup_runtime_bin::ensure_codex_app_runtime_paths_readable(
            sandbox_group_psid,
            authorized_runtime_psid,
            &mut refresh_errors,
            log,
        )?;
    }

    let mut grant_tasks: Vec<(PathBuf, Vec<String>)> = Vec::new();

    let mut seen_deny_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_write_roots: HashSet<PathBuf> = HashSet::new();
    for root in &payload.write_roots {
        if !seen_write_roots.insert(root.clone()) {
            continue;
        }
        if !root.exists() {
            log_line(
                log,
                &format!("write root {} missing; skipping", root.display()),
            )?;
            continue;
        }
        let root_cap_sid_str =
            workspace_write_cap_sid_for_root(&payload.codex_home, &payload.command_cwd, root)?;
        let root_cap_psid = unsafe {
            convert_string_sid_to_sid(&root_cap_sid_str)
                .ok_or_else(|| anyhow::anyhow!("convert write root capability SID failed"))?
        };
        let mut check_psids = vec![sandbox_group_psid, root_cap_psid];
        if let Some(principal) = authorized_write_principal {
            check_psids.push(principal.psid);
        }
        let need_grant = match path_write_aces_need_refresh(root, &check_psids) {
            Ok(needs_refresh) => needs_refresh,
            Err(e) => {
                record_acl_failure(
                    &mut refresh_errors,
                    WriteAclOperation::Check,
                    root,
                    &e,
                    |message| log_line(log, message),
                )?;
                true
            }
        };
        unsafe {
            LocalFree(root_cap_psid as HLOCAL);
        }
        if need_grant {
            let mut sid_strings = vec![sandbox_group_sid_str.clone(), root_cap_sid_str];
            if let Some(principal) = authorized_write_principal {
                sid_strings.push(principal.sid_str.clone());
            }
            let subjects = if authorized_write_principal.is_some() {
                "sandbox group, authorized users, and capability SID"
            } else {
                "sandbox group and capability SID"
            };
            log_line(
                log,
                &format!("granting write ACE to {} for {subjects}", root.display()),
            )?;
            grant_tasks.push((root.clone(), sid_strings));
        }
    }

    let (tx, rx) = mpsc::channel::<(PathBuf, Result<bool>)>();
    std::thread::scope(|scope| {
        for (root, sid_strings) in grant_tasks {
            let tx = tx.clone();
            scope.spawn(move || {
                // Convert SID strings to psids locally in this thread.
                let mut psids: Vec<*mut c_void> = Vec::new();
                for sid_str in &sid_strings {
                    if let Some(psid) = unsafe { convert_string_sid_to_sid(sid_str) } {
                        psids.push(psid);
                    } else {
                        let _ = tx.send((root.clone(), Err(anyhow::anyhow!("convert SID failed"))));
                        return;
                    }
                }

                let res = unsafe { ensure_allow_write_aces(&root, &psids) };

                for psid in psids {
                    unsafe {
                        LocalFree(psid as HLOCAL);
                    }
                }
                let _ = tx.send((root, res));
            });
        }
        drop(tx);
        for (root, res) in rx {
            match res {
                Ok(_) => {}
                Err(e) => {
                    if record_acl_failure(
                        &mut refresh_errors,
                        WriteAclOperation::Grant,
                        &root,
                        &e,
                        |message| log_line(log, message),
                    )
                    .is_err()
                    {
                        // ignore log errors inside scoped thread
                    }
                }
            }
        }
    });

    for path in &payload.deny_write_paths {
        if !seen_deny_paths.insert(path.clone()) {
            continue;
        }

        // These are deny-write carveouts, not deny-read paths. They may come from explicit
        // read-only-under-a-writable-root carveouts in the transformed sandbox policy, or from
        // legacy protected children such as `.git`, `.codex`, and `.agents`.
        //
        // Deny ACEs attach to filesystem objects; if an explicit policy carveout does not exist
        // during setup, the sandbox could otherwise create it later under a writable parent and
        // bypass the carveout. Materialize missing carveouts as directories so the deny-write ACL
        // is present before the command starts. Legacy protected children are filtered before
        // payload creation, so this should not create sentinel directories in a workspace.
        if !path.exists() {
            std::fs::create_dir_all(path)
                .with_context(|| format!("failed to create deny-write path {}", path.display()))?;
        }

        let deny_sid_strs = workspace_write_cap_sids_for_path(
            &payload.codex_home,
            &payload.command_cwd,
            &payload.write_roots,
            path,
        )?;
        for deny_sid_str in deny_sid_strs {
            let deny_psid = unsafe {
                convert_string_sid_to_sid(&deny_sid_str)
                    .ok_or_else(|| anyhow::anyhow!("convert deny capability SID failed"))?
            };

            match unsafe { add_deny_write_ace(path, deny_psid) } {
                Ok(true) => {
                    log_line(
                        log,
                        &format!("applied deny ACE to protect {}", path.display()),
                    )?;
                }
                Ok(false) => {}
                Err(err) => {
                    record_acl_failure(
                        &mut refresh_errors,
                        WriteAclOperation::Deny,
                        path,
                        &err,
                        |message| log_line(log, message),
                    )?;
                }
            }
            unsafe {
                LocalFree(deny_psid as HLOCAL);
            }
        }
    }

    lock_sandbox_bin_dir(payload, &sandbox_group_sid)?;

    if refresh_only {
        log_line(
            log,
            &format!(
                "setup refresh: processed {} write roots (read roots delegated); errors={:?}",
                payload.write_roots.len(),
                refresh_errors
            ),
        )?;
    }
    if !refresh_only {
        let _ = lock_persistent_sandbox_dirs_with_authorized_sid(
            payload,
            &sandbox_group_sid,
            provisioned_groups
                .as_ref()
                .map(|groups| groups.authorized_group_sid.as_slice()),
            log,
        )?;
    }

    unsafe {
        if !sandbox_group_psid.is_null() {
            LocalFree(sandbox_group_psid as HLOCAL);
        }
    }
    if refresh_only && !refresh_errors.is_empty() {
        log_line(
            log,
            &format!("setup refresh completed with errors: {refresh_errors:?}"),
        )?;
        anyhow::bail!("setup refresh had errors");
    }
    log_note("setup binary completed", Some(sbx_dir));
    Ok(())
}

#[cfg(test)]
#[path = "setup_provisioning/acl_tests.rs"]
mod acl_tests;

#[cfg(test)]
#[path = "setup_provisioning/registered_tests.rs"]
mod registered_tests;

#[cfg(test)]
mod tests {
    use super::Payload;
    use super::SETUP_VERSION;
    use super::WRITE_ROOT_ALLOW_MASK;
    use super::convert_string_sid_to_sid;
    use super::workspace_write_cap_sids_for_path;
    use crate::branding::OFFLINE_USERNAME;
    use crate::branding::ONLINE_USERNAME;
    use crate::ensure_allow_mask_aces;
    use crate::ensure_allow_write_aces;
    use crate::load_or_create_cap_sids;
    use crate::path_mask_allows;
    use crate::path_write_aces_need_refresh;
    use crate::workspace_write_cap_sid_for_root;
    use anyhow::Context;
    use codex_otel::StatsigMetricsSettings;
    use pretty_assertions::assert_eq;
    use serde_json::json;
    use std::fs;
    use windows_sys::Win32::Foundation::HLOCAL;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Storage::FileSystem::FILE_DELETE_CHILD;

    pub(super) fn payload_json() -> serde_json::Value {
        json!({
            "version": SETUP_VERSION,
            "offline_username": OFFLINE_USERNAME,
            "online_username": ONLINE_USERNAME,
            "codex_home": "C:\\codex-home",
            "command_cwd": "C:\\workspace",
            "read_roots": [],
            "write_roots": [],
            "proxy_ports": [],
            "real_user": "User",
        })
    }

    #[test]
    fn payload_defaults_otel_absent() {
        let payload: Payload = serde_json::from_value(payload_json()).expect("payload");

        assert_eq!(payload.otel, None);
    }

    #[test]
    fn payload_accepts_provision_only_mode() {
        let mut payload = payload_json();
        payload["mode"] = json!("provision-only");
        let payload: Payload = serde_json::from_value(payload).expect("payload");

        assert_eq!(payload.mode, super::SetupMode::ProvisionOnly);
    }

    #[test]
    fn payload_accepts_interactive_provision_mode() {
        let mut payload = payload_json();
        payload["mode"] = json!("interactive-provision");
        let payload: Payload = serde_json::from_value(payload).expect("payload");

        assert_eq!(payload.mode, super::SetupMode::InteractiveProvision);
    }

    #[test]
    fn payload_accepts_otel_settings() {
        let mut payload = payload_json();
        payload["otel"] = json!({
            "environment": "prod",
        });
        let payload: Payload = serde_json::from_value(payload).expect("payload");

        assert_eq!(
            payload.otel,
            Some(StatsigMetricsSettings {
                environment: "prod".to_string(),
            })
        );
    }

    #[test]
    fn write_root_refresh_replaces_stale_delete_child_grant() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        fs::create_dir_all(&codex_home).expect("create codex home");
        fs::create_dir_all(&workspace).expect("create workspace");

        let sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let psid = unsafe { convert_string_sid_to_sid(&sid).expect("convert workspace sid") };
        let stale_write_mask = WRITE_ROOT_ALLOW_MASK | FILE_DELETE_CHILD;
        let seeded = unsafe { ensure_allow_mask_aces(&workspace, &[psid], stale_write_mask) }
            .expect("seed stale write ACE");
        let needs_refresh_before =
            path_write_aces_need_refresh(&workspace, &[psid]).expect("check stale write ACE");
        let replaced = unsafe { ensure_allow_write_aces(&workspace, &[psid]) }
            .expect("replace stale write ACE");
        let needs_refresh_after =
            path_write_aces_need_refresh(&workspace, &[psid]).expect("check refreshed write ACE");
        unsafe {
            LocalFree(psid as HLOCAL);
        }

        assert_eq!(
            (seeded, needs_refresh_before, replaced, needs_refresh_after),
            (true, true, true, false)
        );
    }

    #[test]
    fn write_root_refresh_checks_each_sid() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        let other_root = temp.path().join("other-root");
        fs::create_dir_all(&codex_home).expect("create codex home");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(&other_root).expect("create other root");

        let workspace_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let other_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &other_root)
            .expect("other root sid");
        let workspace_psid =
            unsafe { convert_string_sid_to_sid(&workspace_sid).expect("convert workspace sid") };
        let other_psid =
            unsafe { convert_string_sid_to_sid(&other_sid).expect("convert other root sid") };

        let seeded = unsafe { ensure_allow_write_aces(&workspace, &[workspace_psid]) }
            .expect("seed workspace SID");
        let needs_refresh_before =
            path_write_aces_need_refresh(&workspace, &[workspace_psid, other_psid])
                .expect("check both SIDs");
        let refreshed =
            unsafe { ensure_allow_write_aces(&workspace, &[workspace_psid, other_psid]) }
                .expect("refresh both SIDs");
        let needs_refresh_after =
            path_write_aces_need_refresh(&workspace, &[workspace_psid, other_psid])
                .expect("recheck both SIDs");
        unsafe {
            LocalFree(workspace_psid as HLOCAL);
            LocalFree(other_psid as HLOCAL);
        }

        assert_eq!(
            (seeded, needs_refresh_before, refreshed, needs_refresh_after,),
            (true, true, true, false)
        );
    }

    #[test]
    fn write_root_refresh_ignores_inherited_delete_child_grant() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let parent = temp.path().join("parent");
        let workspace = parent.join("workspace");
        fs::create_dir_all(&codex_home).expect("create codex home");
        fs::create_dir_all(&workspace).expect("create workspace");

        let sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let psid = unsafe { convert_string_sid_to_sid(&sid).expect("convert workspace sid") };
        let seeded_explicit =
            unsafe { ensure_allow_mask_aces(&workspace, &[psid], WRITE_ROOT_ALLOW_MASK) }
                .expect("seed explicit write ACE");
        let seeded_parent = unsafe {
            ensure_allow_mask_aces(&parent, &[psid], WRITE_ROOT_ALLOW_MASK | FILE_DELETE_CHILD)
        }
        .expect("seed inherited stale write ACE");
        let has_inherited_delete_child = path_mask_allows(
            &workspace,
            &[psid],
            FILE_DELETE_CHILD,
            /*require_all_bits*/ false,
        )
        .expect("check inherited stale write ACE");
        let needs_refresh = path_write_aces_need_refresh(&workspace, &[psid])
            .expect("check inherited stale write ACE");
        let first_refresh = unsafe { ensure_allow_write_aces(&workspace, &[psid]) }
            .expect("first inherited write ACE refresh");
        let second_refresh = unsafe { ensure_allow_write_aces(&workspace, &[psid]) }
            .expect("second inherited write ACE refresh");
        unsafe {
            LocalFree(psid as HLOCAL);
        }

        assert_eq!(
            (
                seeded_explicit,
                seeded_parent,
                has_inherited_delete_child,
                needs_refresh,
                first_refresh,
                second_refresh,
            ),
            (true, true, true, false, false, false)
        );
    }

    #[test]
    fn deny_path_under_active_root_uses_only_matching_root_sid() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        let active_root = temp.path().join("active-root");
        let stale_root = temp.path().join("stale-root");
        let deny_path = active_root.join("protected");
        fs::create_dir_all(&codex_home).expect("create codex home");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(&active_root).expect("create active root");
        fs::create_dir_all(&stale_root).expect("create stale root");
        fs::create_dir_all(&deny_path).expect("create deny path");

        let stale_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &stale_root)
            .expect("stale sid");
        let active_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &active_root)
            .expect("active sid");
        let workspace_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let caps = load_or_create_cap_sids(&codex_home).expect("load caps");

        let deny_sids = workspace_write_cap_sids_for_path(
            &codex_home,
            &workspace,
            &[workspace.clone(), active_root],
            &deny_path,
        )
        .expect("deny sids");

        assert_eq!(deny_sids, vec![active_sid]);
        assert!(!deny_sids.contains(&workspace_sid));
        assert!(!deny_sids.contains(&stale_sid));
        assert!(!deny_sids.contains(&caps.workspace));
    }

    #[test]
    fn deny_path_outside_active_roots_falls_back_to_all_active_root_sids() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        let active_root = temp.path().join("active-root");
        let stale_root = temp.path().join("stale-root");
        let deny_path = temp.path().join("outside-deny");
        fs::create_dir_all(&codex_home).expect("create codex home");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(&active_root).expect("create active root");
        fs::create_dir_all(&stale_root).expect("create stale root");
        fs::create_dir_all(&deny_path).expect("create deny path");

        let stale_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &stale_root)
            .expect("stale sid");
        let active_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &active_root)
            .expect("active sid");
        let workspace_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let caps = load_or_create_cap_sids(&codex_home).expect("load caps");

        let deny_sids = workspace_write_cap_sids_for_path(
            &codex_home,
            &workspace,
            &[workspace.clone(), active_root],
            &deny_path,
        )
        .expect("deny sids");

        assert_eq!(deny_sids.len(), 2);
        assert!(deny_sids.contains(&workspace_sid));
        assert!(deny_sids.contains(&active_sid));
        assert!(!deny_sids.contains(&stale_sid));
        assert!(!deny_sids.contains(&caps.workspace));
    }

    #[test]
    fn deny_path_includes_nested_active_root_sid() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        let protected_dir = workspace.join(".codex");
        let nested_root = protected_dir.join("nested-root");
        fs::create_dir_all(&codex_home).expect("create codex home");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(&nested_root).expect("create nested root");

        let workspace_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let nested_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &nested_root)
            .expect("nested sid");

        let deny_sids = workspace_write_cap_sids_for_path(
            &codex_home,
            &workspace,
            &[workspace.clone(), nested_root],
            &protected_dir,
        )
        .expect("deny sids");

        assert_eq!(deny_sids, vec![workspace_sid, nested_sid]);
    }

    #[test]
    fn error_report_keeps_every_stage_and_path_of_an_unstructured_error() {
        let stale = r"C:\profile\old\stuck";
        let sid = "S-1-5-21-10-20-30-44";
        let access_denied = std::io::Error::from_raw_os_error(5);
        // The layers run_setup_full gets back when an existing deny target
        // refuses READ_CONTROL|WRITE_DAC.
        let error = Err::<(), _>(std::io::Error::from_raw_os_error(5))
            .with_context(|| format!("open stale read-deny ACL target {stale}"))
            .with_context(|| format!("revoke stale ACE for {sid} at {stale}"))
            .context("apply deny-read ACLs")
            .unwrap_err();

        let report = super::error_report(&error);

        assert_eq!(report.code, crate::SetupErrorCode::HelperUnknownError);
        assert_eq!(
            report.message,
            format!(
                "apply deny-read ACLs: revoke stale ACE for {sid} at {stale}: \
                 open stale read-deny ACL target {stale}: {access_denied}"
            )
        );
    }
}

/// Gates the request on the setup protocol version accepted by this helper.
///
/// TCP loopback keeps its separate version 6 contract, approved-read requests
/// require version 7, and ordinary requests accept the legacy version 5 and
/// the current version 7. Version 7 with an empty approved-read list behaves
/// exactly like a legacy ordinary request.
fn validate_payload_version(payload: &Payload) -> Result<()> {
    let version_ok = if payload.allow_tcp_loopback {
        payload.version == crate::branding::TCP_LOOPBACK_SETUP_VERSION
            && payload.authorized_read_paths.is_empty()
    } else if !payload.authorized_read_paths.is_empty() {
        payload.version == SETUP_VERSION
    } else {
        payload.version == SETUP_VERSION || payload.version == crate::branding::LEGACY_SETUP_VERSION
    };
    if !version_ok {
        return Err(anyhow::Error::new(SetupFailure::new(
            SetupErrorCode::HelperRequestArgsFailed,
            format!(
                "setup version mismatch: expected {} (or {} without approved reads, {} for TCP loopback), got {}",
                SETUP_VERSION,
                crate::branding::LEGACY_SETUP_VERSION,
                crate::branding::TCP_LOOPBACK_SETUP_VERSION,
                payload.version
            ),
        )));
    }
    Ok(())
}

fn validate_network_mode(payload: &Payload) -> Result<()> {
    let loopback_accounts = payload.offline_username
        == crate::branding::TCP_LOOPBACK_OFFLINE_USERNAME
        || payload.online_username == crate::branding::TCP_LOOPBACK_ONLINE_USERNAME;
    if payload.allow_tcp_loopback {
        anyhow::ensure!(
            payload.version == crate::branding::TCP_LOOPBACK_SETUP_VERSION
                && payload.offline_username == crate::branding::TCP_LOOPBACK_OFFLINE_USERNAME
                && payload.online_username == crate::branding::TCP_LOOPBACK_ONLINE_USERNAME
                && !payload.allow_local_binding
                && payload.proxy_ports.is_empty()
                && payload.authorized_read_paths.is_empty()
                && payload.runtime == SetupRuntime::Legacy,
            "TCP loopback requires version 6, its separate account pair, and no UDP/local-binding, proxy, or approved-read exceptions"
        );
    } else {
        anyhow::ensure!(
            !loopback_accounts,
            "TCP-loopback accounts cannot be used in strict mode"
        );
    }
    let content = match std::fs::read(sandbox_dir(&payload.codex_home).join("setup_marker.json")) {
        Ok(content) => Some(content),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(content) = content
        && !content.is_empty()
    {
        let marker: crate::setup::SetupMarker = serde_json::from_slice(&content)?;
        anyhow::ensure!(
            marker.allow_tcp_loopback == payload.allow_tcp_loopback
                && marker.offline_username == payload.offline_username
                && marker.online_username == payload.online_username,
            "sandbox home belongs to another network mode or account pair"
        );
    }
    let users_path = sandbox_secrets_dir(&payload.codex_home).join("sandbox_users.json");
    match std::fs::read(users_path) {
        Ok(content) => {
            let users: crate::setup::SandboxUsersFile = serde_json::from_slice(&content)?;
            anyhow::ensure!(
                users.offline.username == payload.offline_username
                    && users.online.username == payload.online_username,
                "sandbox credentials belong to another account pair"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(test)]
#[path = "setup_provisioning/tcp_loopback_tests.rs"]
mod tcp_loopback_tests;

#[cfg(test)]
#[path = "setup_provisioning/authorized_gate_tests.rs"]
mod authorized_gate_tests;
