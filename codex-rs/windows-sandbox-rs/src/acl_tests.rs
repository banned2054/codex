use super::acl_api_result;
use super::dacl_has_read_deny_for_sid;
use super::deny_ace_already_present;
use super::ensure_allow_mask_aces_with_inheritance;
use super::ensure_handle_is_not_filesystem_root;
use super::fetch_dacl_handle;
use crate::token::LocalSid;
use crate::winutil::to_wide;
use pretty_assertions::assert_eq;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Foundation::ERROR_INVALID_NAME;
use windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
use windows_sys::Win32::Security::AclSizeInformation;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::GetAclInformation;
use windows_sys::Win32::Security::GetSecurityDescriptorControl;
use windows_sys::Win32::Security::SE_DACL_PROTECTED;
use windows_sys::Win32::Security::SetFileSecurityW;
use windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

#[test]
fn deny_ace_update_failure_is_an_error() {
    let path = std::path::Path::new(r"C:\world-writable");
    let error = acl_api_result(path, "SetNamedSecurityInfoW", ERROR_ACCESS_DENIED)
        .expect_err("access denied must not look like an already-present ACE");

    assert_eq!(
        error.to_string(),
        r"SetNamedSecurityInfoW failed for C:\world-writable: 5"
    );
}

#[test]
fn deny_read_root_check_uses_the_open_handle() {
    let cwd = std::env::current_dir().expect("current directory");
    let root = cwd.ancestors().last().expect("filesystem root");
    let root_directory = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)
        .expect("open filesystem root");
    let diagnostic_path = std::path::Path::new(r"C:\not-a-root");

    let error = ensure_handle_is_not_filesystem_root(&root_directory, diagnostic_path)
        .expect_err("classification must follow the root handle, not the diagnostic path");

    assert_eq!(
        error.to_string(),
        r"refusing to apply a deny-read ACE to filesystem root C:\not-a-root"
    );
}

#[test]
fn existing_deny_ace_is_visible_without_write_dac() {
    let target = tempfile::NamedTempFile::new().expect("temporary file");
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-40").expect("test SID");
    let path = target.path();
    let psid = sid.as_ptr();
    assert!(unsafe { super::add_deny_read_ace(path, psid) }.expect("add deny ACE"));
    let already_present =
        unsafe { deny_ace_already_present(target.as_file(), path, psid, super::DenyAceKind::Read) }
            .expect("read existing deny ACE");
    assert!(already_present);
}

#[test]
fn revoking_absent_sid_preserves_child_null_dacl() {
    let parent = tempfile::tempdir().expect("parent directory");
    let child = parent.path().join("child");
    std::fs::create_dir(&child).expect("child directory");
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-40").expect("absent SID");
    let other_sid = LocalSid::from_string("S-1-5-21-10-20-30-41").expect("inherited SID");

    unsafe {
        super::add_allow_ace(parent.path(), other_sid.as_ptr()).expect("inheritable parent ACE");
        let mut descriptor = std::ptr::null_mut();
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                crate::winutil::to_wide("D:NO_ACCESS_CONTROL").as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ),
            0,
        );
        // The legacy setter preserves a null DACL without applying automatic inheritance.
        let set = SetFileSecurityW(
            crate::winutil::to_wide(&child).as_ptr(),
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        LocalFree(descriptor as HLOCAL);
        assert_ne!(set, 0, "set an unprotected null DACL");
        for revoke in [false, true] {
            if revoke {
                super::revoke_ace(parent.path(), sid.as_ptr()).expect("revoke absent SID");
            }
            let (dacl, descriptor) = super::fetch_dacl_handle(&child).expect("child permissions");
            let mut control = 0;
            let mut revision = 0;
            let valid = GetSecurityDescriptorControl(descriptor, &mut control, &mut revision);
            LocalFree(descriptor as HLOCAL);

            assert_ne!(valid, 0, "read child inheritance flags");
            assert_eq!(control & SE_DACL_PROTECTED, 0, "child permits inheritance");
            assert!(
                dacl.is_null(),
                "revocation must preserve the child's null DACL"
            );
        }
    }
}

fn acl_snapshot(path: &Path) -> (u16, Vec<u8>) {
    unsafe {
        let (acl, descriptor) = fetch_dacl_handle(path).expect("read directory ACL");
        let mut control = 0;
        let mut revision = 0;
        assert_ne!(
            GetSecurityDescriptorControl(descriptor, &mut control, &mut revision),
            0
        );
        let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
        assert_ne!(
            GetAclInformation(
                acl,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ),
            0
        );
        let dacl =
            std::slice::from_raw_parts(acl.cast::<u8>(), info.AclBytesInUse as usize).to_vec();
        LocalFree(descriptor as HLOCAL);
        (control, dacl)
    }
}

#[test]
fn noninheriting_read_attributes_preserve_unprotected_child_dacl() {
    let parent = tempfile::tempdir().expect("create parent");
    let child = parent.path().join("child");
    let marker = LocalSid::from_string("S-1-5-21-915763429-1123581321-271828182-4243").unwrap();
    let target = LocalSid::from_string("S-1-5-21-915763429-1123581321-271828182-4244").unwrap();
    std::fs::create_dir(&child).unwrap();
    let original = acl_snapshot(&child).1;

    // Restore the original child DACL after adding an inheritable parent ACE.
    // An ordinary parent update would re-propagate this missing permission.
    unsafe {
        let (_, descriptor) = fetch_dacl_handle(&child).unwrap();
        ensure_allow_mask_aces_with_inheritance(
            parent.path(),
            &[marker.as_ptr()],
            FILE_READ_ATTRIBUTES,
            super::CONTAINER_INHERIT_ACE | super::OBJECT_INHERIT_ACE,
        )
        .unwrap();
        assert_ne!(
            acl_snapshot(&child).1,
            original,
            "child should inherit the ACE"
        );
        assert_ne!(
            SetFileSecurityW(
                to_wide(&child).as_ptr(),
                DACL_SECURITY_INFORMATION,
                descriptor
            ),
            0
        );
        LocalFree(descriptor as HLOCAL);
    }
    let before = acl_snapshot(&child);
    assert_eq!(before.0 & SE_DACL_PROTECTED, 0);

    assert!(unsafe {
        ensure_allow_mask_aces_with_inheritance(
            parent.path(),
            &[target.as_ptr()],
            FILE_READ_ATTRIBUTES,
            /*inheritance*/ 0,
        )
        .unwrap()
    });
    assert_eq!(acl_snapshot(&child), before);
}

/// Revoking read denies treats only the two raw "not found" codes as a target
/// that is already clean. A live target still loses its deny, and any other
/// open failure keeps its stage and path.
#[test]
fn read_deny_revocation_treats_only_not_found_codes_as_cleaned() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let live = temp.path().join("live");
    std::fs::write(&live, b"stale").expect("live target");
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-44").expect("test SID");
    let psid = sid.as_ptr();
    let has_read_deny = |path: &Path| unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(path).expect("read target ACL");
        let denied = dacl_has_read_deny_for_sid(dacl, psid);
        LocalFree(descriptor as HLOCAL);
        denied
    };

    unsafe {
        assert!(super::add_deny_read_ace(&live, psid).expect("add read deny"));
        assert!(has_read_deny(&live));
        super::revoke_read_deny_aces(&live, psid).expect("revoke from a live target");
        assert!(!has_read_deny(&live));
    }

    // Pin the raw code each gone-target shape produces before relying on it.
    for (path, code) in [
        (temp.path().join("deleted-file"), ERROR_FILE_NOT_FOUND),
        (
            temp.path().join("deleted-parent").join("deleted-file"),
            ERROR_PATH_NOT_FOUND,
        ),
    ] {
        assert_eq!(
            std::fs::File::open(&path)
                .expect_err("target is gone")
                .raw_os_error(),
            Some(code as i32),
            "unexpected failure for {}",
            path.display()
        );
        unsafe { super::revoke_read_deny_aces(&path, psid) }
            .expect("a target that is gone is already clean");
    }

    // A name the filesystem rejects says nothing about whether a target exists.
    let rejected = temp.path().join("rejected<name");
    let open_error = std::fs::File::open(&rejected).expect_err("name is rejected");
    assert_eq!(open_error.raw_os_error(), Some(ERROR_INVALID_NAME as i32));
    let error = unsafe { super::revoke_read_deny_aces(&rejected, psid) }
        .expect_err("a rejected name must not look like a clean target");
    assert_eq!(
        format!("{error:#}"),
        format!(
            "open stale read-deny ACL target {}: {}",
            rejected.display(),
            open_error
        )
    );
}

/// An unreadable DACL must not be reported as "no deny": a caller that treats
/// it as the empty mask would skip a required restriction.
#[test]
fn unreadable_dacl_is_an_error_not_an_empty_deny_mask() {
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-44").expect("test SID");
    // A real, mapped buffer whose ACL revision and size are invalid: Windows
    // rejects it with ERROR_INVALID_PARAMETER instead of touching unmapped
    // memory, so the failure is deterministic and harmless.
    let mut bogus = [0_u8; 32];
    let invalid = bogus.as_mut_ptr().cast::<super::ACL>();
    let error = unsafe { super::dacl_effective_deny_mask_for_sid(invalid, sid.as_ptr()) }
        .expect_err("an invalid DACL must be an error");
    assert!(
        format!("{error}").starts_with("GetAclInformation failed"),
        "unexpected error: {error}"
    );

    // The null DACL is the one shape that deliberately means "denies nothing".
    let empty =
        unsafe { super::dacl_effective_deny_mask_for_sid(std::ptr::null_mut(), sid.as_ptr()) }
            .expect("a null DACL denies nothing");
    assert_eq!(empty, 0);
}

fn directory_has_propagating_deny(
    path: &Path,
    psid: *mut c_void,
    mask: u32,
) -> anyhow::Result<bool> {
    unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(path)?;
        let covered =
            super::dacl_has_propagating_deny_covering(dacl, psid, mask, /*container*/ true);
        LocalFree(descriptor as HLOCAL);
        covered
    }
}

fn seed_deny_with_flags(
    path: &Path,
    psid: *mut c_void,
    mask: u32,
    inheritance: u32,
) -> anyhow::Result<()> {
    unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(path)?;
        let trustee = windows_sys::Win32::Security::Authorization::TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: windows_sys::Win32::Security::Authorization::TRUSTEE_IS_SID,
            TrusteeType: windows_sys::Win32::Security::Authorization::TRUSTEE_IS_UNKNOWN,
            ptstrName: psid as *mut u16,
        };
        let mut explicit: windows_sys::Win32::Security::Authorization::EXPLICIT_ACCESS_W =
            std::mem::zeroed();
        explicit.grfAccessPermissions = mask;
        explicit.grfAccessMode = 3; // DENY_ACCESS
        explicit.grfInheritance = inheritance;
        explicit.Trustee = trustee;
        let mut new_dacl: *mut super::ACL = std::ptr::null_mut();
        assert_eq!(
            windows_sys::Win32::Security::Authorization::SetEntriesInAclW(
                1,
                &explicit,
                dacl,
                &mut new_dacl,
            ),
            0
        );
        let code = windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW(
            to_wide(path).as_ptr() as *mut u16,
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null_mut(),
        );
        LocalFree(new_dacl as HLOCAL);
        LocalFree(descriptor as HLOCAL);
        assert_eq!(code, 0, "seed deny on {}", path.display());
    }
    Ok(())
}

/// Seed a full-mask deny on the directory without the inheritance flags: it
/// denies the directory but would leave every child readable.
fn seed_non_inheriting_deny(path: &Path, psid: *mut c_void, mask: u32) -> anyhow::Result<()> {
    seed_deny_with_flags(path, psid, mask, /*inheritance*/ 0)
}

/// A full-mask deny that cannot be inherited does not cover the object tree, so
/// the first call must add an inheritable DENY and the second must see it as
/// already covered instead of stacking another ACE.
#[test]
fn non_inheriting_deny_is_not_coverage() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join(".sandbox-secrets");
    std::fs::create_dir(&dir)?;
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-79")?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::DELETE;

    seed_non_inheriting_deny(&dir, sid.as_ptr(), mask)?;
    assert!(
        !directory_has_propagating_deny(&dir, sid.as_ptr(), mask)?,
        "a non-inheriting deny must not count as coverage"
    );

    let wrote = unsafe { super::ensure_deny_mask_ace_with_inheritance(&dir, sid.as_ptr(), mask) }?;
    assert!(wrote, "the first call must write the inheritable deny");
    assert!(
        directory_has_propagating_deny(&dir, sid.as_ptr(), mask)?,
        "the directory must now carry an inheritable deny"
    );
    let child = dir.join("sandbox_users.json");
    std::fs::write(&child, b"credentials")?;
    assert!(
        directory_has_propagating_deny(&dir, sid.as_ptr(), mask)?,
        "new children must inherit the deny"
    );

    let second = unsafe { super::ensure_deny_mask_ace_with_inheritance(&dir, sid.as_ptr(), mask) }?;
    assert!(
        !second,
        "a covered directory must not receive a second ACE on refresh"
    );
    Ok(())
}

/// An INHERIT_ONLY deny applies to children but not to the directory itself, so
/// it is not coverage for the directory target either.
#[test]
fn inherit_only_deny_is_not_coverage() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join(".sandbox-secrets");
    std::fs::create_dir(&dir)?;
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-80")?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::DELETE;

    // OI|CI with INHERIT_ONLY: applies to children only.
    seed_deny_with_flags(
        &dir,
        sid.as_ptr(),
        mask,
        super::CONTAINER_INHERIT_ACE | super::OBJECT_INHERIT_ACE | 0x08,
    )?;
    assert!(
        !directory_has_propagating_deny(&dir, sid.as_ptr(), mask)?,
        "an inherit-only deny must not count as coverage"
    );
    let wrote = unsafe { super::ensure_deny_mask_ace_with_inheritance(&dir, sid.as_ptr(), mask) }?;
    assert!(wrote, "the directory needs its own effective deny");
    let second = unsafe { super::ensure_deny_mask_ace_with_inheritance(&dir, sid.as_ptr(), mask) }?;
    assert!(!second, "the written deny must be idempotent");
    assert!(
        directory_has_propagating_deny(&dir, sid.as_ptr(), mask)?,
        "the effective deny must also propagate to children"
    );
    Ok(())
}

/// A directory that holds only an inherited DENY (no explicit OI|CI DENY of
/// its own) does not satisfy the permanent directory deny invariant.
#[test]
fn directory_with_only_inherited_deny_is_not_coverage() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = temp.path().join("parent");
    let child_dir = parent.join(".sandbox-secrets");
    std::fs::create_dir_all(&child_dir)?;
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-81")?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::DELETE;

    seed_deny_with_flags(
        &parent,
        sid.as_ptr(),
        mask,
        super::CONTAINER_INHERIT_ACE | super::OBJECT_INHERIT_ACE,
    )?;
    assert!(
        !directory_has_propagating_deny(&child_dir, sid.as_ptr(), mask)?,
        "an inherited-only deny on a directory must not count as explicit coverage"
    );

    let wrote =
        unsafe { super::ensure_deny_mask_ace_with_inheritance(&child_dir, sid.as_ptr(), mask) }?;
    assert!(wrote, "repair must write an explicit OI|CI deny on the directory");
    assert!(
        directory_has_propagating_deny(&child_dir, sid.as_ptr(), mask)?,
        "the directory must now carry an explicit propagating deny"
    );
    let second =
        unsafe { super::ensure_deny_mask_ace_with_inheritance(&child_dir, sid.as_ptr(), mask) }?;
    assert!(!second, "second pass must be idempotent");
    Ok(())
}

/// Calls Win32 `AccessCheck` on `path`'s security descriptor using a duplicated
/// impersonation token of the current process requesting `desired_access`.
fn current_process_access_check(path: &Path, desired_access: u32) -> anyhow::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::io::OwnedHandle;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::AccessCheck;
    use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
    use windows_sys::Win32::Security::DuplicateToken;
    use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    use windows_sys::Win32::Security::SecurityImpersonation;
    use windows_sys::Win32::Security::TOKEN_DUPLICATE;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    let mut sd: *mut c_void = std::ptr::null_mut();
    let code = unsafe {
        GetNamedSecurityInfoW(
            to_wide(path).as_ptr(),
            1, // SE_FILE_OBJECT
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    anyhow::ensure!(code == 0, "GetNamedSecurityInfoW failed: {code}");
    let result = (|| -> anyhow::Result<bool> {
        let mut raw_token = std::ptr::null_mut();
        anyhow::ensure!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_DUPLICATE | TOKEN_QUERY,
                    &mut raw_token,
                )
            } != 0,
            "OpenProcessToken failed: {}",
            unsafe { GetLastError() }
        );
        let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
        let mut raw_imp = std::ptr::null_mut();
        anyhow::ensure!(
            unsafe {
                DuplicateToken(
                    token.as_raw_handle() as _,
                    SecurityImpersonation,
                    &mut raw_imp,
                )
            } != 0,
            "DuplicateToken failed: {}",
            unsafe { GetLastError() }
        );
        let imp = unsafe { OwnedHandle::from_raw_handle(raw_imp) };
        let mapping = super::file_generic_mapping();
        let mut privileges = [0_u64; 128];
        let mut privilege_bytes = std::mem::size_of_val(&privileges) as u32;
        let mut granted = 0_u32;
        let mut access_status = 0_i32;
        anyhow::ensure!(
            unsafe {
                AccessCheck(
                    sd,
                    imp.as_raw_handle() as _,
                    desired_access,
                    &mapping,
                    privileges.as_mut_ptr().cast(),
                    &mut privilege_bytes,
                    &mut granted,
                    &mut access_status,
                )
            } != 0,
            "AccessCheck failed: {}",
            unsafe { GetLastError() }
        );
        Ok(access_status != 0)
    })();
    if !sd.is_null() {
        unsafe { LocalFree(sd as HLOCAL) };
    }
    result
}

/// Real Windows `AccessCheck` regression: an explicit ALLOW on a file placed
/// ahead of an inherited DENY still grants read in Windows. Verification must
/// reject it as uncovered, repair must prepend an explicit DENY ahead of the
/// ALLOW, and `AccessCheck` must then deny reading.
#[test]
fn explicit_allow_ahead_of_inherited_deny_is_detected_and_denied_by_access_check()
-> anyhow::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;

    let temp = tempfile::tempdir()?;
    let dir = temp.path().join(".sandbox-secrets");
    std::fs::create_dir(&dir)?;
    let file = dir.join("sandbox_users.json");
    std::fs::write(&file, b"secret")?;

    // Use `Authenticated Users`, which is present in every interactive/CI
    // process token so real Windows `AccessCheck` evaluates both ACEs.
    let auth_users = crate::winutil::resolve_sid("Authenticated Users")?;
    let auth_users_str = crate::winutil::string_from_sid_bytes(&auth_users)
        .map_err(anyhow::Error::msg)?;
    let auth_users_sid = LocalSid::from_string(&auth_users_str)?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::FILE_GENERIC_EXECUTE;

    // 1. Add an EXPLICIT ALLOW for `Authenticated Users` directly on `file`
    //    first, then seed an inheritable DENY on the parent directory so `file`
    //    inherits the DENY AFTER its explicit ALLOW (Windows canonical order:
    //    Explicit ALLOW -> Inherited DENY).
    unsafe {
        super::grant_allow_mask_aces_preserving_denies(
            &file,
            &[auth_users_sid.as_ptr()],
            super::FILE_GENERIC_READ | super::FILE_READ_ATTRIBUTES,
            /*inheritance*/ 0,
        )?;
    }
    seed_deny_with_flags(
        &dir,
        auth_users_sid.as_ptr(),
        mask,
        super::CONTAINER_INHERIT_ACE | super::OBJECT_INHERIT_ACE,
    )?;

    // Verify BEFORE repair: real Windows `AccessCheck` still grants READ!
    assert!(
        current_process_access_check(&file, FILE_READ_DATA)?,
        "precondition: explicit ALLOW ahead of inherited DENY must grant read in Windows"
    );
    // And our permanent-deny verifier MUST NOT accept this file as covered!
    let covered_before = unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(&file)?;
        let covered = super::dacl_has_propagating_deny_covering(
            dacl,
            auth_users_sid.as_ptr(),
            mask,
            /*container*/ false,
        );
        LocalFree(descriptor as HLOCAL);
        covered?
    };
    assert!(
        !covered_before,
        "explicit ALLOW ahead of inherited DENY must not count as read-denied"
    );

    // 2. Repair the file: must write an explicit DENY ahead of the ALLOW.
    let repaired = unsafe {
        super::ensure_deny_mask_ace_with_inheritance(&file, auth_users_sid.as_ptr(), mask)
    }?;
    assert!(repaired, "repair must write an explicit DENY on the file");

    // Verify AFTER repair: real Windows `AccessCheck` now actually DENIES READ!
    assert!(
        !current_process_access_check(&file, FILE_READ_DATA)?,
        "postcondition: Windows AccessCheck must actually deny read after repair"
    );

    // Verify via GetNamedSecurityInfoW (owner READ_CONTROL) that the post-repair
    // DACL satisfies the permanent-deny invariant.
    let mut p_dacl: *mut super::ACL = std::ptr::null_mut();
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let code = unsafe {
        windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW(
            to_wide(&file).as_ptr(),
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut p_dacl,
            std::ptr::null_mut(),
            &mut p_sd,
        )
    };
    assert_eq!(code, 0, "GetNamedSecurityInfoW post-repair failed: {code}");
    let covered_after = unsafe {
        super::dacl_has_propagating_deny_covering(
            p_dacl,
            auth_users_sid.as_ptr(),
            mask,
            /*container*/ false,
        )
    };
    if !p_sd.is_null() {
        unsafe { LocalFree(p_sd as HLOCAL) };
    }
    assert!(covered_after?, "repaired file must satisfy permanent deny check");

    // Clean up explicit denies so `temp` removal cannot be blocked.
    let _ = unsafe { super::revoke_ace(&file, auth_users_sid.as_ptr()) };
    let _ = unsafe { super::revoke_ace(&dir, auth_users_sid.as_ptr()) };
    Ok(())
}

/// Non-canonical DACL with an explicit ALLOW before an explicit DENY for the
/// same SID must not count as covered; repair must consolidate the explicit
/// DENY ahead of all ALLOW ACEs and become idempotent on the second pass.
#[test]
fn non_canonical_explicit_allow_before_explicit_deny_is_reordered() -> anyhow::Result<()> {
    use windows_sys::Win32::Security::AddAccessAllowedAce;
    use windows_sys::Win32::Security::AddAccessDeniedAce;
    use windows_sys::Win32::Security::InitializeAcl;
    use windows_sys::Win32::Security::InitializeSecurityDescriptor;
    use windows_sys::Win32::Security::SetSecurityDescriptorDacl;

    const ACL_REVISION: u32 = 2;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    let temp = tempfile::tempdir()?;
    let file = temp.path().join("sandbox_users.json");
    std::fs::write(&file, b"credentials")?;

    let owner_name = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    let owner_sid = crate::winutil::resolve_sid(&owner_name)?;
    let owner_str = crate::winutil::string_from_sid_bytes(&owner_sid).map_err(anyhow::Error::msg)?;
    let owner = LocalSid::from_string(&owner_str)?;
    let auth = LocalSid::from_string("S-1-5-21-10-20-30-83")?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::DELETE;

    // Build a non-canonical DACL: Explicit ALLOW auth BEFORE Explicit DENY auth.
    let mut acl_buf = vec![0_u8; 512];
    let acl_ptr = acl_buf.as_mut_ptr().cast::<super::ACL>();
    let mut sd_buf = [0_u64; 16];
    let sd_ptr = sd_buf.as_mut_ptr().cast::<c_void>();
    unsafe {
        assert_ne!(InitializeAcl(acl_ptr, acl_buf.len() as u32, ACL_REVISION), 0);
        assert_ne!(
            AddAccessAllowedAce(acl_ptr, ACL_REVISION, super::FILE_ALL_ACCESS, owner.as_ptr()),
            0
        );
        assert_ne!(
            AddAccessAllowedAce(acl_ptr, ACL_REVISION, super::FILE_GENERIC_READ, auth.as_ptr()),
            0
        );
        assert_ne!(
            AddAccessDeniedAce(acl_ptr, ACL_REVISION, mask, auth.as_ptr()),
            0
        );
        assert_ne!(InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION), 0);
        assert_ne!(SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0), 0);
        assert_ne!(
            SetFileSecurityW(
                to_wide(&file).as_ptr(),
                DACL_SECURITY_INFORMATION,
                sd_ptr,
            ),
            0
        );
    }

    let covered_before = unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(&file)?;
        let covered = super::dacl_has_propagating_deny_covering(
            dacl,
            auth.as_ptr(),
            mask,
            /*container*/ false,
        );
        LocalFree(descriptor as HLOCAL);
        covered?
    };
    assert!(
        !covered_before,
        "non-canonical explicit ALLOW before explicit DENY must not count as covered"
    );

    let repaired =
        unsafe { super::ensure_deny_mask_ace_with_inheritance(&file, auth.as_ptr(), mask) }?;
    assert!(repaired, "repair must reorder explicit DENY ahead of ALLOW");

    let second =
        unsafe { super::ensure_deny_mask_ace_with_inheritance(&file, auth.as_ptr(), mask) }?;
    assert!(!second, "reordered DACL must be idempotent");
    Ok(())
}

/// Refuses to follow a reparse point (directory junction) and leaves the
/// target directory's DACL completely untouched.
#[test]
fn ensure_deny_rejects_reparse_point_without_touching_target() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let target = temp.path().join("outside-target");
    let junction = temp.path().join("junction-escape");
    std::fs::create_dir(&target)?;
    assert!(
        std::process::Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .expect("spawn mklink")
            .status
            .success(),
        "junction creation failed"
    );

    let before = acl_snapshot(&target);
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-82")?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::DELETE;
    let err = unsafe { super::ensure_deny_mask_ace_with_inheritance(&junction, sid.as_ptr(), mask) }
        .expect_err("reparse point must be rejected");
    assert!(
        format!("{err:#}").contains("reparse point"),
        "unexpected error: {err:#}"
    );
    assert_eq!(
        acl_snapshot(&target),
        before,
        "target outside the junction must remain untouched"
    );
    Ok(())
}

/// A conditional ALLOW ACE (`ACCESS_ALLOWED_CALLBACK_ACE_TYPE`) placed ahead of
/// an inherited DENY can grant read at runtime in Windows. Verification must
/// reject it as uncovered, repair must prepend an explicit DENY ahead of it,
/// and real Windows `AccessCheck` must then deny reading.
///
/// Crucially, the test installs NO ordinary explicit ALLOW ahead of the
/// inherited DENY (not even for the owner), and checks a `(1 == 0)` negative
/// control first so the conditional ALLOW is proven to be the sole source of
/// read access both in Windows `AccessCheck` and in `dacl_has_propagating_deny_covering`.
#[test]
fn conditional_allow_ahead_of_inherited_deny_is_rejected_and_repaired() -> anyhow::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;

    let temp = tempfile::tempdir()?;
    let dir = temp.path().join(".sandbox-secrets");
    std::fs::create_dir(&dir)?;
    let negative_file = dir.join("negative_control.json");
    let file = dir.join("sandbox_users.json");
    std::fs::write(&negative_file, b"secret")?;
    std::fs::write(&file, b"secret")?;

    let auth_users = crate::winutil::resolve_sid("Authenticated Users")?;
    let auth_users_str =
        crate::winutil::string_from_sid_bytes(&auth_users).map_err(anyhow::Error::msg)?;
    let auth_users_sid = LocalSid::from_string(&auth_users_str)?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::FILE_GENERIC_EXECUTE;

    let apply_unprotected_sddl = |target: &Path, sddl: &str| {
        let mut sd = std::ptr::null_mut();
        unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    to_wide(sddl).as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                ),
                0,
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                windows_sys::Win32::Foundation::GetLastError()
            );
            let set = SetFileSecurityW(
                to_wide(target).as_ptr(),
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            );
            LocalFree(sd as HLOCAL);
            assert_ne!(set, 0, "apply SDDL `{sddl}` on {}", target.display());
        }
    };

    // 1. Install ONLY a conditional ALLOW on each file (no explicit owner
    //    ALLOW): `(Not_Member_of{SID(AU)})` (false for our token) on
    //    `negative_file` and `(Member_of{SID(AU)})` (true for our token) on
    //    `file`.
    apply_unprotected_sddl(
        &negative_file,
        "D:AI(XA;;FR;;;AU;(Not_Member_of{SID(AU)}))",
    );
    apply_unprotected_sddl(&file, "D:AI(XA;;FR;;;AU;(Member_of{SID(AU)}))");

    // 2. Seed an inheritable DENY for `Authenticated Users` on `.sandbox-secrets`
    //    once so both files inherit the DENY behind their conditional ALLOW.
    seed_deny_with_flags(
        &dir,
        auth_users_sid.as_ptr(),
        mask,
        super::CONTAINER_INHERIT_ACE | super::OBJECT_INHERIT_ACE,
    )?;

    // Negative control: with condition `(Not_Member_of{SID(AU)})` and no
    // explicit owner allow, real Windows `AccessCheck` MUST deny read, proving
    // no other ACE grants read ahead of the inherited DENY.
    assert!(
        !current_process_access_check(&negative_file, FILE_READ_DATA)?,
        "negative control: with false condition and no explicit owner allow, AccessCheck must deny read"
    );

    // Precondition: real Windows `AccessCheck` grants read on `file` SOLELY
    // because of the conditional ALLOW `(XA;;FR;;;AU;(Member_of{SID(AU)}))`
    // ahead of the inherited DENY.
    assert!(
        current_process_access_check(&file, FILE_READ_DATA)?,
        "precondition: conditional ALLOW (Member_of{{SID(AU)}}) ahead of inherited DENY must grant read in Windows"
    );

    let covered_before = unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(&file)?;
        let covered = super::dacl_has_propagating_deny_covering(
            dacl,
            auth_users_sid.as_ptr(),
            mask,
            /*container*/ false,
        );
        LocalFree(descriptor as HLOCAL);
        covered?
    };
    assert!(
        !covered_before,
        "conditional ALLOW ahead of inherited DENY must not count as read-denied"
    );

    // 4. Repair must place an explicit unconditional DENY ahead of the
    //    conditional ALLOW.
    let repaired = unsafe {
        super::ensure_deny_mask_ace_with_inheritance(&file, auth_users_sid.as_ptr(), mask)
    }?;
    assert!(repaired, "repair must write an explicit DENY ahead of conditional ALLOW");

    // Postcondition: real Windows `AccessCheck` now denies reading.
    assert!(
        !current_process_access_check(&file, FILE_READ_DATA)?,
        "postcondition: Windows AccessCheck must deny read after repair"
    );

    // Verify via GetNamedSecurityInfoW (owner READ_CONTROL, since Authenticated
    // Users now denies FILE_READ_ATTRIBUTES to our own process) that the
    // repaired DACL satisfies the permanent-deny invariant.
    let mut p_dacl: *mut super::ACL = std::ptr::null_mut();
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let code = unsafe {
        windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW(
            to_wide(&file).as_ptr(),
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut p_dacl,
            std::ptr::null_mut(),
            &mut p_sd,
        )
    };
    assert_eq!(code, 0, "GetNamedSecurityInfoW post-repair failed: {code}");
    let covered_after = unsafe {
        super::dacl_has_propagating_deny_covering(
            p_dacl,
            auth_users_sid.as_ptr(),
            mask,
            /*container*/ false,
        )
    };
    if !p_sd.is_null() {
        unsafe { LocalFree(p_sd as HLOCAL) };
    }
    assert!(
        covered_after?,
        "repaired file with conditional ALLOW after explicit DENY must satisfy permanent deny check"
    );

    let _ = unsafe { super::revoke_ace(&file, auth_users_sid.as_ptr()) };
    let _ = unsafe { super::revoke_ace(&dir, auth_users_sid.as_ptr()) };

    // 5. Verify idempotency on a dedicated test SID in its own directory,
    //    again with ONLY the conditional ALLOW ahead of the inherited DENY.
    let idem_dir = temp.path().join("idempotent-dir");
    std::fs::create_dir(&idem_dir)?;
    let test_sid_str = "S-1-5-21-10-20-30-84";
    let test_sid = LocalSid::from_string(test_sid_str)?;
    let idem_file = idem_dir.join("idempotent.json");
    std::fs::write(&idem_file, b"secret")?;
    let idem_sddl = "D:AI(XA;;FR;;;AU;(Member_of{SID(AU)}))";
    apply_unprotected_sddl(&idem_file, idem_sddl);
    seed_deny_with_flags(
        &idem_dir,
        test_sid.as_ptr(),
        mask,
        super::CONTAINER_INHERIT_ACE | super::OBJECT_INHERIT_ACE,
    )?;
    assert!(
        unsafe { super::ensure_deny_mask_ace_with_inheritance(&idem_file, test_sid.as_ptr(), mask) }?,
        "first pass must repair conditional ALLOW ahead of inherited DENY"
    );
    assert!(
        !unsafe {
            super::ensure_deny_mask_ace_with_inheritance(&idem_file, test_sid.as_ptr(), mask)
        }?,
        "second pass must be idempotent once explicit DENY precedes conditional ALLOW"
    );
    Ok(())
}

/// Writing a directory's permanent deny via `ensure_deny_mask_ace_on_handle`
/// must NOT auto-propagate to existing (or concurrently raced) children, while
/// newly created children inside the directory must still inherit the `OI|CI`
/// deny at birth.
#[test]
fn ensure_deny_on_directory_handle_does_not_propagate_to_existing_children_but_new_children_inherit()
-> anyhow::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
    use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;

    let temp = tempfile::tempdir()?;
    let dir = temp.path().join(".sandbox-secrets");
    std::fs::create_dir(&dir)?;
    let existing = dir.join("existing.txt");
    let outside = temp.path().join("outside-raced.txt");
    let raced_link = dir.join("raced-hardlink.txt");
    std::fs::write(&existing, b"existing")?;
    std::fs::write(&outside, b"outside")?;
    std::fs::hard_link(&outside, &raced_link)?;

    let existing_before = acl_snapshot(&existing);
    let outside_before = acl_snapshot(&outside);

    let sid = LocalSid::from_string("S-1-5-21-10-20-30-85")?;
    let mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_WRITE | super::DELETE;
    let dir_file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&dir)?;

    let wrote = unsafe {
        super::ensure_deny_mask_ace_on_handle(
            dir_file.as_raw_handle() as HANDLE,
            &dir,
            sid.as_ptr(),
            mask,
            /*container*/ true,
        )
    }?;
    assert!(wrote, "directory must gain explicit OI|CI deny");
    assert!(
        directory_has_propagating_deny(&dir, sid.as_ptr(), mask)?,
        "directory must satisfy permanent deny invariant"
    );
    assert_eq!(
        acl_snapshot(&existing),
        existing_before,
        "existing child DACL must not be mutated by directory DACL write"
    );
    assert_eq!(
        acl_snapshot(&outside),
        outside_before,
        "concurrently raced hard-linked outside file must not be mutated by directory DACL write"
    );

    let newly_created = dir.join("newly_created.json");
    std::fs::write(&newly_created, b"fresh")?;
    let new_covered = unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(&newly_created)?;
        let covered =
            super::dacl_has_propagating_deny_covering(dacl, sid.as_ptr(), mask, /*container*/ false);
        LocalFree(descriptor as HLOCAL);
        covered?
    };
    assert!(
        new_covered,
        "new children created after non-propagating directory write must still inherit OI|CI deny"
    );
    Ok(())
}

/// If a blocking DENY arrives between initial inspection and the baseline write
/// handle open, `grant_baseline_read_ace_preserving_denies` must detect it on
/// the write handle and abort without writing an explicit ALLOW.
#[test]
fn grant_baseline_read_ace_rechecks_deny_on_write_handle_without_writing() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = temp.path().join("parent");
    let root = parent.join("read-root");
    std::fs::create_dir_all(&root)?;

    let authorized = LocalSid::from_string("S-1-5-21-10-20-30-77")?;
    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98")?;
    let concurrent_deny = LocalSid::from_string("S-1-5-21-10-20-30-112")?;
    unsafe { super::add_deny_read_ace(&parent, concurrent_deny.as_ptr()) }?;

    let before = acl_snapshot(&root);
    let err = unsafe {
        super::grant_baseline_read_ace_preserving_denies(
            &root,
            authorized.as_ptr(),
            &[absent_builtin.as_ptr()],
            &[],
            super::FILE_GENERIC_READ | super::FILE_GENERIC_EXECUTE,
        )
    }
    .expect_err("write handle re-check must refuse to write allow over a blocking deny");
    assert!(
        format!("{err:#}").contains("blocking deny on write handle"),
        "unexpected error: {err:#}"
    );
    assert_eq!(
        acl_snapshot(&root),
        before,
        "root DACL must stay untouched when write handle sees a blocking deny"
    );
    Ok(())
}

/// Handles opened through different path spellings to the same directory share
/// the same per-object ACL lock key, and holding the lock blocks a concurrent
/// `add_deny_read_ace` until the lock is released.
#[test]
fn object_acl_lock_keys_same_object_and_serializes_threads() -> anyhow::Result<()> {
    use crate::object_acl_lock::ObjectAclLock;
    use crate::object_acl_lock::object_lock_key_from_handle;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

    let temp = tempfile::tempdir()?;
    let root = temp.path().join("SharedRoot");
    let sibling = temp.path().join("OtherRoot");
    std::fs::create_dir(&root)?;
    std::fs::create_dir(&sibling)?;
    let alt_spelling = temp.path().join("sharedroot");

    let open_read = |p: &std::path::Path| {
        OpenOptions::new()
            .access_mode(READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(p)
    };
    let h1 = open_read(&root)?;
    let h2 = open_read(&alt_spelling)?;
    let h3 = open_read(&sibling)?;
    let k1 = object_lock_key_from_handle(h1.as_raw_handle() as HANDLE, &root);
    assert_eq!(
        k1,
        object_lock_key_from_handle(h2.as_raw_handle() as HANDLE, &alt_spelling),
        "case-variant path aliases to the same directory must share the same lock key"
    );
    assert_ne!(
        k1,
        object_lock_key_from_handle(h3.as_raw_handle() as HANDLE, &sibling),
        "distinct directories must have distinct lock keys"
    );
    assert!(
        crate::object_acl_lock::object_lock_mutex_name(&k1).starts_with(r"Global\"),
        "per-object ACL mutex must live in the cross-session Global\\ namespace"
    );

    let lock = ObjectAclLock::acquire(h1.as_raw_handle() as HANDLE, &root)?;
    let deny_finished = Arc::new(AtomicBool::new(false));
    let deny_finished_bg = Arc::clone(&deny_finished);
    let root_bg = alt_spelling;
    let join = std::thread::spawn(move || -> anyhow::Result<bool> {
        let deny_sid = LocalSid::from_string("S-1-5-21-10-20-30-116")?;
        let added = unsafe { super::add_deny_read_ace(&root_bg, deny_sid.as_ptr()) }?;
        deny_finished_bg.store(true, Ordering::SeqCst);
        Ok(added)
    });

    std::thread::sleep(Duration::from_millis(120));
    assert!(
        !deny_finished.load(Ordering::SeqCst),
        "add_deny_read_ace must wait while another thread holds the object ACL lock"
    );
    drop(lock);
    assert!(
        join.join().expect("join deny thread")?,
        "add_deny_read_ace must succeed once the object ACL lock is released"
    );
    assert!(deny_finished.load(Ordering::SeqCst));
    Ok(())
}

/// Racing `grant_baseline_read_ace_preserving_denies` against `add_deny_read_ace`
/// on the same shared read root must never let a whole-DACL write overwrite a
/// concurrently added DENY ACE.
#[test]
fn concurrent_baseline_grant_and_deny_read_never_clobber_deny() -> anyhow::Result<()> {
    use std::sync::Arc;
    use std::sync::Barrier;

    let temp = tempfile::tempdir()?;
    for iter in 0..25 {
        let root = temp.path().join(format!("raced-shared-root-{iter}"));
        std::fs::create_dir(&root)?;

        let barrier = Arc::new(Barrier::new(2));
        let b_grant = Arc::clone(&barrier);
        let b_deny = Arc::clone(&barrier);
        let root_grant = root.clone();
        let root_deny = root.clone();

        let t_grant = std::thread::spawn(move || -> anyhow::Result<bool> {
            let authorized = LocalSid::from_string("S-1-5-21-10-20-30-77")?;
            let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98")?;
            b_grant.wait();
            let wrote = unsafe {
                super::grant_baseline_read_ace_preserving_denies(
                    &root_grant,
                    authorized.as_ptr(),
                    &[absent_builtin.as_ptr()],
                    &[],
                    super::FILE_GENERIC_READ | super::FILE_GENERIC_EXECUTE,
                )
            }?
            .is_some();
            Ok(wrote)
        });

        let t_deny = std::thread::spawn(move || -> anyhow::Result<bool> {
            let concurrent_deny = LocalSid::from_string("S-1-5-21-10-20-30-117")?;
            b_deny.wait();
            unsafe { super::add_deny_read_ace(&root_deny, concurrent_deny.as_ptr()) }
        });

        let grant_res = t_grant.join().expect("join grant thread");
        let deny_res = t_deny.join().expect("join deny thread")?;
        assert!(deny_res, "deny write must succeed on iteration {iter}");

        let authorized = LocalSid::from_string("S-1-5-21-10-20-30-77")?;
        let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98")?;
        let concurrent_deny = LocalSid::from_string("S-1-5-21-10-20-30-117")?;

        let deny_mask = unsafe {
            let (dacl, descriptor) = super::fetch_dacl_handle(&root)?;
            let mask = super::dacl_effective_deny_mask_for_sid(dacl, concurrent_deny.as_ptr())?;
            LocalFree(descriptor as HLOCAL);
            mask
        };
        assert_ne!(
            deny_mask & super::FILE_GENERIC_READ,
            0,
            "concurrent DENY ACE was clobbered on iteration {iter} (grant_res={grant_res:?})"
        );

        let inspection = unsafe {
            super::inspect_baseline_read_root(
                &root,
                authorized.as_ptr(),
                &[absent_builtin.as_ptr()],
                &[],
                super::FILE_GENERIC_READ | super::FILE_GENERIC_EXECUTE,
            )
        }?;
        assert!(
            inspection.other_has_deny && !inspection.effective_access_satisfied,
            "concurrent DENY ACE must still block effective access on iteration {iter}: {inspection:?}"
        );
    }
    Ok(())
}

/// `BaselineAllowRollback` keeps `ObjectAclLock` held until dropped (blocking
/// concurrent writers on other threads across the outer post-check/rollback
/// window) and `rollback_baseline_read_ace` undoes only the bits it added.
#[test]
fn baseline_grant_rollback_holds_lock_until_dropped_and_undoes_only_own_delta() -> anyhow::Result<()>
{
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;

    let temp = tempfile::tempdir()?;
    let root = temp.path().join("delta-rollback-root");
    std::fs::create_dir(&root)?;

    let authorized = LocalSid::from_string("S-1-5-21-10-20-30-77")?;
    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98")?;
    let rx_mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_EXECUTE;

    let rollback = unsafe {
        super::grant_baseline_read_ace_preserving_denies(
            &root,
            authorized.as_ptr(),
            &[absent_builtin.as_ptr()],
            &[],
            rx_mask,
        )?
    }
    .expect("expected baseline grant to write and return rollback guard");

    // While `rollback` is alive, another thread must wait for the object lock.
    let bg_finished = Arc::new(AtomicBool::new(false));
    let bg_finished_clone = Arc::clone(&bg_finished);
    let root_bg = root.clone();
    let join = std::thread::spawn(move || -> anyhow::Result<bool> {
        let concurrent_deny = LocalSid::from_string("S-1-5-21-10-20-30-118")?;
        let added = unsafe { super::add_deny_read_ace(&root_bg, concurrent_deny.as_ptr()) }?;
        bg_finished_clone.store(true, Ordering::SeqCst);
        Ok(added)
    });
    std::thread::sleep(Duration::from_millis(120));
    assert!(
        !bg_finished.load(Ordering::SeqCst),
        "BaselineAllowRollback must keep the per-object ACL lock held until dropped"
    );

    // Simulate a same-SID concurrent write grant merged into the OI|CI ACE on
    // the same thread (reentrant lock); rollback must strip ONLY RX bits.
    unsafe {
        super::grant_allow_mask_aces_preserving_denies(
            &root,
            &[authorized.as_ptr()],
            FILE_WRITE_DATA,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )?;
        super::rollback_baseline_read_ace(&rollback, authorized.as_ptr())?;
    }
    drop(rollback);

    assert!(
        join.join().expect("join background deny thread")?,
        "background writer must proceed once BaselineAllowRollback releases the lock"
    );
    assert!(bg_finished.load(Ordering::SeqCst));
    assert!(
        !super::path_mask_allows(&root, &[authorized.as_ptr()], rx_mask, false)?,
        "rollback must strip the RX bits added by baseline grant"
    );
    assert!(
        super::path_mask_allows(&root, &[authorized.as_ptr()], FILE_WRITE_DATA, true)?,
        "rollback must preserve concurrently merged disjoint ALLOW bits for the same SID"
    );
    Ok(())
}

/// Holding `ObjectAclLock` on a parent directory must serialize concurrent
/// DACL writes on its child items on the same volume so `SE_FILE_OBJECT`
/// inheritance propagation cannot interleave with child DACL edits.
#[test]
fn object_acl_lock_on_parent_serializes_concurrent_child_write() -> anyhow::Result<()> {
    use crate::object_acl_lock::ObjectAclLock;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

    let temp = tempfile::tempdir()?;
    let parent = temp.path().join("ParentDir");
    std::fs::create_dir(&parent)?;
    let child = parent.join("child.txt");
    std::fs::write(&child, b"secret")?;

    let parent_handle = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&parent)?;
    let lock = ObjectAclLock::acquire(parent_handle.as_raw_handle() as HANDLE, &parent)?;

    let child_finished = Arc::new(AtomicBool::new(false));
    let child_finished_bg = Arc::clone(&child_finished);
    let child_bg = child.clone();
    let join = std::thread::spawn(move || -> anyhow::Result<bool> {
        let deny_sid = LocalSid::from_string("S-1-5-21-10-20-30-119")?;
        let added = unsafe { super::add_deny_read_ace(&child_bg, deny_sid.as_ptr()) }?;
        child_finished_bg.store(true, Ordering::SeqCst);
        Ok(added)
    });

    std::thread::sleep(Duration::from_millis(120));
    assert!(
        !child_finished.load(Ordering::SeqCst),
        "child DACL write must wait while parent propagation lock is held"
    );
    drop(lock);
    assert!(
        join.join().expect("join child write thread")?,
        "child DACL write must succeed once parent lock is released"
    );
    assert!(child_finished.load(Ordering::SeqCst));
    Ok(())
}

/// Racing a propagating `SE_FILE_OBJECT` parent directory write against a
/// concurrent child DACL write must preserve both the propagated inherited ACE
/// and the child's explicit ACE.
#[test]
fn concurrent_parent_propagation_and_child_dacl_write_preserve_both_aces() -> anyhow::Result<()> {
    use std::sync::Arc;
    use std::sync::Barrier;

    let temp = tempfile::tempdir()?;
    let rx_mask = super::FILE_GENERIC_READ | super::FILE_GENERIC_EXECUTE;

    for iter in 0..15 {
        let parent = temp.path().join(format!("prop-parent-{iter}"));
        std::fs::create_dir(&parent)?;
        let child = parent.join("child.txt");
        std::fs::write(&child, b"payload")?;

        let barrier = Arc::new(Barrier::new(2));
        let b_parent = Arc::clone(&barrier);
        let b_child = Arc::clone(&barrier);
        let parent_dir = parent.clone();
        let child_file = child.clone();

        let t_parent = std::thread::spawn(move || -> anyhow::Result<bool> {
            let parent_sid = LocalSid::from_string("S-1-5-21-10-20-30-120")?;
            b_parent.wait();
            unsafe {
                super::ensure_allow_mask_aces_with_inheritance(
                    &parent_dir,
                    &[parent_sid.as_ptr()],
                    rx_mask,
                    super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
                )
            }
        });

        let t_child = std::thread::spawn(move || -> anyhow::Result<bool> {
            let child_deny_sid = LocalSid::from_string("S-1-5-21-10-20-30-121")?;
            b_child.wait();
            unsafe { super::add_deny_read_ace(&child_file, child_deny_sid.as_ptr()) }
        });

        assert!(
            t_parent.join().expect("join parent propagation thread")?,
            "parent propagation write must succeed on iteration {iter}"
        );
        assert!(
            t_child.join().expect("join child write thread")?,
            "child deny write must succeed on iteration {iter}"
        );

        let parent_sid = LocalSid::from_string("S-1-5-21-10-20-30-120")?;
        let child_deny_sid = LocalSid::from_string("S-1-5-21-10-20-30-121")?;
        let child_deny_mask = unsafe {
            let (dacl, descriptor) = super::fetch_dacl_handle(&child)?;
            let mask = super::dacl_effective_deny_mask_for_sid(dacl, child_deny_sid.as_ptr())?;
            LocalFree(descriptor as HLOCAL);
            mask
        };
        assert_ne!(
            child_deny_mask & super::FILE_GENERIC_READ,
            0,
            "child explicit DENY ACE was lost on iteration {iter}"
        );
        assert!(
            super::path_mask_allows(&child, &[parent_sid.as_ptr()], rx_mask, true)?,
            "parent propagated ALLOW ACE was lost on child on iteration {iter}"
        );
    }
    Ok(())
}
