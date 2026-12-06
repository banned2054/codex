use super::DELETE;
use super::DaclInheritance;
use super::FILE_GENERIC_EXECUTE;
use super::FILE_GENERIC_READ;
use super::FILE_GENERIC_WRITE;
use super::GRANT_ACCESS;
use super::Payload;
use super::SETUP_VERSION;
use super::SetupMode;
use super::SetupRuntime;
use super::WRITE_DAC;
use super::convert_string_sid_to_sid;
use super::lock_sandbox_bin_dir;
use super::lock_sandbox_dir;
use super::resolve_sid;
use super::sid_bytes_to_psid;
use crate::ensure_allow_write_aces;
use crate::extract_setup_failure;
use crate::path_mask_allows;
use crate::read_setup_error_report;
use crate::workspace_write_cap_sid_for_root;
use crate::write_setup_error_report;
use pretty_assertions::assert_eq;
use std::fs;
use windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;

#[test]
fn bin_lock_report_retains_native_open_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut payload: Payload =
        serde_json::from_value(super::tests::payload_json()).expect("fixture payload");
    // The no-reparse open cannot create a bin whose parent does not exist.
    // It fails before resolving account SIDs or changing any permissions.
    payload.codex_home = temp.path().join("missing-home");
    payload.mode = SetupMode::ProvisionOnly;
    let bin = super::sandbox_bin_dir(&payload.codex_home);
    let error = lock_sandbox_bin_dir(&payload, &[]).expect_err("missing bin parent");
    let failure = extract_setup_failure(&error).expect("structured lock failure");
    let expected = crate::SetupFailure::new(
        crate::SetupErrorCode::HelperSandboxLockFailed,
        format!(
            "lock sandbox bin dir {0} failed: open directory {0}: NtCreateFile: {1}",
            bin.display(),
            std::io::Error::from_raw_os_error(ERROR_PATH_NOT_FOUND as i32),
        ),
    );
    assert_eq!(failure, &expected);

    write_setup_error_report(
        temp.path(),
        &crate::SetupErrorReport {
            code: failure.code,
            message: failure.message.clone(),
        },
    )
    .expect("write structured failure");
    let report = read_setup_error_report(temp.path())
        .expect("read structured failure")
        .expect("failure report");
    assert_eq!(crate::SetupFailure::from_report(report), expected);
    assert!(!payload.codex_home.exists());
}

#[test]
fn provision_only_locks_plain_directory_via_handle() {
    let temp = tempfile::tempdir().expect("tempdir");
    let sandbox_bin = temp.path().join(".sandbox-bin");
    let real_user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    let real_sid = resolve_sid(&real_user).expect("resolve real user SID");

    lock_sandbox_dir(
        &sandbox_bin,
        &real_user,
        &real_sid,
        GRANT_ACCESS,
        FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
        DaclInheritance::Protected,
        SetupMode::ProvisionOnly,
    )
    .expect("lock sandbox bin via no-reparse handle");

    assert!(sandbox_bin.is_dir());
}

#[test]
fn lock_sandbox_dir_blocks_inherited_write_for_runner_files() {
    for setup_mode in [SetupMode::Full, SetupMode::ProvisionOnly] {
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = temp.path().join("workspace");
        let sandbox_bin = workspace.join(".sandbox-bin");
        fs::create_dir(&workspace).expect("create workspace");

        let workspace_sid = workspace_write_cap_sid_for_root(temp.path(), temp.path(), temp.path())
            .expect("workspace SID");
        let workspace_psid =
            unsafe { convert_string_sid_to_sid(&workspace_sid).expect("convert workspace SID") };
        let sandbox_group_sid =
            resolve_sid("Authenticated Users").expect("resolve sandbox group SID");
        let sandbox_group_psid =
            sid_bytes_to_psid(&sandbox_group_sid).expect("convert sandbox group SID");
        unsafe { ensure_allow_write_aces(&workspace, &[workspace_psid]) }
            .expect("grant inherited workspace write access");

        fs::create_dir(&sandbox_bin).expect("create sandbox bin");
        let existing_runner = sandbox_bin.join("existing-runner.exe");
        fs::write(&existing_runner, b"existing").expect("create existing runner");
        assert!(
            path_mask_allows(
                &existing_runner,
                &[workspace_psid],
                FILE_GENERIC_WRITE | DELETE,
                /*require_all_bits*/ true,
            )
            .expect("check inherited runner write and delete access")
        );

        let real_user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
        let payload = Payload {
            version: SETUP_VERSION,
            offline_username: String::new(),
            online_username: String::new(),
            codex_home: workspace.clone(),
            command_cwd: workspace.clone(),
            read_roots: Vec::new(),
            write_roots: Vec::new(),
            deny_read_paths: Vec::new(),
            deny_write_paths: Vec::new(),
            authorized_read_paths: Vec::new(),
            proxy_ports: Vec::new(),
            allow_local_binding: false,
            allow_tcp_loopback: false,
            otel: None,
            real_user,
            user_profile: None,
            mode: setup_mode,
            runtime: SetupRuntime::Legacy,
            refresh_only: false,
        };
        lock_sandbox_bin_dir(&payload, &sandbox_group_sid).expect("lock sandbox bin");
        let real_sid = resolve_sid(&payload.real_user).expect("resolve real owner SID");
        let real_psid = sid_bytes_to_psid(&real_sid).expect("convert real owner SID");
        assert!(
            path_mask_allows(
                &sandbox_bin,
                &[real_psid],
                WRITE_DAC,
                /*require_all_bits*/ true
            )
            .expect("owner ACE permits refreshing the bin DACL")
        );
        assert!(
            !path_mask_allows(
                &sandbox_bin,
                &[sandbox_group_psid],
                WRITE_DAC,
                /*require_all_bits*/ true,
            )
            .expect("sandbox cannot change the bin DACL")
        );
        let new_runner = sandbox_bin.join("new-runner.exe");
        fs::write(&new_runner, b"new").expect("create new runner");

        for path in [&sandbox_bin, &existing_runner, &new_runner] {
            assert!(
                !path_mask_allows(
                    path,
                    &[workspace_psid],
                    FILE_GENERIC_WRITE | DELETE,
                    /*require_all_bits*/ false,
                )
                .expect("check protected path write and delete access")
            );
            assert!(
                path_mask_allows(
                    path,
                    &[sandbox_group_psid],
                    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                    /*require_all_bits*/ true,
                )
                .expect("check protected path read and execute access")
            );
        }

        unsafe {
            LocalFree(real_psid as HLOCAL);
            LocalFree(workspace_psid as HLOCAL);
            LocalFree(sandbox_group_psid as HLOCAL);
        }
    }
}

#[test]
fn authorized_read_survives_reapproval_and_restores_deny_each_time() -> anyhow::Result<()> {
    use windows_sys::Win32::Foundation as win;

    use super::reconcile_authorized_read_acls;
    use crate::acl::dacl_has_read_deny_for_sid;
    use crate::acl::fetch_dacl_handle;
    use crate::token::LocalSid;

    let principal_sid = "S-1-5-21-10-20-30-44";
    let group = LocalSid::from_string(principal_sid)?;
    let group_psid = group.as_ptr();
    let rx_mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

    let home = tempfile::tempdir()?;
    fs::create_dir_all(crate::setup::sandbox_dir(home.path()))?;
    let approved = home.path().join("approved");
    let unapproved = home.path().join("unapproved");
    fs::create_dir(&approved)?;
    fs::create_dir(&unapproved)?;
    let approved_file = approved.join("fixture.txt");
    fs::write(&approved_file, b"approved fixture")?;

    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(home.path());
    value["deny_read_paths"] = serde_json::json!([approved, unapproved]);
    let mut payload: Payload = serde_json::from_value(value)?;
    let has_deny = |path: &std::path::Path| -> anyhow::Result<bool> {
        unsafe {
            let (dacl, descriptor) = fetch_dacl_handle(path)?;
            let denied = dacl_has_read_deny_for_sid(dacl, group_psid);
            win::LocalFree(descriptor as win::HLOCAL);
            Ok(denied)
        }
    };

    for cycle in 1..=2 {
        payload.authorized_read_paths = vec![approved.clone()];
        reconcile_authorized_read_acls(&payload, principal_sid, group_psid)?;
        for path in [&approved, &approved_file] {
            let allowed = path_mask_allows(path, &[group_psid], rx_mask, true)?;
            let denied = has_deny(path)?;
            assert!(
                allowed && !denied,
                "cycle {cycle}: {} must retain its approved grant (allow={allowed}, deny={denied})",
                path.display()
            );
        }
        assert!(has_deny(&unapproved)?);

        payload.authorized_read_paths.clear();
        reconcile_authorized_read_acls(&payload, principal_sid, group_psid)?;
        for path in [&approved, &approved_file] {
            assert!(has_deny(path)?, "cycle {cycle}: the deny must be restored");
            assert!(
                !path_mask_allows(path, &[group_psid], rx_mask, false)?,
                "cycle {cycle}: the temporary grant must be gone"
            );
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Baseline approved-read grants: skip when the built-in principals already
// carry the ordinary RX face.
// ---------------------------------------------------------------------------

fn dacl_bytes(path: &std::path::Path) -> (u16, Vec<u8>) {
    use std::ffi::c_void;
    use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
    use windows_sys::Win32::Security::AclSizeInformation;
    use windows_sys::Win32::Security::GetAclInformation;
    use windows_sys::Win32::Security::GetSecurityDescriptorControl;

    unsafe {
        let (acl, descriptor) = crate::fetch_dacl_handle(path).expect("read ACL");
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
        let bytes =
            std::slice::from_raw_parts(acl.cast::<u8>(), info.AclBytesInUse as usize).to_vec();
        LocalFree(descriptor as HLOCAL);
        (control, bytes)
    }
}

fn baseline_payload(home: &std::path::Path, roots: Vec<std::path::PathBuf>) -> Payload {
    let mut payload: Payload =
        serde_json::from_value(super::tests::payload_json()).expect("fixture payload");
    payload.codex_home = home.to_path_buf();
    payload.read_roots = roots;
    payload.authorized_read_paths = vec![home.join("approved")];
    payload
}

fn authorized_test_psid() -> crate::token::LocalSid {
    crate::token::LocalSid::from_string("S-1-5-21-10-20-30-77").expect("authorized test SID")
}

#[test]
fn baseline_grant_skips_when_builtin_principals_already_allow_read() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("read-root");
    fs::create_dir(&root).expect("create read root");

    let builtin = LocalSid::from_string("S-1-5-32-545").expect("Users SID");
    let authorized = authorized_test_psid();
    // Seed the built-in RX face, exactly what a stock Windows directory has.
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[builtin.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )
    }
    .expect("seed built-in RX ACE");

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect("baseline grant");

    let after = dacl_bytes(&root);
    assert_eq!(before, after, "the authorized group must gain no ACE");
    let text = String::from_utf8_lossy(&log);
    assert!(
        text.contains("already readable to built-in principals"),
        "missing skip log: {text}"
    );
    assert!(
        text.contains("no built-in or authorized-group deny intersection"),
        "the skip log must state the deny precondition: {text}"
    );
    assert!(
        text.contains("satisfied=1 written=0 failed=0"),
        "missing summary: {text}"
    );
}

#[test]
fn baseline_grant_writes_authorized_ace_when_builtin_read_is_missing() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("unreadable-root");
    fs::create_dir(&root).expect("create read root");

    // A principal with no ACE on the root models a root whose built-in read
    // face has been removed; the test never has to rewrite the temp ACL.
    let builtin = LocalSid::from_string("S-1-5-21-10-20-30-98").expect("absent SID");
    let authorized = authorized_test_psid();
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect("baseline grant");

    assert!(
        path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ true,
        )
        .expect("authorized RX check"),
        "the authorized group must receive RX on an unreadable root"
    );
    let text = String::from_utf8_lossy(&log);
    assert!(
        text.contains("granted baseline read ACE"),
        "missing grant log: {text}"
    );
    assert!(
        text.contains("satisfied=0 written=1 failed=0"),
        "missing summary: {text}"
    );
}

#[test]
fn baseline_grant_does_not_skip_when_authorized_group_has_deny() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("denied-root");
    fs::create_dir(&root).expect("create read root");

    let builtin = LocalSid::from_string("S-1-5-32-545").expect("Users SID");
    let authorized = authorized_test_psid();
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[builtin.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )
    }
    .expect("seed built-in RX ACE");
    unsafe { crate::add_deny_read_ace(&root, authorized.as_ptr()) }.expect("seed authorized deny");

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    let err = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect_err("an existing authorized-group policy deny must fail closed");

    // Policy deny must NEVER be overwritten or removed by SET_ACCESS.
    assert_eq!(
        dacl_bytes(&root),
        before,
        "policy deny on read root must be preserved untouched"
    );
    let text = String::from_utf8_lossy(&log);
    assert!(
        !text.contains("already readable to built-in principals")
            && !text.contains("already satisfied")
            && text.contains("preserving policy deny")
            && text.contains("failed=1"),
        "expected policy-deny preservation failure, got err={err:#}, log={text}"
    );
}

#[test]
fn baseline_grant_preserves_authorized_deny_even_with_existing_allow() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("denied-with-allow-root");
    fs::create_dir(&root).expect("create read root");

    let builtin = LocalSid::from_string("S-1-5-32-545").expect("Users SID");
    let authorized = authorized_test_psid();
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[builtin.as_ptr(), authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )
    }
    .expect("seed allow ACEs");
    unsafe { crate::add_deny_read_ace(&root, authorized.as_ptr()) }.expect("seed authorized deny");

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect_err("authorized deny with existing allow must still fail closed");

    assert_eq!(dacl_bytes(&root), before, "deny ACE must stay intact");
    let text = String::from_utf8_lossy(&log);
    assert!(
        !text.contains("already satisfied") && text.contains("failed=1"),
        "must not falsely log satisfied when denied: {text}"
    );
}

#[test]
fn baseline_grant_preserves_inherited_authorized_deny_and_fails_closed() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let parent = temp.path().join("denied-parent");
    let root = parent.join("child-root");
    fs::create_dir_all(&root).expect("create nested read root");

    let builtin = LocalSid::from_string("S-1-5-32-545").expect("Users SID");
    let authorized = authorized_test_psid();
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[builtin.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )
    }
    .expect("seed built-in RX ACE");
    unsafe { crate::add_deny_read_ace(&parent, authorized.as_ptr()) }
        .expect("seed inherited authorized deny");

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect_err("inherited authorized policy deny must fail closed");

    assert_eq!(
        dacl_bytes(&root),
        before,
        "must not write an explicit allow that outranks an inherited policy deny"
    );
}

/// An explicit deny for one of the built-in principals on the root itself
/// cannot be overcome by GRANT_ACCESS for the authorized group; preserve the
/// deny untouched and fail closed.
#[test]
fn baseline_grant_preserves_explicit_builtin_deny_and_fails_closed() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("denied-root");
    fs::create_dir(&root).expect("create read root");

    let builtin = LocalSid::from_string("S-1-5-32-545").expect("Users SID");
    let denied_builtin = LocalSid::from_string("S-1-5-21-10-20-30-99").expect("denied builtin SID");
    let authorized = authorized_test_psid();
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[builtin.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )
    }
    .expect("seed built-in RX ACE");
    unsafe { crate::add_deny_read_ace(&root, denied_builtin.as_ptr()) }
        .expect("seed built-in deny");

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr(), denied_builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect_err("explicit built-in deny on root blocks authorized users");

    assert_eq!(dacl_bytes(&root), before, "explicit built-in deny must stay untouched");
    let text = String::from_utf8_lossy(&log);
    assert!(
        !text.contains("already readable to built-in principals")
            && text.contains("explicit built-in deny")
            && text.contains("failed=1"),
        "expected explicit built-in deny failure: {text}"
    );
}

/// An inherited built-in deny on a read root must NOT be overridden by writing
/// an explicit `GRANT_ACCESS` allow for the authorized group (which would sit
/// ahead of the inherited deny in Windows canonical ACE order and defeat the
/// existing read-deny policy). Preserve the DACL untouched and fail closed so
/// the inherited read-deny remains effective.
#[test]
fn baseline_grant_preserves_inherited_builtin_deny_and_fails_closed() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let parent = temp.path().join("parent");
    let root = parent.join("read-root");
    fs::create_dir_all(&root).expect("create nested read root");

    let builtin = LocalSid::from_string("S-1-5-32-545").expect("Users SID");
    let denied_builtin = LocalSid::from_string("S-1-5-21-10-20-30-99").expect("denied builtin SID");
    let authorized = authorized_test_psid();
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &parent,
            &[builtin.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )
    }
    .expect("seed inherited built-in RX ACE");
    unsafe { crate::add_deny_read_ace(&parent, denied_builtin.as_ptr()) }
        .expect("seed inherited built-in deny");

    let pre = unsafe {
        crate::acl::inspect_baseline_read_root(
            &root,
            authorized.as_ptr(),
            &[builtin.as_ptr(), denied_builtin.as_ptr()],
            &[],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        )
    }
    .expect("inspect before fallback");
    assert!(
        pre.builtin_has_deny && !pre.builtin_has_explicit_deny && !pre.effective_access_satisfied,
        "precondition: root must be blocked by an inherited built-in deny: {pre:?}"
    );

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr(), denied_builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect_err("inherited built-in deny must fail closed instead of being outranked");

    assert_eq!(
        dacl_bytes(&root),
        before,
        "must not write an explicit allow ahead of an inherited built-in deny"
    );
    let post = unsafe {
        crate::acl::inspect_baseline_read_root(
            &root,
            authorized.as_ptr(),
            &[builtin.as_ptr(), denied_builtin.as_ptr()],
            &[],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        )
    }
    .expect("inspect after fallback");
    assert!(
        post.builtin_has_deny && !post.effective_access_satisfied,
        "inherited built-in read-deny must remain effective after fallback: {post:?}"
    );
    let text = String::from_utf8_lossy(&log);
    assert!(
        !text.contains("already readable to built-in principals")
            && !text.contains("granted baseline read ACE")
            && text.contains("inherited built-in deny")
            && text.contains("failed=1"),
        "expected inherited built-in deny preservation failure: {text}"
    );
}

/// An inherited DENY for a principal outside `authorized_group` and the three
/// built-in groups (such as an authorized account's own user SID or another
/// local group it belongs to) must NOT be skipped or overridden by writing an
/// explicit `GRANT_ACCESS` allow on fallback. Preserve the DACL untouched and
/// fail closed.
#[test]
fn baseline_grant_preserves_inherited_account_or_custom_group_deny_and_fails_closed() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let parent = temp.path().join("parent");
    let root = parent.join("read-root");
    fs::create_dir_all(&root).expect("create nested read root");

    // `absent_builtin` simulates a root lacking built-in RX so fallback would
    // normally try to write an explicit ALLOW; `account_or_group_deny` is NOT
    // in `builtin_psids` and NOT `authorized_group`.
    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98").expect("absent builtin SID");
    let account_or_group_deny =
        LocalSid::from_string("S-1-5-21-10-20-30-111").expect("authorized account SID");
    let authorized = authorized_test_psid();
    unsafe { crate::add_deny_read_ace(&parent, account_or_group_deny.as_ptr()) }
        .expect("seed inherited account/group deny");

    let pre = unsafe {
        crate::acl::inspect_baseline_read_root(
            &root,
            authorized.as_ptr(),
            &[absent_builtin.as_ptr()],
            &[],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        )
    }
    .expect("inspect before fallback");
    assert!(
        pre.other_has_deny && !pre.effective_access_satisfied,
        "precondition: inherited account/group deny must be detected: {pre:?}"
    );

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[absent_builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect_err("inherited account/custom-group deny must fail closed instead of being outranked");

    assert_eq!(
        dacl_bytes(&root),
        before,
        "must not write an explicit allow ahead of an inherited account/custom-group deny"
    );
    let post = unsafe {
        crate::acl::inspect_baseline_read_root(
            &root,
            authorized.as_ptr(),
            &[absent_builtin.as_ptr()],
            &[],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        )
    }
    .expect("inspect after fallback");
    assert!(
        post.other_has_deny && !post.effective_access_satisfied,
        "inherited account/custom-group deny must remain effective: {post:?}"
    );
    let text = String::from_utf8_lossy(&log);
    assert!(
        !text.contains("granted baseline read ACE")
            && text.contains("potentially applicable deny")
            && text.contains("failed=1"),
        "expected conservative deny preservation failure: {text}"
    );
}

/// A DENY ACE for the provably disjoint regular sandbox group (which authorized
/// accounts never join) does not falsely fail an already-approved read root
/// carrying an explicit authorized-group allow.
#[test]
fn baseline_grant_ignores_disjoint_sandbox_group_deny_when_approved() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with_disjoint;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("approved-root");
    fs::create_dir(&root).expect("create read root");

    let sandbox_group = LocalSid::from_string("S-1-5-21-10-20-30-75").expect("sandbox group SID");
    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98").expect("absent builtin SID");
    let authorized = authorized_test_psid();
    unsafe { crate::add_deny_read_ace(&root, sandbox_group.as_ptr()) }
        .expect("seed regular sandbox group deny");
    unsafe {
        crate::acl::grant_allow_mask_aces_preserving_denies(
            &root,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
        )
    }
    .expect("seed approved authorized group allow");

    let before = dacl_bytes(&root);
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with_disjoint(
        &payload,
        authorized.as_ptr(),
        &[absent_builtin.as_ptr()],
        &[sandbox_group.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect("disjoint sandbox-group deny must not block approved authorized root");

    assert_eq!(dacl_bytes(&root), before, "approved root DACL must remain unchanged");
    let text = String::from_utf8_lossy(&log);
    assert!(
        text.contains("already satisfied for authorized users") && text.contains("failed=0"),
        "expected unchanged satisfaction log: {text}"
    );
}

/// Baseline read roots distinguish confirmed OS not-found (skip cleanly) from
/// other open/metadata errors where `Path::exists()` would also return `false`
/// (fail closed).
#[test]
fn v7_baseline_read_root_distinguishes_missing_from_inspection_errors() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    let temp = tempfile::tempdir().expect("tempdir");
    let builtin = LocalSid::from_string("S-1-5-32-545").expect("Users SID");
    let authorized = authorized_test_psid();

    // 1. Confirmed missing path skips cleanly.
    let missing = temp.path().join("definitely-missing-root");
    let payload = baseline_payload(temp.path(), vec![missing]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect("confirmed missing read root should skip cleanly");
    let text = String::from_utf8_lossy(&log);
    assert!(
        text.contains("missing; skipping") && text.contains("failed=0"),
        "expected missing skip log: {text}"
    );

    // 2. A rejected/unopenable path makes `Path::exists()` return `false` too,
    //    but must fail closed instead of looking missing.
    let invalid = temp.path().join("rejected<root");
    assert!(!invalid.exists(), "Path::exists() collapses invalid-name error to false");
    let payload = baseline_payload(temp.path(), vec![invalid]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &baseline_acl_ops(),
    )
    .expect_err("non-not-found open error must not be treated as a missing read root");
    let text = String::from_utf8_lossy(&log);
    assert!(
        !text.contains("missing; skipping") && text.contains("failed=1"),
        "expected inspection failure instead of skip: {text}"
    );
}

/// Root-only built-in RX (no OI|CI) or partial inheritance (OI-only, CI-only,
/// or NO_PROPAGATE_INHERIT_ACE) must NOT take the fast path; fallback must
/// grant inheritable OI|CI RX so children created underneath are readable.
#[test]
fn baseline_grant_does_not_skip_when_builtin_rx_lacks_full_inheritance() {
    use super::baseline_acl_ops;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;

    const NO_PROPAGATE_INHERIT_ACE: u32 = 0x04;
    let cases = [
        ("root-only", 0_u32),
        ("oi-only", super::OBJECT_INHERIT_ACE),
        ("ci-only", super::CONTAINER_INHERIT_ACE),
        (
            "no-propagate",
            super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE,
        ),
    ];

    for (label, inheritance) in cases {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join(format!("partial-{label}"));
        fs::create_dir(&root).expect("create read root");

        let builtin = LocalSid::from_string("S-1-5-21-10-20-30-95").expect("builtin test SID");
        let authorized = authorized_test_psid();
        unsafe {
            crate::acl::grant_allow_mask_aces_preserving_denies(
                &root,
                &[builtin.as_ptr()],
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                inheritance,
            )
        }
        .expect("seed partial-inheritance built-in RX");

        let payload = baseline_payload(temp.path(), vec![root.clone()]);
        let mut log = Vec::new();
        grant_authorized_baseline_read_roots_with(
            &payload,
            authorized.as_ptr(),
            &[builtin.as_ptr()],
            &mut log,
            &baseline_acl_ops(),
        )
        .unwrap_or_else(|err| panic!("case {label} should fall back and succeed: {err:#}"));

        let text = String::from_utf8_lossy(&log);
        assert!(
            !text.contains("already readable to built-in principals")
                && text.contains("granted baseline read ACE")
                && text.contains("written=1"),
            "case {label} must not skip fast path: {text}"
        );
        // Verify a child file and subdirectory inherit the granted RX.
        let child_file = root.join("child.txt");
        let child_dir = root.join("sub");
        fs::write(&child_file, b"ok").expect("create child file");
        fs::create_dir(&child_dir).expect("create child dir");
        for child in [&child_file, &child_dir] {
            assert!(
                path_mask_allows(
                    child,
                    &[authorized.as_ptr()],
                    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                    /*require_all_bits*/ true,
                )
                .expect("check child RX"),
                "case {label}: child {} must inherit authorized RX",
                child.display()
            );
        }
    }
}

