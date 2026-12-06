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

/// Fast path inspects each read root from a single security descriptor fetch.
#[test]
fn baseline_grant_inspects_dacl_once_on_fast_path() {
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    static INSPECT_CALLS: AtomicUsize = AtomicUsize::new(0);
    INSPECT_CALLS.store(0, Ordering::SeqCst);

    unsafe fn counting_inspect(
        path: &std::path::Path,
        authorized_psid: *mut std::ffi::c_void,
        builtin_psids: &[*mut std::ffi::c_void],
        disjoint_deny_psids: &[*mut std::ffi::c_void],
        mask: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        INSPECT_CALLS.fetch_add(1, Ordering::SeqCst);
        unsafe {
            crate::acl::inspect_baseline_read_root(
                path,
                authorized_psid,
                builtin_psids,
                disjoint_deny_psids,
                mask,
            )
        }
    }
    unsafe fn must_not_grant(
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: &[*mut std::ffi::c_void],
        _: &[*mut std::ffi::c_void],
        _: u32,
    ) -> anyhow::Result<Option<crate::acl::BaselineAllowRollback>> {
        panic!("fast path must not call grant");
    }
    unsafe fn must_not_rollback(
        _: &crate::acl::BaselineAllowRollback,
        _: *mut std::ffi::c_void,
    ) -> anyhow::Result<()> {
        panic!("fast path must not call rollback");
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("fast-root");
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

    let ops = BaselineAclOps {
        inspect: counting_inspect,
        grant: must_not_grant,
        rollback: must_not_rollback,
    };
    let payload = baseline_payload(temp.path(), vec![root]);
    let mut log = Vec::new();
    grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[builtin.as_ptr()],
        &mut log,
        &ops,
    )
    .expect("fast path should succeed");
    assert_eq!(
        INSPECT_CALLS.load(Ordering::SeqCst),
        1,
        "fast path must inspect DACL exactly once per root"
    );
}

#[test]
fn baseline_grant_fails_closed_when_post_write_verification_still_denied() {
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("still-denied-root");
    fs::create_dir(&root).expect("create read root");
    let authorized = authorized_test_psid();
    let payload = baseline_payload(temp.path(), vec![root]);

    unsafe fn still_unsatisfied(
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: &[*mut std::ffi::c_void],
        _: &[*mut std::ffi::c_void],
        _: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        Ok(crate::acl::BaselineReadRootInspection {
            is_dir: true,
            builtin_covers_required_scope: false,
            builtin_has_deny: false,
            builtin_has_explicit_deny: false,
            authorized_has_deny: false,
            other_has_deny: false,
            effective_access_satisfied: false,
        })
    }
    unsafe fn noop_grant(
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: &[*mut std::ffi::c_void],
        _: &[*mut std::ffi::c_void],
        _: u32,
    ) -> anyhow::Result<Option<crate::acl::BaselineAllowRollback>> {
        Ok(None)
    }
    unsafe fn noop_rollback(
        _: &crate::acl::BaselineAllowRollback,
        _: *mut std::ffi::c_void,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    let ops = BaselineAclOps {
        inspect: still_unsatisfied,
        grant: noop_grant,
        rollback: noop_rollback,
    };
    let mut log = Vec::new();
    let err = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[],
        &mut log,
        &ops,
    )
    .expect_err("unsatisfied post-write access must fail closed");
    assert!(
        format!("{err}").contains("still denied or lacks required RX scope"),
        "unexpected error: {err}"
    );
    let text = String::from_utf8_lossy(&log);
    assert!(
        !text.contains("already satisfied") && text.contains("failed=1"),
        "must not claim satisfied when post-write verification fails: {text}"
    );
}

#[test]
fn baseline_grant_fails_closed_when_check_errors() {
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("read-root");
    fs::create_dir(&root).expect("create read root");
    let authorized = authorized_test_psid();
    let payload = baseline_payload(temp.path(), vec![root]);

    unsafe fn failing_inspect(
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: &[*mut std::ffi::c_void],
        _: &[*mut std::ffi::c_void],
        _: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        Err(anyhow::anyhow!("injected built-in check failure"))
    }
    unsafe fn must_not_grant(
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: &[*mut std::ffi::c_void],
        _: &[*mut std::ffi::c_void],
        _: u32,
    ) -> anyhow::Result<Option<crate::acl::BaselineAllowRollback>> {
        panic!("a failed built-in check must not reach the grant path");
    }
    unsafe fn must_not_rollback(
        _: &crate::acl::BaselineAllowRollback,
        _: *mut std::ffi::c_void,
    ) -> anyhow::Result<()> {
        panic!("a failed built-in check must not call rollback");
    }
    let ops = BaselineAclOps {
        inspect: failing_inspect,
        grant: must_not_grant,
        rollback: must_not_rollback,
    };
    let mut log = Vec::new();
    let error = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[],
        &mut log,
        &ops,
    )
    .expect_err("a failed check must fail closed");
    assert!(
        format!("{error}").contains("injected built-in check failure"),
        "unexpected error: {error}"
    );
    assert!(
        String::from_utf8_lossy(&log).contains("failed=1"),
        "the summary must report the failure"
    );
}

#[test]
fn baseline_grant_fails_closed_when_write_errors() {
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("read-root");
    fs::create_dir(&root).expect("create read root");
    let authorized = authorized_test_psid();
    let payload = baseline_payload(temp.path(), vec![root]);

    unsafe fn needs_grant(
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: &[*mut std::ffi::c_void],
        _: &[*mut std::ffi::c_void],
        _: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        Ok(crate::acl::BaselineReadRootInspection {
            is_dir: true,
            builtin_covers_required_scope: false,
            builtin_has_deny: false,
            builtin_has_explicit_deny: false,
            authorized_has_deny: false,
            other_has_deny: false,
            effective_access_satisfied: false,
        })
    }
    unsafe fn failing_grant(
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: &[*mut std::ffi::c_void],
        _: &[*mut std::ffi::c_void],
        _: u32,
    ) -> anyhow::Result<Option<crate::acl::BaselineAllowRollback>> {
        Err(anyhow::anyhow!("injected grant failure"))
    }
    unsafe fn must_not_rollback(
        _: &crate::acl::BaselineAllowRollback,
        _: *mut std::ffi::c_void,
    ) -> anyhow::Result<()> {
        panic!("a failed grant must not call rollback");
    }
    let ops = BaselineAclOps {
        inspect: needs_grant,
        grant: failing_grant,
        rollback: must_not_rollback,
    };
    let mut log = Vec::new();
    let error = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[],
        &mut log,
        &ops,
    )
    .expect_err("a failed grant must fail closed");
    assert!(
        format!("{error}").contains("injected grant failure"),
        "unexpected error: {error}"
    );
    assert!(
        String::from_utf8_lossy(&log).contains("failed=1"),
        "the summary must report the failure"
    );
}

/// If post-grant verification fails after a fallback ALLOW was written (for
/// example because a concurrent DENY arrived right after writing), the newly
/// written explicit ALLOW must be rolled back while preserving the concurrent
/// DENY ACE.
#[test]
fn baseline_grant_rolls_back_newly_written_allow_when_post_check_fails() {
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    static INSPECT_CALL: AtomicUsize = AtomicUsize::new(0);
    INSPECT_CALL.store(0, Ordering::SeqCst);

    unsafe fn inspect_with_concurrent_deny_on_post_check(
        path: &std::path::Path,
        authorized_psid: *mut std::ffi::c_void,
        builtin_psids: &[*mut std::ffi::c_void],
        disjoint_deny_psids: &[*mut std::ffi::c_void],
        mask: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        let call = INSPECT_CALL.fetch_add(1, Ordering::SeqCst);
        if call == 1 {
            // Simulate a concurrent DENY arriving immediately after the grant
            // write succeeded, right before the outer post-check inspects.
            let concurrent_deny =
                LocalSid::from_string("S-1-5-21-10-20-30-113").expect("concurrent deny SID");
            unsafe { crate::add_deny_read_ace(path, concurrent_deny.as_ptr()) }?;
        }
        unsafe {
            crate::acl::inspect_baseline_read_root(
                path,
                authorized_psid,
                builtin_psids,
                disjoint_deny_psids,
                mask,
            )
        }
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("raced-root");
    fs::create_dir(&root).expect("create read root");

    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98").expect("absent SID");
    let concurrent_deny = LocalSid::from_string("S-1-5-21-10-20-30-113").expect("concurrent deny");
    let authorized = authorized_test_psid();
    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let ops = BaselineAclOps {
        inspect: inspect_with_concurrent_deny_on_post_check,
        grant: crate::acl::grant_baseline_read_ace_preserving_denies,
        rollback: crate::acl::rollback_baseline_read_ace,
    };

    let mut log = Vec::new();
    let err = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[absent_builtin.as_ptr()],
        &mut log,
        &ops,
    )
    .expect_err("post-check failure after concurrent deny must fail closed");

    assert!(
        format!("{err}").contains("rolled back newly written baseline allow ACE"),
        "expected rollback note in error: {err}"
    );
    assert!(
        !path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ false,
        )
        .expect("check rolled-back allow"),
        "newly written explicit allow ACE for authorized group must be removed on post-check failure"
    );
    let post_rollback = unsafe {
        crate::acl::inspect_baseline_read_root(
            &root,
            authorized.as_ptr(),
            &[absent_builtin.as_ptr()],
            &[],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        )
    }
    .expect("inspect after rollback");
    assert!(
        post_rollback.other_has_deny && !post_rollback.effective_access_satisfied,
        "concurrent DENY ACE must remain preserved after rollback: {post_rollback:?}"
    );
    // Double-check the concurrent deny ACE itself is still intact.
    let deny_mask = unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(&root).expect("fetch DACL");
        let mask = crate::acl::dacl_effective_deny_mask_for_sid(dacl, concurrent_deny.as_ptr())
            .expect("read concurrent deny mask");
        LocalFree(descriptor as HLOCAL);
        mask
    };
    assert_ne!(
        deny_mask & FILE_GENERIC_READ,
        0,
        "rollback must preserve the concurrently added DENY ACE"
    );
}

/// If the authorized group already had a partial explicit ALLOW before
/// `grant_baseline_read_ace_preserving_denies` added the inheritable baseline
/// ALLOW, an outer post-check failure must roll back ONLY the newly added
/// baseline ALLOW while preserving both the pre-existing ALLOW and any
/// concurrent DENY ACE.
#[test]
fn baseline_grant_rollback_preserves_preexisting_allow_when_post_check_fails() {
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

    static INSPECT_CALL: AtomicUsize = AtomicUsize::new(0);
    INSPECT_CALL.store(0, Ordering::SeqCst);

    unsafe fn inspect_with_concurrent_deny_on_post_check(
        path: &std::path::Path,
        authorized_psid: *mut std::ffi::c_void,
        builtin_psids: &[*mut std::ffi::c_void],
        disjoint_deny_psids: &[*mut std::ffi::c_void],
        mask: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        let call = INSPECT_CALL.fetch_add(1, Ordering::SeqCst);
        if call == 1 {
            let concurrent_deny =
                LocalSid::from_string("S-1-5-21-10-20-30-114").expect("concurrent deny SID");
            unsafe { crate::add_deny_read_ace(path, concurrent_deny.as_ptr()) }?;
        }
        unsafe {
            crate::acl::inspect_baseline_read_root(
                path,
                authorized_psid,
                builtin_psids,
                disjoint_deny_psids,
                mask,
            )
        }
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("preexisting-allow-root");
    fs::create_dir(&root).expect("create read root");

    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98").expect("absent SID");
    let concurrent_deny = LocalSid::from_string("S-1-5-21-10-20-30-114").expect("concurrent deny");
    let authorized = authorized_test_psid();

    // Seed a pre-existing non-inheriting explicit ALLOW that lacks the full
    // baseline RX + OI|CI scope, so fallback grant must still run and write.
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[authorized.as_ptr()],
            FILE_READ_ATTRIBUTES,
            /*inheritance*/ 0,
        )
    }
    .expect("seed pre-existing explicit allow");

    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let ops = BaselineAclOps {
        inspect: inspect_with_concurrent_deny_on_post_check,
        grant: crate::acl::grant_baseline_read_ace_preserving_denies,
        rollback: crate::acl::rollback_baseline_read_ace,
    };

    let mut log = Vec::new();
    let err = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[absent_builtin.as_ptr()],
        &mut log,
        &ops,
    )
    .expect_err("post-check failure after concurrent deny must fail closed");

    assert!(
        format!("{err}").contains("rolled back newly written baseline allow ACE"),
        "expected rollback note in error: {err}"
    );
    assert!(
        path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_READ_ATTRIBUTES,
            /*require_all_bits*/ true,
        )
        .expect("check pre-existing explicit allow"),
        "pre-existing explicit ALLOW for authorized group must be preserved after rollback"
    );
    assert!(
        !path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ true,
        )
        .expect("check newly added baseline allow"),
        "newly written baseline RX ALLOW must be removed on rollback"
    );
    let child = root.join("child.txt");
    fs::write(&child, b"probe").expect("write child");
    assert!(
        !path_mask_allows(
            &child,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ false,
        )
        .expect("check child inheritance"),
        "newly written inheritable baseline allow must not remain on children after rollback"
    );
    let deny_mask = unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(&root).expect("fetch DACL");
        let mask = crate::acl::dacl_effective_deny_mask_for_sid(dacl, concurrent_deny.as_ptr())
            .expect("read concurrent deny mask");
        LocalFree(descriptor as HLOCAL);
        mask
    };
    assert_ne!(
        deny_mask & FILE_GENERIC_READ,
        0,
        "rollback must preserve the concurrently added DENY ACE"
    );
}

/// If the path is renamed/repointed between the fallback write and the outer
/// post-check failure, rollback must operate on the original write handle
/// rather than reopening the repointed path and mutating a different object.
#[test]
fn baseline_grant_rollback_stays_bound_to_original_write_handle_on_repoint() {
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

    static INSPECT_CALL: AtomicUsize = AtomicUsize::new(0);
    INSPECT_CALL.store(0, Ordering::SeqCst);

    unsafe fn inspect_after_repoint(
        path: &std::path::Path,
        authorized_psid: *mut std::ffi::c_void,
        builtin_psids: &[*mut std::ffi::c_void],
        disjoint_deny_psids: &[*mut std::ffi::c_void],
        mask: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        let call = INSPECT_CALL.fetch_add(1, Ordering::SeqCst);
        if call == 1 {
            let moved = path.with_file_name("moved-original");
            fs::rename(path, &moved).expect("rename original root");
            fs::create_dir(path).expect("create replacement dir at original path");
            // Give the replacement directory an explicit allow and a deny so the
            // outer post-check fails and triggers rollback, and verify rollback
            // does not touch the replacement directory's explicit allow.
            unsafe {
                crate::ensure_allow_mask_aces_with_inheritance(
                    path,
                    &[authorized_psid],
                    FILE_READ_ATTRIBUTES,
                    /*inheritance*/ 0,
                )
            }?;
            let replacement_deny =
                LocalSid::from_string("S-1-5-21-10-20-30-115").expect("replacement deny SID");
            unsafe { crate::add_deny_read_ace(path, replacement_deny.as_ptr()) }?;
        }
        unsafe {
            crate::acl::inspect_baseline_read_root(
                path,
                authorized_psid,
                builtin_psids,
                disjoint_deny_psids,
                mask,
            )
        }
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("repointed-root");
    let moved = temp.path().join("moved-original");
    fs::create_dir(&root).expect("create read root");

    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98").expect("absent SID");
    let authorized = authorized_test_psid();
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[authorized.as_ptr()],
            FILE_READ_ATTRIBUTES,
            /*inheritance*/ 0,
        )
    }
    .expect("seed pre-existing explicit allow on original object");

    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let ops = BaselineAclOps {
        inspect: inspect_after_repoint,
        grant: crate::acl::grant_baseline_read_ace_preserving_denies,
        rollback: crate::acl::rollback_baseline_read_ace,
    };

    let mut log = Vec::new();
    let err = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[absent_builtin.as_ptr()],
        &mut log,
        &ops,
    )
    .expect_err("post-check failure must trigger handle-bound rollback");

    assert!(
        format!("{err}").contains("rolled back newly written baseline allow ACE"),
        "expected rollback note in error: {err}"
    );
    // Original object (now at `moved`) had its newly added RX allow rolled back
    // while keeping its pre-existing FILE_READ_ATTRIBUTES allow.
    assert!(
        !path_mask_allows(
            &moved,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ true,
        )
        .expect("check original object rolled back"),
        "handle-bound rollback must remove the newly written baseline allow from the original object"
    );
    assert!(
        path_mask_allows(
            &moved,
            &[authorized.as_ptr()],
            FILE_READ_ATTRIBUTES,
            /*require_all_bits*/ true,
        )
        .expect("check original pre-existing allow"),
        "handle-bound rollback must preserve pre-existing allow on the original object"
    );
    // Replacement object now at `root` was never touched by rollback.
    assert!(
        path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_READ_ATTRIBUTES,
            /*require_all_bits*/ true,
        )
        .expect("check replacement object untouched"),
        "handle-bound rollback must not mutate a different object at the repointed path"
    );
}

/// If another writer modifies explicit ALLOWs for the SAME `authorized_psid`
/// between `grant` and `rollback` (adding a new ALLOW, merging disjoint bits
/// into the `OI|CI` ACE, or revoking a previously existing ALLOW), delta-based
/// rollback must remove only the baseline RX bits it added without erasing the
/// new grant or resurrecting the revoked grant.
#[test]
fn baseline_grant_rollback_preserves_concurrent_same_sid_allow_and_does_not_resurrect_revoked_allow()
{
    use super::BaselineAclOps;
    use super::grant_authorized_baseline_read_roots_with;
    use crate::token::LocalSid;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;
    use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_EA;

    static INSPECT_CALL: AtomicUsize = AtomicUsize::new(0);
    INSPECT_CALL.store(0, Ordering::SeqCst);

    unsafe fn inspect_after_concurrent_same_sid_updates(
        path: &std::path::Path,
        authorized_psid: *mut std::ffi::c_void,
        builtin_psids: &[*mut std::ffi::c_void],
        disjoint_deny_psids: &[*mut std::ffi::c_void],
        mask: u32,
    ) -> anyhow::Result<crate::acl::BaselineReadRootInspection> {
        let call = INSPECT_CALL.fetch_add(1, Ordering::SeqCst);
        if call == 1 {
            // 1. Revoke the pre-existing FILE_READ_ATTRIBUTES allow (by replacing
            //    explicit allows for `authorized_psid` via revoke_ace then
            //    re-granting baseline RX + concurrent FILE_WRITE_DATA, or
            //    easier: revoke all, re-add ONLY baseline RX + concurrent
            //    grants, leaving FILE_READ_ATTRIBUTES revoked!).
            // Note: FILE_READ_ATTRIBUTES (0x80) is part of FILE_GENERIC_READ,
            // so track a pre-existing FILE_WRITE_EA (0x10) ACE instead, which
            // is disjoint from BASELINE_READ_MASK!
            unsafe { crate::acl::revoke_ace(path, authorized_psid) }?;
            // Re-establish the baseline RX grant + add a concurrent
            // FILE_WRITE_DATA grant (both OI|CI and non-inheriting) + add a
            // concurrent DENY so post-check triggers rollback.
            unsafe {
                crate::ensure_allow_mask_aces_with_inheritance(
                    path,
                    &[authorized_psid],
                    mask | FILE_WRITE_DATA,
                    super::OBJECT_INHERIT_ACE | super::CONTAINER_INHERIT_ACE,
                )
            }?;
            let concurrent_deny =
                LocalSid::from_string("S-1-5-21-10-20-30-119").expect("concurrent deny SID");
            unsafe { crate::add_deny_read_ace(path, concurrent_deny.as_ptr()) }?;
        }
        unsafe {
            crate::acl::inspect_baseline_read_root(
                path,
                authorized_psid,
                builtin_psids,
                disjoint_deny_psids,
                mask,
            )
        }
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("concurrent-same-sid-root");
    fs::create_dir(&root).expect("create read root");

    let absent_builtin = LocalSid::from_string("S-1-5-21-10-20-30-98").expect("absent SID");
    let authorized = authorized_test_psid();

    // Seed a pre-existing explicit FILE_WRITE_EA allow (disjoint from RX, so
    // fallback grant still needs to run), which will be revoked between grant
    // and rollback.
    unsafe {
        crate::ensure_allow_mask_aces_with_inheritance(
            &root,
            &[authorized.as_ptr()],
            FILE_WRITE_EA,
            /*inheritance*/ 0,
        )
    }
    .expect("seed pre-existing FILE_WRITE_EA allow");

    let payload = baseline_payload(temp.path(), vec![root.clone()]);
    let ops = BaselineAclOps {
        inspect: inspect_after_concurrent_same_sid_updates,
        grant: crate::acl::grant_baseline_read_ace_preserving_denies,
        rollback: crate::acl::rollback_baseline_read_ace,
    };

    let mut log = Vec::new();
    let err = grant_authorized_baseline_read_roots_with(
        &payload,
        authorized.as_ptr(),
        &[absent_builtin.as_ptr()],
        &mut log,
        &ops,
    )
    .expect_err("post-check failure must trigger delta rollback");

    assert!(
        format!("{err}").contains("rolled back newly written baseline allow ACE"),
        "expected rollback note in error: {err}"
    );
    // 1. Baseline RX bits must be removed.
    assert!(
        !path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ false,
        )
        .expect("check rolled-back baseline RX"),
        "rollback must remove the baseline RX bits it added"
    );
    // 2. Concurrently added FILE_WRITE_DATA (merged on OI|CI) must survive!
    assert!(
        path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_WRITE_DATA,
            /*require_all_bits*/ true,
        )
        .expect("check concurrent FILE_WRITE_DATA preserved"),
        "rollback must preserve concurrently added FILE_WRITE_DATA allow for the same SID"
    );
    let child = root.join("child.txt");
    fs::write(&child, b"probe").expect("write child");
    assert!(
        path_mask_allows(
            &child,
            &[authorized.as_ptr()],
            FILE_WRITE_DATA,
            /*require_all_bits*/ true,
        )
        .expect("check child inherited FILE_WRITE_DATA"),
        "rollback must preserve inherited concurrent FILE_WRITE_DATA on children"
    );
    assert!(
        !path_mask_allows(
            &child,
            &[authorized.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ false,
        )
        .expect("check child did not inherit rolled-back RX"),
        "child must not inherit rolled-back baseline RX bits"
    );
    // 3. Concurrently revoked FILE_WRITE_EA must NOT be resurrected!
    assert!(
        !path_mask_allows(
            &root,
            &[authorized.as_ptr()],
            FILE_WRITE_EA | FILE_READ_ATTRIBUTES,
            /*require_all_bits*/ false,
        )
        .expect("check revoked allow not resurrected"),
        "rollback must not resurrect a pre-existing allow that another writer revoked"
    );
}

// ---------------------------------------------------------------------------
// Permanent approved-read deny on .sandbox-secrets.
// ---------------------------------------------------------------------------

use super::AuthorizedSecretsGroup;
use super::SANDBOX_SECRETS_DENY_MASK;
use super::SecretsDenyOps;
use super::verify_or_repair_authorized_secrets_deny as repair_secrets_deny;
use super::verify_or_repair_authorized_secrets_deny;
use crate::acl::fetch_dacl_handle;

fn authorized_group_for_test() -> (crate::token::LocalSid, AuthorizedSecretsGroup) {
    // The owned `LocalSid` and the group's PSID must be separate allocations:
    // `AuthorizedSecretsGroup` releases its PSID on drop.
    let sid_str = "S-1-5-21-10-20-30-77";
    let sid = crate::token::LocalSid::from_string(sid_str).expect("authorized test SID");
    let bytes = crate::winutil::sid_bytes_from_string(sid_str).expect("authorized SID bytes");
    let group =
        AuthorizedSecretsGroup::from_sid_bytes(&bytes).expect("authorized group principal");
    (sid, group)
}

/// The README claim "the authorized group cannot read this" must rest on a
/// deny ACE, not on the absence of an allow ACE for a fake SID: the latter is
/// trivially true and would pass even without the permanent deny.
fn assert_read_denied_by_effective_deny(path: &std::path::Path, psid: *mut std::ffi::c_void) {
    assert!(
        secrets_deny_present(path, psid),
        "{} must carry a full-mask effective deny for the authorized group",
        path.display()
    );
    let denied_mask = unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(path).expect("read secrets DACL");
        let mask = crate::acl::dacl_effective_deny_mask_for_sid(dacl, psid)
            .expect("read effective deny mask");
        LocalFree(descriptor as HLOCAL);
        mask
    };
    assert_eq!(
        denied_mask & FILE_GENERIC_READ,
        FILE_GENERIC_READ,
        "{} must deny the full read mask to the authorized group",
        path.display()
    );
}

fn secrets_deny_present(path: &std::path::Path, psid: *mut std::ffi::c_void) -> bool {
    // Directories must keep the OI|CI propagation flags; Windows drops them
    // when it copies an inherited ACE onto a non-container, so files only need
    // the effective deny.
    let require_propagation = path
        .metadata()
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false);
    unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(path).expect("read secrets DACL");
        let denied = propagating_full_mask_deny_present(dacl, psid, require_propagation);
        LocalFree(descriptor as HLOCAL);
        denied
    }
}

/// Test-side assertion for the permanent deny shape: an effective (not
/// inherit-only) DENY for `psid` whose mask covers `SANDBOX_SECRETS_DENY_MASK`,
/// with `OI|CI` when the target is a directory. The read subset alone would
/// accept a weaker ACE.
unsafe fn propagating_full_mask_deny_present(
    dacl: *mut windows_sys::Win32::Security::ACL,
    psid: *mut std::ffi::c_void,
    require_propagation: bool,
) -> bool {
    use windows_sys::Win32::Security::ACCESS_DENIED_ACE;
    use windows_sys::Win32::Security::ACE_HEADER;
    use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
    use windows_sys::Win32::Security::AclSizeInformation;
    use windows_sys::Win32::Security::EqualSid;
    use windows_sys::Win32::Security::GetAce;
    use windows_sys::Win32::Security::GetAclInformation;

    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const OBJECT_INHERIT_ACE: u8 = 0x01;
    const CONTAINER_INHERIT_ACE: u8 = 0x02;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    if dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    if GetAclInformation(
        dacl,
        &mut info as *mut _ as *mut std::ffi::c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    ) == 0
    {
        return false;
    }
    for index in 0..info.AceCount {
        let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        if GetAce(dacl, index, &mut ace_ptr) == 0 {
            return false;
        }
        let header = &*(ace_ptr as *const ACE_HEADER);
        if header.AceType != ACCESS_DENIED_ACE_TYPE || (header.AceFlags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        if require_propagation
            && (header.AceFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE))
                != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
        {
            continue;
        }
        let ace = &*(ace_ptr as *const ACCESS_DENIED_ACE);
        if EqualSid(
            std::ptr::addr_of!(ace.SidStart) as *mut std::ffi::c_void,
            psid,
        ) == 0
        {
            continue;
        }
        if (ace.Mask & SANDBOX_SECRETS_DENY_MASK) == SANDBOX_SECRETS_DENY_MASK {
            return true;
        }
    }
    false
}

#[test]
fn secrets_deny_blocks_directory_and_existing_child() {
    let temp = tempfile::tempdir().expect("tempdir");
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets).expect("create secrets dir");
    let child = secrets.join("sandbox_users.json");
    fs::write(&child, b"credentials").expect("create child");

    let (sid, group) = authorized_group_for_test();
    let log = std::io::sink();
    let mut log = log;
    verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::Full,
        &mut log,
        "test",
        &super::secrets_deny_ops(),
    )
    .expect("apply permanent deny");

    for path in [&secrets, &child] {
        assert!(
            secrets_deny_present(path, sid.as_ptr()),
            "{} must be denied to the authorized group",
            path.display()
        );
        assert_read_denied_by_effective_deny(path, sid.as_ptr());
    }
}

#[test]
fn secrets_deny_covers_atomically_replaced_children() {
    let temp = tempfile::tempdir().expect("tempdir");
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets).expect("create secrets dir");
    let (sid, group) = authorized_group_for_test();
    verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::ProvisionOnly,
        &mut std::io::sink(),
        "test",
        &super::secrets_deny_ops(),
    )
    .expect("apply permanent deny");

    let replaced = secrets.join("sandbox_users.json");
    fs::write(&replaced, b"first").expect("seed first file");
    crate::write_file_atomically(&replaced, b"second").expect("atomic replace");
    assert!(
        secrets_deny_present(&replaced, sid.as_ptr()),
        "a file created by atomic replacement must inherit the deny"
    );
    assert_read_denied_by_effective_deny(&replaced, sid.as_ptr());
}

#[test]
fn secrets_deny_survives_empty_authorized_read_restore() -> anyhow::Result<()> {
    use super::reconcile_authorized_read_acls;

    let temp = tempfile::tempdir()?;
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets)?;
    fs::create_dir_all(crate::setup::sandbox_dir(temp.path()))?;
    let child = secrets.join("sandbox_users.json");
    fs::write(&child, b"credentials")?;
    let approved = temp.path().join("approved");
    fs::create_dir(&approved)?;

    let (sid, group) = authorized_group_for_test();
    let principal_sid = "S-1-5-21-10-20-30-77";
    // Historical state: an older version granted the secrets directory to the
    // approved-read group. Grant first, because `SetEntriesInAclW` refuses to
    // add an allow ACE for a trustee that already has a deny.
    unsafe {
        super::sync_persistent_authorized_read_grants(
            temp.path(),
            principal_sid,
            std::slice::from_ref(&secrets),
            sid.as_ptr(),
        )?;
    }
    assert!(
        path_mask_allows(
            &secrets,
            &[sid.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ true,
        )?,
        "the seeded historical grant must add its allow ACE"
    );
    // The permanent deny is written afterwards, exactly like setup does.
    verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::Full,
        &mut std::io::sink(),
        "test",
        &super::secrets_deny_ops(),
    )?;
    assert!(secrets_deny_present(&secrets, sid.as_ptr()));

    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(temp.path());
    let mut payload: Payload = serde_json::from_value(value)?;
    // The reconcile filters `.sandbox-secrets` out of the requested grant set,
    // so this run must not disturb the permanent deny while it still exercises
    // the "secrets listed as an approved read" input shape.
    payload.authorized_read_paths = vec![secrets.clone(), approved.clone()];
    payload.deny_read_paths = Vec::new();
    reconcile_authorized_read_acls(&payload, principal_sid, sid.as_ptr())?;
    assert!(
        path_mask_allows(
            &approved,
            &[sid.as_ptr()],
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /*require_all_bits*/ true,
        )?,
        "the approved read must be granted while it is requested"
    );
    assert!(
        secrets_deny_present(&secrets, sid.as_ptr()),
        "the permanent deny must survive a reconcile that names the secrets dir"
    );

    // A v7 payload with an empty approved-read list restores the authorized
    // principal: the historical secrets grant is revoked while the permanent
    // deny must stay in place.
    payload.authorized_read_paths.clear();
    reconcile_authorized_read_acls(&payload, principal_sid, sid.as_ptr())?;
    assert!(
        secrets_deny_present(&secrets, sid.as_ptr()),
        "revoking the historical grant must not remove the permanent deny"
    );
    verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::Full,
        &mut std::io::sink(),
        "post-restore",
        &super::secrets_deny_ops(),
    )?;

    for path in [&secrets, &child] {
        assert!(
            secrets_deny_present(path, sid.as_ptr()),
            "{} must keep the permanent deny after restore",
            path.display()
        );
    }
    for path in [&secrets, &approved] {
        assert!(
            !path_mask_allows(
                path,
                &[sid.as_ptr()],
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                /*require_all_bits*/ false,
            )?,
            "the restore must revoke the grant on {}",
            path.display()
        );
    }
    Ok(())
}

#[test]
fn secrets_deny_is_not_written_into_authorized_bookkeeping() -> anyhow::Result<()> {
    use super::reconcile_authorized_read_acls;

    let temp = tempfile::tempdir()?;
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets)?;
    fs::create_dir_all(crate::setup::sandbox_dir(temp.path()))?;
    fs::write(secrets.join("sandbox_users.json"), b"credentials")?;

    let (sid, group) = authorized_group_for_test();
    verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::Full,
        &mut std::io::sink(),
        "test",
        &super::secrets_deny_ops(),
    )?;

    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(temp.path());
    let mut payload: Payload = serde_json::from_value(value)?;
    payload.deny_read_paths = vec![secrets.clone()];
    payload.authorized_read_paths = vec![secrets.clone()];
    let principal_sid = "S-1-5-21-10-20-30-77";

    // Both bookkeeping files are exercised: grants and denies.
    reconcile_authorized_read_acls(&payload, principal_sid, sid.as_ptr())?;
    verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::Full,
        &mut std::io::sink(),
        "post-reconcile",
        &super::secrets_deny_ops(),
    )?;
    assert!(
        secrets_deny_present(&secrets, sid.as_ptr()),
        "the permanent deny must outlive the grant/deny sync"
    );

    let state_dir = crate::setup::sandbox_dir(temp.path());
    for state in ["deny_read_acl_state.json", "authorized_read_acl_state.json"] {
        let path = state_dir.join(state);
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("reconcile must write {state}: {err}"));
        assert!(
            !text.to_ascii_lowercase().contains("sandbox-secrets"),
            "{state} must never track .sandbox-secrets: {text}"
        );
    }

    // The sandbox-group deny sync uses the same filter, so a profile that
    // names the secrets subtree still leaves the permanent ACE alone.
    let mut group_value = super::tests::payload_json();
    group_value["codex_home"] = serde_json::json!(temp.path());
    let mut group_payload: Payload = serde_json::from_value(group_value)?;
    group_payload.deny_read_paths = vec![secrets.clone()];
    let group_sid = "S-1-5-21-10-20-30-78";
    let group_principal =
        crate::token::LocalSid::from_string(group_sid).expect("sandbox group test SID");
    unsafe {
        super::sync_persistent_deny_read_acls(
            &group_payload.codex_home,
            group_sid,
            &crate::authorized_paths::without_sandbox_secrets_paths(
                &group_payload.codex_home,
                &group_payload.deny_read_paths,
            ),
            group_principal.as_ptr(),
        )
    }?;
    verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::Full,
        &mut std::io::sink(),
        "post-sandbox-deny",
        &super::secrets_deny_ops(),
    )?;
    assert!(
        secrets_deny_present(&secrets, sid.as_ptr()),
        "the sandbox-group deny sync must not disturb the permanent authorized deny"
    );
    let deny_state = state_dir.join("deny_read_acl_state.json");
    let text = fs::read_to_string(&deny_state)
        .unwrap_or_else(|err| panic!("the sandbox-group sync must write the deny state: {err}"))
        .to_ascii_lowercase();
    assert!(
        !text.contains("sandbox-secrets"),
        "the sandbox-group deny state must not track .sandbox-secrets: {text}"
    );
    Ok(())
}

#[test]
fn secrets_deny_repair_failure_reports_management_entry_point() {
    unsafe fn failing_deny(
        _: windows_sys::Win32::Foundation::HANDLE,
        _: &std::path::Path,
        _: *mut std::ffi::c_void,
        _: u32,
        _: bool,
    ) -> anyhow::Result<bool> {
        Err(anyhow::anyhow!("injected deny write failure"))
    }
    let ops = SecretsDenyOps {
        ensure_deny_on_handle: failing_deny,
        has_deny_on_handle: crate::acl::handle_has_permanent_deny,
    };

    let temp = tempfile::tempdir().expect("tempdir");
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets).expect("create secrets dir");
    let (_, group) = authorized_group_for_test();

    let mut log = Vec::new();
    let error = verify_or_repair_authorized_secrets_deny(
        &secrets,
        &group,
        SetupMode::Full,
        &mut log,
        "refresh verify",
        &ops,
    )
    .expect_err("a failed repair must fail closed");
    let failure = extract_setup_failure(&error).expect("structured lock failure");
    assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
    assert!(
        failure
            .message
            .contains("Re-run Windows sandbox setup elevated"),
        "message must name the repair entry point: {}",
        failure.message
    );
    assert!(
        failure.message.contains("sandbox provisioning service"),
        "message must name the service entry point: {}",
        failure.message
    );
}

#[test]
fn secrets_deny_repair_is_idempotent() {
    let temp = tempfile::tempdir().expect("tempdir");
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets).expect("create secrets dir");
    let (sid, group) = authorized_group_for_test();

    let mut first = Vec::new();
    repair_secrets_deny(
        &secrets,
        &group,
        SetupMode::ProvisionOnly,
        &mut first,
        "first",
        &super::secrets_deny_ops(),
    )
    .expect("first deny");
    let after_first = dacl_bytes(&secrets);
    let mut second = Vec::new();
    repair_secrets_deny(
        &secrets,
        &group,
        SetupMode::ProvisionOnly,
        &mut second,
        "second",
        &super::secrets_deny_ops(),
    )
    .expect("second deny");
    assert!(
        String::from_utf8_lossy(&first).contains("written=1"),
        "the first pass writes the deny"
    );
    assert!(
        String::from_utf8_lossy(&second).contains("unchanged"),
        "the second pass reports the deny as unchanged"
    );
    assert_eq!(
        after_first,
        dacl_bytes(&secrets),
        "the second pass must not rewrite the DACL (control flags or ACE bytes)"
    );
    assert!(secrets_deny_present(&secrets, sid.as_ptr()));
    assert_eq!(
        SANDBOX_SECRETS_DENY_MASK,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE
    );
}

#[test]
fn secrets_deny_repair_fails_closed_when_directory_cannot_be_opened() {
    let temp = tempfile::tempdir().expect("tempdir");
    let missing = temp.path().join("missing-secrets");
    let (_, group) = authorized_group_for_test();
    let error = verify_or_repair_authorized_secrets_deny(
        &missing,
        &group,
        SetupMode::ProvisionOnly,
        &mut std::io::sink(),
        "test",
        &super::secrets_deny_ops(),
    )
    .expect_err("missing secrets dir must fail closed");
    let failure = extract_setup_failure(&error).expect("structured lock failure");
    assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
}

#[test]
fn null_dacl_repair_guidance_names_the_directory_acl_instead_of_rerunning() {
    let path = std::path::Path::new(r"C:\codex-home\.sandbox-secrets");
    let err = anyhow::Error::new(crate::acl::NullDaclReplaceRefused {
        path: path.to_path_buf(),
    });
    let guidance = super::secrets_deny_repair_guidance(&err);
    assert!(
        guidance.contains("DACL is null") && guidance.contains("administrator"),
        "null DACL needs an ACL repair instruction: {guidance}"
    );
    assert!(
        !guidance.contains("Re-run Windows sandbox setup elevated"),
        "re-running setup cannot repair a null DACL: {guidance}"
    );

    let other = anyhow::anyhow!("access denied");
    let guidance = super::secrets_deny_repair_guidance(&other);
    assert!(
        guidance.contains("Re-run Windows sandbox setup elevated"),
        "ordinary failures keep the repair entry point: {guidance}"
    );
}

#[test]
fn authorized_secrets_group_resolve_fails_closed_on_lookup_errors() {
    let error = AuthorizedSecretsGroup::resolve_with(|_| {
        Err(anyhow::anyhow!("injected lookup failure"))
    })
    .expect_err("a lookup failure must not look like an absent group");
    let failure = extract_setup_failure(&error).expect("structured resolution failure");
    assert_eq!(failure.code, crate::SetupErrorCode::HelperSidResolveFailed);
    assert!(
        failure.message.contains("injected lookup failure"),
        "the concrete cause must be reported: {}",
        failure.message
    );

    assert!(
        matches!(
            AuthorizedSecretsGroup::resolve_with(|_| Ok(None))
                .expect("an absent group is not an error"),
            AuthorizedSecretsGroup::Missing
        ),
        "Only Ok(None) may map to Missing"
    );
}

/// Rebuilding `.sandbox-secrets` via `lock_persistent_sandbox_dirs_with_group`
/// must enforce the permanent authorized-group deny for v5, v6, and v7 alike,
/// across both `Full` and `ProvisionOnly` modes, without changing protocol
/// version contracts.
#[test]
fn lock_persistent_sandbox_dirs_applies_authorized_deny_for_v5_v6_and_v7() -> anyhow::Result<()> {
    let real_user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    let sandbox_sid = crate::winutil::sid_bytes_from_string("S-1-5-21-10-20-30-75")?;
    let sandbox_local = crate::token::LocalSid::from_string("S-1-5-21-10-20-30-75")?;
    let (auth_sid, auth_group) = authorized_group_for_test();

    for version in [
        crate::branding::LEGACY_SETUP_VERSION,
        crate::branding::TCP_LOOPBACK_SETUP_VERSION,
        SETUP_VERSION,
    ] {
        for mode in [SetupMode::Full, SetupMode::ProvisionOnly] {
            let temp = tempfile::tempdir()?;
            let sbx_dir = crate::setup::sandbox_dir(temp.path());
            let secrets_dir = crate::setup::sandbox_secrets_dir(temp.path());
            fs::create_dir_all(&sbx_dir)?;
            fs::create_dir_all(&secrets_dir)?;
            let existing_users = secrets_dir.join("sandbox_users.json");
            fs::write(&existing_users, b"existing-creds")?;

            let mut value = super::tests::payload_json();
            value["codex_home"] = serde_json::json!(temp.path());
            value["version"] = serde_json::json!(version);
            value["real_user"] = serde_json::json!(real_user);
            let mut payload: Payload = serde_json::from_value(value)?;
            payload.mode = mode;

            super::lock_persistent_sandbox_dirs_with_group(
                &payload,
                &sandbox_sid,
                &auth_group,
                &mut std::io::sink(),
                &super::secrets_deny_ops(),
            )?;

            for path in [&secrets_dir, &existing_users] {
                assert!(
                    secrets_deny_present(path, auth_sid.as_ptr()),
                    "v{version} ({mode:?}): {} must carry permanent authorized deny",
                    path.display()
                );
                assert!(
                    secrets_deny_present(path, sandbox_local.as_ptr()),
                    "v{version} ({mode:?}): {} must carry permanent sandbox deny",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

/// Locking `.sandbox-secrets` returns a pinned handle (without
/// `FILE_SHARE_DELETE`) and `write_secrets` publishes `sandbox_users.json`
/// directly through that locked directory handle in EVERY setup mode
/// (`ProvisionOnly`, `Full`, `InteractiveProvision`), so `.sandbox-secrets`
/// cannot be swapped between lock and publish and newly written credentials
/// inherit both permanent denies from birth.
#[test]
fn secrets_dir_is_locked_before_publishing_credentials_and_atomic_replace_inherits_deny()
-> anyhow::Result<()> {
    let real_user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    let sandbox_sid = crate::winutil::sid_bytes_from_string("S-1-5-21-10-20-30-75")?;
    let sandbox_local = crate::token::LocalSid::from_string("S-1-5-21-10-20-30-75")?;
    let (auth_sid, auth_group) = authorized_group_for_test();

    for mode in [
        SetupMode::ProvisionOnly,
        SetupMode::Full,
        SetupMode::InteractiveProvision,
    ] {
        let temp = tempfile::tempdir()?;
        fs::create_dir_all(crate::setup::sandbox_dir(temp.path()))?;
        let mut value = super::tests::payload_json();
        value["codex_home"] = serde_json::json!(temp.path());
        value["real_user"] = serde_json::json!(real_user);
        let mut payload: Payload = serde_json::from_value(value)?;
        payload.mode = mode;

        let locked_secrets = super::lock_persistent_sandbox_dirs_with_group(
            &payload,
            &sandbox_sid,
            &auth_group,
            &mut std::io::sink(),
            &super::secrets_deny_ops(),
        )?;

        // While the locked handle is held, `.sandbox-secrets` cannot be renamed
        // or swapped out from underneath credential publishing.
        let secrets_dir = crate::setup::sandbox_secrets_dir(temp.path());
        assert!(
            fs::rename(&secrets_dir, temp.path().join("swapped-secrets")).is_err(),
            "mode {mode:?}: locked secrets handle must block renaming .sandbox-secrets"
        );

        super::sandbox_users::write_secrets(
            temp.path(),
            &locked_secrets,
            "offline",
            "pwd1",
            "online",
            "pwd2",
            "auth_off",
            "auth_on",
        )?;

        let creds = secrets_dir.join("sandbox_users.json");
        assert!(creds.is_file(), "mode {mode:?}: credentials must be published");
        for sid_ptr in [auth_sid.as_ptr(), sandbox_local.as_ptr()] {
            let (dacl, descriptor) = unsafe { fetch_dacl_handle(&creds)? };
            let covered = unsafe {
                crate::acl::dacl_has_propagating_deny_covering(
                    dacl,
                    sid_ptr,
                    SANDBOX_SECRETS_DENY_MASK,
                    /*container*/ false,
                )
            };
            unsafe { LocalFree(descriptor as HLOCAL) };
            assert!(
                covered?,
                "mode {mode:?}: newly published credentials must immediately be effectively denied"
            );
        }

        // Re-publishing through the same locked handle replaces the file
        // atomically and preserves both permanent denies.
        super::sandbox_users::write_secrets(
            temp.path(),
            &locked_secrets,
            "offline2",
            "pwd3",
            "online2",
            "pwd4",
            "auth_off2",
            "auth_on2",
        )?;
        let content = fs::read_to_string(&creds)?;
        assert!(
            content.contains("offline2"),
            "mode {mode:?}: atomic replace through locked handle must update credentials"
        );
    }
    Ok(())
}

/// Hard-linked files inside `.sandbox-secrets` share their DACL with names
/// outside the directory; both repair and directory-lock rebuild must reject
/// them without modifying the outside file's ACL.
#[test]
fn secrets_deny_repair_rejects_hard_linked_child_without_modifying_outside_file()
-> anyhow::Result<()> {
    let real_user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    let sandbox_sid = crate::winutil::sid_bytes_from_string("S-1-5-21-10-20-30-75")?;
    let (_, group) = authorized_group_for_test();

    for mode in [SetupMode::ProvisionOnly, SetupMode::Full] {
        let temp = tempfile::tempdir()?;
        let sbx_dir = crate::setup::sandbox_dir(temp.path());
        let secrets = crate::setup::sandbox_secrets_dir(temp.path());
        fs::create_dir_all(&sbx_dir)?;
        fs::create_dir_all(&secrets)?;
        let outside = temp.path().join("outside-file.txt");
        fs::write(&outside, b"outside")?;
        let hard_link = secrets.join("linked-secret.json");
        fs::hard_link(&outside, &hard_link)?;

        let before = dacl_bytes(&outside);

        // 1. Refresh/repair path must reject the multi-link child before
        //    calling SetSecurityInfo on it.
        let err = verify_or_repair_authorized_secrets_deny(
            &secrets,
            &group,
            mode,
            &mut std::io::sink(),
            "test",
            &super::secrets_deny_ops(),
        )
        .expect_err("hard-linked child inside secrets dir must be rejected");
        let failure = extract_setup_failure(&err).expect("structured lock failure");
        assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
        assert!(
            failure.message.contains("multiple hard links"),
            "mode {mode:?}: unexpected message: {}",
            failure.message
        );
        assert_eq!(
            dacl_bytes(&outside),
            before,
            "mode {mode:?}: outside file DACL must remain untouched by repair"
        );

        // 2. Directory lock rebuild must also reject the multi-link child
        //    before rebuilding `.sandbox-secrets` DACL (preventing inheritance
        //    propagation to the outside file).
        let mut value = super::tests::payload_json();
        value["codex_home"] = serde_json::json!(temp.path());
        value["real_user"] = serde_json::json!(real_user);
        let mut payload: Payload = serde_json::from_value(value)?;
        payload.mode = mode;

        let err = super::lock_persistent_sandbox_dirs_with_group(
            &payload,
            &sandbox_sid,
            &group,
            &mut std::io::sink(),
            &super::secrets_deny_ops(),
        )
        .err()
        .expect("hard-linked child must block directory lock rebuild");
        let failure = extract_setup_failure(&err).expect("structured lock failure");
        assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
        assert!(
            failure.message.contains("multiple hard links"),
            "mode {mode:?}: unexpected lock message: {}",
            failure.message
        );
        assert_eq!(
            dacl_bytes(&outside),
            before,
            "mode {mode:?}: outside file DACL must remain untouched by directory rebuild"
        );
    }
    Ok(())
}

/// Nested subdirectories inside `.sandbox-secrets` could hide hard-linked
/// descendants that Windows `SetSecurityInfo` automatic inheritance would
/// otherwise mutate. Because `.sandbox-secrets` is flat, both repair and
/// directory-lock rebuild must reject subdirectories BEFORE writing any
/// inheritable DACL, leaving outside hard-linked files completely untouched.
#[test]
fn secrets_deny_repair_rejects_nested_hard_link_in_subdirectory_without_modifying_outside_file()
-> anyhow::Result<()> {
    let real_user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    let sandbox_sid = crate::winutil::sid_bytes_from_string("S-1-5-21-10-20-30-75")?;
    let (_, group) = authorized_group_for_test();

    for mode in [SetupMode::ProvisionOnly, SetupMode::Full] {
        let temp = tempfile::tempdir()?;
        let sbx_dir = crate::setup::sandbox_dir(temp.path());
        let secrets = crate::setup::sandbox_secrets_dir(temp.path());
        let nested_dir = secrets.join("nested-subdir");
        fs::create_dir_all(&sbx_dir)?;
        fs::create_dir_all(&nested_dir)?;
        let outside = temp.path().join("outside-nested-target.txt");
        fs::write(&outside, b"outside")?;
        let nested_hard_link = nested_dir.join("linked-nested.json");
        fs::hard_link(&outside, &nested_hard_link)?;

        let before = dacl_bytes(&outside);

        // 1. Refresh/repair must reject the unexpected subdirectory BEFORE
        //    calling SetSecurityInfo on `.sandbox-secrets`.
        let err = verify_or_repair_authorized_secrets_deny(
            &secrets,
            &group,
            mode,
            &mut std::io::sink(),
            "test",
            &super::secrets_deny_ops(),
        )
        .expect_err("subdirectory inside secrets dir must be rejected");
        let failure = extract_setup_failure(&err).expect("structured lock failure");
        assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
        assert!(
            failure.message.contains("unexpected subdirectory"),
            "mode {mode:?}: unexpected message: {}",
            failure.message
        );
        assert_eq!(
            dacl_bytes(&outside),
            before,
            "mode {mode:?}: outside file DACL must remain untouched when nested hard link exists"
        );

        // 2. Directory lock rebuild must also reject the subdirectory BEFORE
        //    rebuilding `.sandbox-secrets` DACL.
        let mut value = super::tests::payload_json();
        value["codex_home"] = serde_json::json!(temp.path());
        value["real_user"] = serde_json::json!(real_user);
        let mut payload: Payload = serde_json::from_value(value)?;
        payload.mode = mode;

        let err = super::lock_persistent_sandbox_dirs_with_group(
            &payload,
            &sandbox_sid,
            &group,
            &mut std::io::sink(),
            &super::secrets_deny_ops(),
        )
        .err()
        .expect("subdirectory inside secrets dir must block directory lock rebuild");
        let failure = extract_setup_failure(&err).expect("structured lock failure");
        assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
        assert!(
            failure.message.contains("unexpected subdirectory"),
            "mode {mode:?}: unexpected lock message: {}",
            failure.message
        );
        assert_eq!(
            dacl_bytes(&outside),
            before,
            "mode {mode:?}: outside file DACL must remain untouched by directory rebuild"
        );
    }
    Ok(())
}

/// Even if a hard link is planted inside `.sandbox-secrets` concurrently after
/// child pre-validation and before `apply_rebuilt_sandbox_dacl` runs, disabling
/// automatic child propagation (`propagate_to_children = false`) guarantees the
/// directory DACL rebuild never mutates the outside hard-linked file, while
/// newly created files inside `.sandbox-secrets` still inherit both permanent
/// denies at birth.
#[test]
fn apply_rebuilt_secrets_dacl_does_not_propagate_to_raced_hard_link() -> anyhow::Result<()> {
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY;
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
    use windows_sys::Win32::Storage::FileSystem::FILE_TRAVERSE;
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

    let real_user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    let sandbox_sid = crate::winutil::sid_bytes_from_string("S-1-5-21-10-20-30-75")?;
    let sandbox_local = crate::token::LocalSid::from_string("S-1-5-21-10-20-30-75")?;
    let auth_sid_bytes = crate::winutil::sid_bytes_from_string("S-1-5-21-10-20-30-77")?;
    let auth_local = crate::token::LocalSid::from_string("S-1-5-21-10-20-30-77")?;

    let temp = tempfile::tempdir()?;
    let secrets = crate::setup::sandbox_secrets_dir(temp.path());
    fs::create_dir(&secrets)?;
    let outside = temp.path().join("raced-outside.txt");
    fs::write(&outside, b"outside")?;
    let raced_link = secrets.join("raced-link.json");
    fs::hard_link(&outside, &raced_link)?;

    let before = dacl_bytes(&outside);
    let handle = super::open_secrets_dir_handle(
        &secrets,
        SetupMode::ProvisionOnly,
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        /*allow_create*/ false,
    )?;

    super::apply_rebuilt_sandbox_dacl(
        &secrets,
        Some(handle.as_handle()),
        &real_user,
        &sandbox_sid,
        super::DENY_ACCESS,
        SANDBOX_SECRETS_DENY_MASK,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
        &[(
            auth_sid_bytes.as_slice(),
            super::DENY_ACCESS,
            SANDBOX_SECRETS_DENY_MASK,
        )],
        DaclInheritance::Inherited,
        /*propagate_to_children*/ false,
    )?;

    assert_eq!(
        dacl_bytes(&outside),
        before,
        "non-propagating secrets DACL rebuild must never mutate a concurrently raced hard link"
    );

    let fresh = secrets.join("fresh_credentials.json");
    fs::write(&fresh, b"fresh")?;
    for sid_ptr in [sandbox_local.as_ptr(), auth_local.as_ptr()] {
        let (dacl, descriptor) = unsafe { fetch_dacl_handle(&fresh)? };
        let covered = unsafe {
            crate::acl::dacl_has_propagating_deny_covering(
                dacl,
                sid_ptr,
                SANDBOX_SECRETS_DENY_MASK,
                /*container*/ false,
            )
        };
        unsafe { LocalFree(descriptor as HLOCAL) };
        assert!(
            covered?,
            "newly created credentials file must still inherit both permanent denies"
        );
    }
    Ok(())
}

/// Handle-bound verification/repair refuses to follow a junction child placed
/// inside `.sandbox-secrets` and leaves the target outside untouched.
#[test]
fn secrets_deny_repair_rejects_junction_child_without_modifying_outside_target()
-> anyhow::Result<()> {
    for mode in [SetupMode::ProvisionOnly, SetupMode::Full] {
        let temp = tempfile::tempdir()?;
        let secrets = temp.path().join(".sandbox-secrets");
        let outside = temp.path().join("outside-target");
        fs::create_dir(&secrets)?;
        fs::create_dir(&outside)?;
        let junction = secrets.join("escape-junction");
        assert!(
            std::process::Command::new("cmd.exe")
                .args(["/c", "mklink", "/J"])
                .arg(&junction)
                .arg(&outside)
                .output()
                .expect("spawn mklink")
                .status
                .success(),
            "junction creation failed"
        );

        let before = dacl_bytes(&outside);
        let (_, group) = authorized_group_for_test();
        let err = verify_or_repair_authorized_secrets_deny(
            &secrets,
            &group,
            mode,
            &mut std::io::sink(),
            "test",
            &super::secrets_deny_ops(),
        )
        .expect_err("junction child inside secrets dir must be rejected");
        let failure = extract_setup_failure(&err).expect("structured lock failure");
        assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
        assert!(
            failure.message.contains("reparse point"),
            "mode {mode:?}: unexpected message: {}",
            failure.message
        );
        assert_eq!(
            dacl_bytes(&outside),
            before,
            "mode {mode:?}: outside target DACL must not be modified through junction"
        );
    }
    Ok(())
}

/// Empty-list v7 restore skips authorized reconcile ONLY when Windows confirms
/// `Missing` (`ERROR_NONE_MAPPED`), while failing closed on any lookup error
/// and failing closed if an approved-read request runs with a missing group.
#[test]
fn empty_list_v7_restore_skips_only_when_missing_and_fails_on_lookup_error() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(temp.path());
    let mut payload: Payload = serde_json::from_value(value)?;
    payload.authorized_read_paths.clear();

    // 1. Confirmed missing group + empty list => allowed to skip cleanly.
    let mut log = Vec::new();
    super::sync_authorized_read_acls_with(&payload, &AuthorizedSecretsGroup::Missing, &[], &mut log)?;
    assert!(
        String::from_utf8_lossy(&log).contains("authorized users group missing"),
        "missing group skip log expected"
    );

    // 2. Confirmed missing group + non-empty approved reads => must fail closed.
    payload.authorized_read_paths = vec![temp.path().join("approved")];
    let err = super::sync_authorized_read_acls_with(
        &payload,
        &AuthorizedSecretsGroup::Missing,
        &[],
        &mut std::io::sink(),
    )
    .expect_err("approved-read request with missing group must fail");
    let failure = extract_setup_failure(&err).expect("structured SID failure");
    assert_eq!(failure.code, crate::SetupErrorCode::HelperSidResolveFailed);

    // 3. Any non-ERROR_NONE_MAPPED lookup error fails closed in the shared
    //    resolver BEFORE sync_authorized_read_acls_with can skip revoking grants.
    let err = AuthorizedSecretsGroup::resolve_with(|_| Err(anyhow::anyhow!("RPC_S_SERVER_UNAVAILABLE")))
        .expect_err("transient lookup failure must never map to Missing");
    let failure = extract_setup_failure(&err).expect("structured SID failure");
    assert_eq!(failure.code, crate::SetupErrorCode::HelperSidResolveFailed);
    assert!(failure.message.contains("RPC_S_SERVER_UNAVAILABLE"));
    Ok(())
}

/// An existing home whose secrets directory predates the approved-read deny
/// (for example a v6 home upgraded to v7) must gain the deny on refresh.
#[test]
fn refresh_repairs_legacy_home_missing_authorized_secrets_deny() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets)?;
    let child = secrets.join("sandbox_users.json");
    fs::write(&child, b"credentials")?;
    fs::create_dir_all(crate::setup::sandbox_dir(temp.path()))?;

    let sid = authorized_test_psid();
    for path in [&secrets, &child] {
        assert!(
            !secrets_deny_present(path, sid.as_ptr()),
            "{} must start without the approved-read deny",
            path.display()
        );
    }

    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(temp.path());
    let payload: Payload = serde_json::from_value(value)?;
    let (_, group) = authorized_group_for_test();
    let mut log = Vec::new();
    super::ensure_persistent_authorized_secrets_deny_with(
        &payload,
        &group,
        &mut log,
        "refresh verify",
        &super::secrets_deny_ops(),
    )?;

    for path in [&secrets, &child] {
        assert!(
            secrets_deny_present(path, sid.as_ptr()),
            "{} must gain the approved-read deny during refresh",
            path.display()
        );
    }
    let text = String::from_utf8_lossy(&log);
    assert!(
        text.contains("applied permanent deny-read ACE"),
        "missing repair log: {text}"
    );
    Ok(())
}

/// The refresh check must not create a secrets directory: a home that has not
/// been provisioned yet is left untouched.
#[test]
fn refresh_does_not_create_missing_secrets_dir() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(temp.path());
    let payload: Payload = serde_json::from_value(value)?;
    let (_, group) = authorized_group_for_test();
    let mut log = Vec::new();
    super::ensure_persistent_authorized_secrets_deny_with(
        &payload,
        &group,
        &mut log,
        "refresh verify",
        &super::secrets_deny_ops(),
    )?;

    assert!(!crate::setup::sandbox_secrets_dir(temp.path()).exists());
    assert!(
        String::from_utf8_lossy(&log).contains("missing; skipping authorized deny repair"),
        "missing skip log"
    );
    Ok(())
}

/// The v7 secrets-deny refresh entry point must NOT use `Path::exists()` to
/// decide whether `.sandbox-secrets` is absent: a broken junction, an invalid
/// path, or a regular file in place of `.sandbox-secrets` must fail closed
/// instead of silently skipping protection checks.
#[test]
fn v7_refresh_secrets_check_fails_closed_on_broken_junction_and_open_errors() -> anyhow::Result<()>
{
    let (_, group) = authorized_group_for_test();

    // 1. Broken junction at `.sandbox-secrets`: `Path::exists()` returns
    //    `false`, yet the v7 entry point must fail closed!
    for mode in [SetupMode::Full, SetupMode::ProvisionOnly] {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("deleted-target");
        let secrets = crate::setup::sandbox_secrets_dir(temp.path());
        fs::create_dir(&target)?;
        assert!(
            std::process::Command::new("cmd.exe")
                .args(["/c", "mklink", "/J"])
                .arg(&secrets)
                .arg(&target)
                .output()
                .expect("spawn mklink")
                .status
                .success(),
            "junction creation failed"
        );
        fs::remove_dir(&target)?;
        assert!(
            !secrets.exists(),
            "precondition: Path::exists() reports false for a broken junction"
        );

        let mut value = super::tests::payload_json();
        value["codex_home"] = serde_json::json!(temp.path());
        let mut payload: Payload = serde_json::from_value(value)?;
        payload.mode = mode;

        let err = super::ensure_persistent_authorized_secrets_deny_with(
            &payload,
            &group,
            &mut std::io::sink(),
            "refresh verify",
            &super::secrets_deny_ops(),
        )
        .expect_err("broken junction at .sandbox-secrets must fail closed");
        let failure = extract_setup_failure(&err).expect("structured lock failure");
        assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);
        assert!(
            failure.message.contains("reparse point"),
            "mode {mode:?}: unexpected message: {}",
            failure.message
        );
    }

    // 2. Unopenable/invalid path where `Path::exists()` also returns `false`.
    let temp = tempfile::tempdir()?;
    let invalid_home = temp.path().join("bad<home");
    assert!(
        !crate::setup::sandbox_secrets_dir(&invalid_home).exists(),
        "precondition: Path::exists() reports false for invalid path"
    );
    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(invalid_home);
    let payload: Payload = serde_json::from_value(value)?;
    let err = super::ensure_persistent_authorized_secrets_deny_with(
        &payload,
        &group,
        &mut std::io::sink(),
        "refresh verify",
        &super::secrets_deny_ops(),
    )
    .expect_err("invalid-name open error must fail closed instead of skipping");
    let failure = extract_setup_failure(&err).expect("structured lock failure");
    assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);

    // 3. Regular file in place of `.sandbox-secrets` must fail closed.
    let temp = tempfile::tempdir()?;
    let secrets_file = crate::setup::sandbox_secrets_dir(temp.path());
    fs::write(&secrets_file, b"not a directory")?;
    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(temp.path());
    let payload: Payload = serde_json::from_value(value)?;
    let err = super::ensure_persistent_authorized_secrets_deny_with(
        &payload,
        &group,
        &mut std::io::sink(),
        "refresh verify",
        &super::secrets_deny_ops(),
    )
    .expect_err("regular file at .sandbox-secrets must fail closed");
    let failure = extract_setup_failure(&err).expect("structured lock failure");
    assert_eq!(failure.code, crate::SetupErrorCode::HelperSandboxLockFailed);

    Ok(())
}

/// Protocol 5/6 payloads must not gain the approved-read deny.
#[test]
fn legacy_payload_refresh_leaves_secrets_untouched() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let secrets = temp.path().join(".sandbox-secrets");
    fs::create_dir(&secrets)?;
    let child = secrets.join("sandbox_users.json");
    fs::write(&child, b"credentials")?;

    let sid = authorized_test_psid();
    let mut value = super::tests::payload_json();
    value["codex_home"] = serde_json::json!(temp.path());
    value["version"] = serde_json::json!(crate::branding::LEGACY_SETUP_VERSION);
    let payload: Payload = serde_json::from_value(value)?;
    // A provisioned-looking group proves the version gate, not group absence:
    // a legacy payload must return before any ACL work.
    let (_, group) = authorized_group_for_test();
    let mut log = Vec::new();
    super::ensure_persistent_authorized_secrets_deny_with(
        &payload,
        &group,
        &mut log,
        "refresh verify",
        &super::secrets_deny_ops(),
    )?;

    for path in [&secrets, &child] {
        assert!(
            !secrets_deny_present(path, sid.as_ptr()),
            "legacy payload must not touch {}",
            path.display()
        );
    }
    Ok(())
}
