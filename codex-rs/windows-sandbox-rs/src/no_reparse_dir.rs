//! Opens local directories without traversing reparse points. Callers choose
//! access, sharing, and creation behavior and retain handles for their operation.
//! Handle-relative guard files keep pinned directories from becoming reparses.

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use rand::RngCore;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::ffi::c_void;
use std::mem::size_of;
use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Component;
use std::path::Path;
use std::path::Prefix;
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::NTSTATUS;
use windows_sys::Win32::Foundation::OBJ_CASE_INSENSITIVE;
use windows_sys::Win32::Foundation::OBJ_DONT_REPARSE;
use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
use windows_sys::Win32::Foundation::UNICODE_STRING;
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows_sys::Win32::Storage::FileSystem::FILE_FULL_DIR_INFO;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::FileFullDirectoryInfo;
use windows_sys::Win32::Storage::FileSystem::FileFullDirectoryRestartInfo;
use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandleEx;
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK_0;

const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OPEN_IF: u32 = 3;
const FILE_DIRECTORY_FILE: u32 = 1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_DELETE_ON_CLOSE: u32 = 0x1000;
const STATUS_REPARSE_POINT_ENCOUNTERED: NTSTATUS = 0xC000_050B_u32 as i32;

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UNICODE_STRING,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IO_STATUS_BLOCK,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> NTSTATUS;
}

/// Whether a no-reparse open may create the final directory.
#[derive(Clone, Copy, Debug)]
pub enum DirectoryOpenDisposition {
    OpenExisting,
    OpenOrCreate,
}

/// Validates an absolute local-drive directory path without accessing the filesystem.
///
/// Relative components and alternate data streams are not directory targets.
pub fn validate_local_directory_path(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute(),
        "directory path must be absolute: {}",
        path.display()
    );
    let mut components = path.components();
    match components.next() {
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => {}
        _ => bail!(
            "directory path must have a local disk prefix: {}",
            path.display()
        ),
    }
    for component in components {
        match component {
            Component::RootDir => {}
            Component::Normal(name) if !name.to_string_lossy().contains(':') => {}
            Component::Normal(_) => bail!("directory path cannot contain alternate data streams"),
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                bail!("directory path cannot contain relative or nested prefix components");
            }
        }
    }
    Ok(())
}

/// Opens a directory without following a reparse point in any path component.
/// Parent directories must exist even when creating the final directory.
///
/// Retain the handle through handle-based security mutations. To also prevent
/// renaming or deleting the directory, omit `FILE_SHARE_DELETE` and request
/// access that participates in sharing checks, such as `FILE_TRAVERSE`.
pub fn open_directory_no_reparse(
    path: &Path,
    desired_access: u32,
    share_access: u32,
    disposition: DirectoryOpenDisposition,
) -> Result<OwnedHandle> {
    let mut nt_path = local_directory_nt_path(path)?;
    open_no_reparse(
        ptr::null_mut(),
        &mut nt_path,
        desired_access,
        share_access,
        match disposition {
            DirectoryOpenDisposition::OpenExisting => FILE_OPEN,
            DirectoryOpenDisposition::OpenOrCreate => FILE_OPEN_IF,
        },
        FILE_DIRECTORY_FILE,
    )
    .with_context(|| format!("open directory {}", path.display()))
}

/// Opens a directory without following reparse points in any component, with
/// synchronous I/O flags so handle-based enumeration (`GetFileInformationByHandleEx`)
/// can run directly on the returned handle.
pub(crate) fn open_directory_no_reparse_sync(
    path: &Path,
    desired_access: u32,
    share_access: u32,
    disposition: DirectoryOpenDisposition,
) -> Result<OwnedHandle> {
    let mut nt_path = local_directory_nt_path(path)?;
    open_no_reparse(
        ptr::null_mut(),
        &mut nt_path,
        desired_access | SYNCHRONIZE,
        share_access,
        match disposition {
            DirectoryOpenDisposition::OpenExisting => FILE_OPEN,
            DirectoryOpenDisposition::OpenOrCreate => FILE_OPEN_IF,
        },
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
    )
    .with_context(|| format!("open directory {}", path.display()))
}

/// Opens a direct child entry relative to a pinned directory handle without
/// following any reparse point on the child.
pub(crate) fn open_child_no_reparse(
    directory: BorrowedHandle<'_>,
    name: &OsStr,
    desired_access: u32,
    share_access: u32,
) -> Result<OwnedHandle> {
    let mut wide: Vec<u16> = name.encode_wide().collect();
    ensure!(!wide.is_empty(), "child name must not be empty");
    ensure!(
        !wide
            .iter()
            .any(|&unit| unit == 0 || unit == b'\\' as u16 || unit == b'/' as u16 || unit == b':' as u16),
        "child name must be a single path component"
    );
    ensure!(
        name != OsStr::new(".") && name != OsStr::new(".."),
        "child name must not be a dot directory entry"
    );
    wide.push(0);
    open_no_reparse(
        directory.as_raw_handle() as HANDLE,
        &mut wide,
        desired_access,
        share_access,
        FILE_OPEN,
        /*create_options*/ 0,
    )
    .with_context(|| format!("open child entry {}", Path::new(name).display()))
}

/// Enumerates direct child entries directly from an open directory handle,
/// returning `(entry_name, file_attributes)` for every entry except `.` and `..`.
pub(crate) fn enumerate_directory_children_by_handle(
    directory: BorrowedHandle<'_>,
) -> Result<Vec<(OsString, u32)>> {
    let mut entries = Vec::new();
    // 8-byte aligned buffer for FILE_FULL_DIR_INFO entries.
    let mut buffer = vec![0_u64; 2048];
    let buffer_len = u32::try_from(buffer.len() * size_of::<u64>())?;
    let mut first = true;
    loop {
        let class = if first {
            first = false;
            FileFullDirectoryRestartInfo
        } else {
            FileFullDirectoryInfo
        };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle() as HANDLE,
                class,
                buffer.as_mut_ptr().cast(),
                buffer_len,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(std::io::Error::from_raw_os_error(err as i32))
                .context("GetFileInformationByHandleEx(FileFullDirectoryInfo)");
        }
        let base = buffer.as_ptr().cast::<u8>();
        let total_bytes = buffer_len as usize;
        let mut offset = 0_usize;
        loop {
            ensure!(
                offset + size_of::<FILE_FULL_DIR_INFO>() <= total_bytes,
                "directory enumeration buffer truncated"
            );
            let info = unsafe { &*base.add(offset).cast::<FILE_FULL_DIR_INFO>() };
            let name_bytes = info.FileNameLength as usize;
            let name_offset = offset + std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
            ensure!(
                name_bytes.is_multiple_of(size_of::<u16>())
                    && name_offset + name_bytes <= total_bytes,
                "directory entry name exceeds buffer"
            );
            let name_units = unsafe {
                std::slice::from_raw_parts(
                    base.add(name_offset).cast::<u16>(),
                    name_bytes / size_of::<u16>(),
                )
            };
            let name = OsString::from_wide(name_units);
            if name != OsStr::new(".") && name != OsStr::new("..") {
                entries.push((name, info.FileAttributes));
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset = offset
                .checked_add(info.NextEntryOffset as usize)
                .context("directory enumeration offset overflow")?;
        }
    }
    Ok(entries)
}

fn local_directory_nt_path(path: &Path) -> Result<Vec<u16>> {
    validate_local_directory_path(path)?;
    let source_offset = if matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
    ) {
        4
    } else {
        0
    };
    // Windows 10 also rejects the Object Manager drive-letter link under
    // OBJ_DONT_REPARSE. Resolve that alias only; never canonicalize filesystem
    // components, which must still be checked by NtCreateFile.
    let source: Vec<u16> = path.as_os_str().encode_wide().collect();
    let drive = [source[source_offset], b':' as u16, 0];
    let mut nt_path = vec![0_u16; 32_768];
    let length =
        unsafe { QueryDosDeviceW(drive.as_ptr(), nt_path.as_mut_ptr(), nt_path.len() as u32) };
    if length == 0 {
        return Err(std::io::Error::last_os_error()).context("resolve directory drive");
    }
    nt_path.truncate(
        nt_path
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(length as usize),
    );
    ensure!(
        is_disk_volume(&nt_path),
        "directory drive must resolve directly to a disk volume"
    );
    for unit in source.into_iter().skip(source_offset + 2) {
        nt_path.push(if unit == b'/' as u16 {
            b'\\' as u16
        } else {
            unit
        });
    }
    nt_path.push(0);
    Ok(nt_path)
}

fn is_disk_volume(target: &[u16]) -> bool {
    let Some((prefix, number)) = target.split_at_checked(br"\Device\HarddiskVolume".len()) else {
        return false;
    };
    // Do not pass other devices or volume subpaths to NtCreateFile.
    prefix
        .iter()
        .zip(br"\Device\HarddiskVolume")
        .all(|(&unit, expected)| {
            u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(expected))
        })
        && !number.is_empty()
        && number
            .iter()
            .all(|unit| (u16::from(b'0')..=u16::from(b'9')).contains(unit))
}

/// Keeps a directory nonempty, preventing in-place reparse conversion while the
/// returned handle is held. The fresh file cannot be renamed or deleted by other
/// opens and uses delete-on-close cleanup after the guard and its duplicates close.
///
/// Creation is relative to the pinned directory, never to its mutable pathname.
/// The caller must still validate that pathname after installing the guard and
/// retain its directory pins alongside the guard throughout privileged work.
pub fn create_directory_guard(directory: BorrowedHandle<'_>) -> Result<OwnedHandle> {
    let mut random = [0_u8; 8];
    rand::rngs::OsRng
        .try_fill_bytes(&mut random)
        .context("generate sandbox directory guard name")?;
    let guard_id = u64::from_le_bytes(random);
    let name = format!(".codex-provisioning-{guard_id:016x}.guard");
    let mut name: Vec<u16> = OsStr::new(&name).encode_wide().chain(Some(0)).collect();
    open_no_reparse(
        directory.as_raw_handle() as HANDLE,
        &mut name,
        FILE_READ_DATA | DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
    )
    .context("create sandbox directory guard")
}

pub(crate) fn open_no_reparse(
    root_directory: HANDLE,
    name: &mut [u16],
    desired_access: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
) -> Result<OwnedHandle> {
    let name_length = u16::try_from((name.len() - 1) * size_of::<u16>())
        .context("no-reparse path is too long")?;
    let maximum_length = u16::try_from(size_of_val(name)).context("no-reparse path is too long")?;
    let object_name = UNICODE_STRING {
        Length: name_length,
        MaximumLength: maximum_length,
        Buffer: name.as_mut_ptr(),
    };
    let object_attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory,
        object_name: &object_name,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        security_descriptor: ptr::null(),
        security_quality_of_service: ptr::null(),
    };
    let mut io_status_block = IO_STATUS_BLOCK {
        Anonymous: IO_STATUS_BLOCK_0 { Status: 0 },
        Information: 0,
    };
    let mut handle = std::ptr::null_mut();
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &object_attributes,
            &mut io_status_block,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share_access,
            disposition,
            create_options,
            ptr::null(),
            /*ea_length*/ 0,
        )
    };
    if status < 0 {
        if status == STATUS_REPARSE_POINT_ENCOUNTERED {
            bail!("path contains a reparse point");
        }
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(std::io::Error::from_raw_os_error(error as i32)).context("NtCreateFile");
    }
    ensure!(
        !handle.is_null() && handle != INVALID_HANDLE_VALUE,
        "NtCreateFile returned an invalid handle"
    );
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[cfg(test)]
#[path = "no_reparse_dir_tests.rs"]
mod tests;
