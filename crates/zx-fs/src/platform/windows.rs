// The only FFI boundary in zx-fs. Each call borrows live owned handles and
// synchronous, correctly aligned buffers; no handle ownership crosses FFI.
#![allow(unsafe_code)]

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, File, OpenOptions, OpenOptionsExt},
};
use std::{
    ffi::OsStr,
    mem::{offset_of, size_of},
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
};
use std::{io, path::Path};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_INFO, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FileDispositionInfo, SetFileInformationByHandle,
};
use windows_sys::Win32::{Foundation::RtlNtStatusToDosError, System::IO::IO_STATUS_BLOCK};

pub(crate) const SECURITY_MODEL: &str =
    "directory-handle-relative reparse-aware capability resolution";

pub(crate) fn open_root(path: &Path) -> io::Result<Dir> {
    // `cap-std` opens the root with its Windows sharing/race requirements and
    // performs later component resolution relative to this retained handle.
    Dir::open_ambient_dir(path, ambient_authority())
}

pub(crate) fn open_mutation_source(parent: &Dir, name: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    // Deny write and delete sharing before verification. An already-open
    // conflicting writer/deleter causes acquisition to fail, never a downgrade.
    options
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_READ);
    options.follow(FollowSymlinks::No);
    parent.open_with(name, &options)
}

pub(crate) fn create_publication_source(parent: &Dir, name: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
        .share_mode(FILE_SHARE_READ)
        .create_new(true);
    options.follow(FollowSymlinks::No);
    parent.open_with(name, &options)
}

pub(crate) fn rename_verified(source: &File, parent: &Dir, name: &OsStr) -> io::Result<()> {
    rename_handle(source, parent, name)
}

fn rename_handle(source: &File, parent: &Dir, name: &OsStr) -> io::Result<()> {
    // Only a single leaf is accepted; retained parent capabilities resolve
    // directories, and Windows keeps those directories pinned against rename.
    let path = Path::new(name);
    if path.file_name() != Some(name) || path.components().count() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rename requires a leaf name",
        ));
    }
    let wide: Vec<u16> = name.encode_wide().collect();
    let name_bytes = wide
        .len()
        .checked_mul(2)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let length = offset_of!(FILE_RENAME_INFORMATION, FileName)
        .checked_add(name_bytes)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .max(size_of::<FILE_RENAME_INFORMATION>());
    let buffer_size =
        u32::try_from(length).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name_length =
        u32::try_from(name_bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // usize supplies the ABI alignment needed by FILE_RENAME_INFORMATION's HANDLE.
    let mut buffer = vec![0usize; length.div_ceil(size_of::<usize>())];
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: allocation covers the aligned FILE_RENAME_INFORMATION header
    // and UTF-16 tail. The zero-initialized ReplaceIfExists byte remains FALSE,
    // so a destination that appeared after verification is never overwritten.
    // Both handles stay alive for the synchronous kernel call.
    let succeeded = unsafe {
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        (*info).RootDirectory = parent.as_raw_handle();
        (*info).FileNameLength = name_length;
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            wide.len(),
        );
        NtSetInformationFile(
            source.as_raw_handle(),
            &raw mut status_block,
            info.cast(),
            buffer_size,
            FileRenameInformation,
        )
    };
    if succeeded < 0 {
        // SAFETY: pure status-code conversion with no pointers or handles.
        let code = unsafe { RtlNtStatusToDosError(succeeded) };
        Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
            code.to_ne_bytes(),
        )))
    } else {
        Ok(())
    }
}

pub(crate) fn delete_verified(source: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: a live DELETE-capable borrowed handle and valid fixed-size
    // structure are supplied for the duration of this synchronous call.
    let succeeded = unsafe {
        SetFileInformationByHandle(
            source.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&info).cast(),
            u32::try_from(size_of::<FILE_DISPOSITION_INFO>()).expect("fixed Win32 structure size"),
        )
    };
    if succeeded == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
