use cap_std::{ambient_authority, fs::Dir};
use std::{io, path::Path};

pub(crate) const SECURITY_MODEL: &str = "directory-fd-relative capability resolution";

pub(crate) fn open_root(path: &Path) -> io::Result<Dir> {
    Dir::open_ambient_dir(path, ambient_authority())
}

// POSIX unlinkat/renameat (including RENAME_NOREPLACE) re-resolve the
// source name. They cannot implement the identity-bound contract.
pub(crate) fn open_mutation_source(_parent: &Dir, _name: &Path) -> io::Result<cap_std::fs::File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "identity-bound namespace mutation is unavailable on this platform",
    ))
}

pub(crate) fn rename_verified(
    _source: &cap_std::fs::File,
    _parent: &Dir,
    _name: &std::ffi::OsStr,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "identity-bound rename is unavailable on this platform",
    ))
}

pub(crate) fn delete_verified(_source: &cap_std::fs::File) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "identity-bound deletion is unavailable on this platform",
    ))
}
