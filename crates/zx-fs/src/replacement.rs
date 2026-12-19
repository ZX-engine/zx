//! Retained-handle replacement sources on Windows, including failure cleanup.
use cap_std::fs::{Dir, File};
use std::{
    ffi::OsStr,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::Ordering,
};

use crate::{TEMP_SEQUENCE, platform};

pub(super) struct ReplacementFile<'a> {
    parent: &'a Dir,
    file: File,
    published: bool,
}

impl<'a> ReplacementFile<'a> {
    pub(super) fn new(parent: &'a Dir) -> io::Result<Self> {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = format!(".zx-replace-{}-{sequence}", std::process::id());
        let file = platform::create_publication_source(parent, Path::new(&name))?;
        Ok(Self {
            parent,
            file,
            published: false,
        })
    }

    pub(super) fn as_file(&self) -> &File {
        &self.file
    }

    /// Publishes only into a vacant destination name. It never replaces an
    /// object that appeared after the caller validated the target.
    pub(super) fn publish_no_replace(&mut self, name: &OsStr) -> io::Result<()> {
        platform::rename_verified(&self.file, self.parent, name)?;
        self.published = true;
        Ok(())
    }
}

impl Read for ReplacementFile<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.file.read(bytes)
    }
}
impl Write for ReplacementFile<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
impl Seek for ReplacementFile<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file.seek(position)
    }
}
impl Drop for ReplacementFile<'_> {
    fn drop(&mut self) {
        if !self.published {
            // Best effort, but always address our retained object, never a name
            // that a concurrent writer could have reused for another file.
            let _ = platform::delete_verified(&self.file);
        }
    }
}
