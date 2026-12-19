//! Platform entry points for obtaining the initial ambient root capability.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) use unix::{
    SECURITY_MODEL, delete_verified, open_mutation_source, open_root, rename_verified,
};
#[cfg(windows)]
pub(crate) use windows::create_publication_source;
#[cfg(windows)]
pub(crate) use windows::{
    SECURITY_MODEL, delete_verified, open_mutation_source, open_root, rename_verified,
};

#[cfg(not(any(unix, windows)))]
compile_error!("zx-fs requires an audited platform capability backend");
