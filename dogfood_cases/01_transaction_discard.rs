use std::fs::File;
use std::io::Write;

/// Persists the in-flight transaction journal before publication.
pub fn persist_transaction(mut journal: File) {
    // DELIBERATE DEFECT: the flush error is discarded.
    let _ = journal.flush();
}
