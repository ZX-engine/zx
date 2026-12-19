//! Microbenchmark of capability-filesystem walk costs (STARTUP-DUPLICATE-SCAN):
//! splits the index-discovery syscall budget of a cold tree into
//! read-directory, per-path metadata, and read+hash phases. Used to size the
//! metadata-carry optimization and to re-baseline later index work.

use std::{fs, time::Instant};
use tempfile::TempDir;
use zx_fs::WorkspaceFs;

fn main() {
    let temporary = TempDir::new().unwrap();
    for number in 0..3000 {
        fs::write(
            temporary.path().join(format!("file-{number:04}.txt")),
            format!("content {number}\n"),
        )
        .unwrap();
    }
    let filesystem = WorkspaceFs::open(temporary.path()).unwrap();

    // warmup
    let entries = filesystem.read_directory_relative(".").unwrap();
    println!("entries first pass: {}", entries.len());
    for round in 0..2 {
        let started = Instant::now();
        let entries = filesystem.read_directory_relative(".").unwrap();
        let listing = started.elapsed();

        let started = Instant::now();
        for entry in entries.iter().take(1500) {
            filesystem
                .metadata_relative(format!("{}/{}", ".", entry.relative_path.display()))
                .unwrap();
        }
        let metadata_half = started.elapsed();

        let started = Instant::now();
        for number in 0..1000 {
            filesystem
                .read_relative(format!("file-{number:04}.txt"))
                .unwrap();
        }
        let reads = started.elapsed();

        println!(
            "round {round}: read_dir(3000 entries)={:.1} ms | metadata(1500 files)={:.1} ms | read+hash(1000 files)={:.1} ms",
            listing.as_secs_f64() * 1e3,
            metadata_half.as_secs_f64() * 2e3,
            reads.as_secs_f64() * 3e3,
        );
    }
}
