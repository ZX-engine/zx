use std::{fs, hint::black_box, time::Instant};
use zx_core::ZXEngine;
use zx_fs::WorkspaceFs;
use zx_project::discover;

fn main() {
    let fixture = tempfile::tempdir().expect("temporary benchmark workspace");
    fs::write(
        fixture.path().join("Cargo.toml"),
        b"[package]\nname='bench'\n",
    )
    .unwrap();
    fs::write(fixture.path().join("small.txt"), b"small file\n").unwrap();
    fs::write(
        fixture.path().join("large.txt"),
        vec![b'x'; 8 * 1024 * 1024],
    )
    .unwrap();
    let engine = ZXEngine::default();
    engine.init_workspace(fixture.path()).unwrap();
    let filesystem = WorkspaceFs::open(fixture.path()).unwrap();

    measure("workspace discovery", 1_000, || {
        black_box(discover(fixture.path()).unwrap())
    });
    measure("metadata read", 1_000, || {
        black_box(engine.open_workspace(fixture.path()).unwrap())
    });
    measure("single file metadata", 10_000, || {
        black_box(filesystem.metadata("small.txt").unwrap())
    });
    measure("small file read", 10_000, || {
        black_box(filesystem.read("small.txt").unwrap())
    });
    measure("large file read", 20, || {
        black_box(filesystem.read("large.txt").unwrap())
    });
    measure("path validation rejection", 10_000, || {
        black_box(filesystem.resolve_existing("../escape").unwrap_err())
    });
    measure("large file hash", 20, || {
        black_box(filesystem.hash_file("large.txt").unwrap())
    });
}

fn measure<T>(name: &str, iterations: u32, mut operation: impl FnMut() -> T) {
    for _ in 0..3 {
        black_box(operation());
    }
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(operation());
    }
    let elapsed = started.elapsed();
    println!(
        "{name}: {:.2} µs/op ({iterations} iterations)",
        elapsed.as_secs_f64() * 1_000_000.0 / f64::from(iterations)
    );
}
