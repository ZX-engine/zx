//! Measurement harness for `INDEX-INCREMENTAL` publication materialization.
//!
//! READ-ONLY: builds a synthetic 3,000-file workspace, scans once, then times
//! the two ways a successor snapshot could materialize unchanged records:
//! 1. deep clone of every `FileRecord` — the pre-`INDEX-INCREMENTAL`
//!    publication path;
//! 2. `Arc<FileRecord>` re-share — the implemented warm-publication path.
//!
//! Both collections are actually built and dropped so the optimizer cannot
//! elide the work. Medians over 7 samples are printed per path.

use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};

use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

const FILES: usize = 3_000;
const SAMPLES: usize = 7;

fn build_fixture() -> TempDir {
    let temporary = TempDir::new().expect("temporary benchmark workspace");
    fs::create_dir(temporary.path().join(".zx")).unwrap();
    fs::create_dir(temporary.path().join("src")).unwrap();
    for number in 0..FILES {
        let body = format!("pub fn item_{number}() -> usize {{ {number} }}\n").repeat(8);
        fs::write(
            temporary.path().join(format!("src/file-{number:04}.rs")),
            body,
        )
        .unwrap();
    }
    temporary
}

fn median_ms(samples: &[Duration]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort();
    sorted[sorted.len() / 2].as_secs_f64() * 1_000.0
}

fn main() {
    let temporary = build_fixture();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    let index = ProjectIndex::open(
        Arc::clone(&filesystem),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .expect("open index");
    index.scan().expect("initial scan");
    let generation = index.snapshot().generation();

    let mut deep = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        let owned = index.snapshot().files().cloned().collect::<Vec<_>>();
        let elapsed = start.elapsed();
        deep.push(elapsed);
        std::hint::black_box(&owned);
    }

    let mut shared = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        let arcs = index.snapshot().file_arcs().cloned().collect::<Vec<_>>();
        let elapsed = start.elapsed();
        shared.push(elapsed);
        std::hint::black_box(&arcs);
    }

    println!("files={FILES} samples={SAMPLES} generation={generation}");
    println!(
        "deep-clone materialization (median): {:.2} ms",
        median_ms(&deep)
    );
    println!(
        "arc re-share materialization (median): {:.2} ms",
        median_ms(&shared)
    );
}
