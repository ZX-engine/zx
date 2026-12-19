//! Measurement harness for the warm duplicate-scan repair (`STARTUP-DUPLICATE-SCAN`).
//!
//! Reproduces the runtime lifecycle that motivates the repair:
//! 1. `open + scan` — what `Runtime::start` performs at startup.
//! 2. a second unchanged scan — what the first `project`/`bugs` request performs.
//! 3. an externally modified file — proof that the warm path still detects real changes.
//!
//! The step timings and printed facts are comparable across repair states, so
//! the same example run on both sides of a change is directly comparable.

use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{ChangeKind, IndexOptions, ProjectIndex};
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

fn open_index(temporary: &Path) -> ProjectIndex {
    let filesystem = Arc::new(WorkspaceFs::open(temporary).unwrap());
    ProjectIndex::open(
        Arc::clone(&filesystem),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap()
}

fn timed(mut operation: impl FnMut()) -> Duration {
    let start = Instant::now();
    operation();
    start.elapsed()
}

fn timed_with<T>(mut operation: impl FnMut() -> T) -> (Duration, T) {
    let start = Instant::now();
    let value = operation();
    (start.elapsed(), value)
}

fn median_ms(samples: &[Duration]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort();
    sorted[sorted.len() / 2].as_secs_f64() * 1_000.0
}

fn single_ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn main() {
    let temporary = build_fixture();
    let index = open_index(temporary.path());

    // Step 1: the startup scan (Runtime::start) — first observation of the tree.
    let startup = timed(|| {
        index.scan().unwrap();
    });
    // Step 2: the duplicate scan performed by the first project/bugs request.
    let duplicate = timed(|| {
        index.scan().unwrap();
    });
    // Step 3: repeated warm unchanged scans (steady-state request load).
    let mut warm = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        warm.push(timed(|| {
            index.scan().unwrap();
        }));
    }
    // Step 4: external modification must still be detected by the warm scan.
    fs::write(
        temporary.path().join("src/file-0001.rs"),
        "totally different content that changes size and mtime\n",
    )
    .unwrap();
    let (detected, generation) = timed_with(|| {
        let report = index.scan().unwrap();
        assert!(
            report.changes.iter().any(|change| {
                change.kind == ChangeKind::Modified
                    && change
                        .new_path
                        .as_deref()
                        .is_some_and(|path| path.ends_with("file-0001.rs"))
            }),
            "warm scan must detect the external modification"
        );
        report.generation
    });
    // Step 5: warm again after the mutation.
    let mut warm_after_mutation = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        warm_after_mutation.push(timed(|| {
            index.scan().unwrap();
        }));
    }

    let snapshot = index.snapshot();
    let (full_loads, validated_skips) = index.generation_load_statistics();
    println!("files={FILES} samples={SAMPLES}");
    println!("startup scan          : {:.2} ms", single_ms(startup));
    println!("duplicate scan        : {:.2} ms", single_ms(duplicate));
    println!("median warm scan      : {:.2} ms", median_ms(&warm));
    println!(
        "external edit scan    : {:.2} ms (generation {generation})",
        single_ms(detected)
    );
    println!(
        "median warm after edit: {:.2} ms",
        median_ms(&warm_after_mutation)
    );
    println!("indexed files: {}", snapshot.len());
    println!("final generation: {}", snapshot.generation());
    println!("generation loads (full)    : {full_loads}");
    println!("generation loads (validated): {validated_skips}");
}
