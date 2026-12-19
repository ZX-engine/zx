//! Measurement harness for the exact/substring match loop (Stage `D2`).
//!
//! READ-ONLY: opens the newest persisted generation for the given workspace and
//! runs searches. No scan, no publication, no mutation of index state; file
//! bytes are opened and hash-verified exactly as the engine always requires.
//! Interleaved rounds give same-session medians. Per-query output:
//! elapsed, matches, files opened, source bytes read, files pruned by the
//! `D2` trigram-postings pre-filter.
//!
//! Usage: `cargo run -p zx-search --example search_cost -- [workspace]`

use std::{sync::Arc, time::Instant};

use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_search::{SearchEngine, SearchRequest};

const ROUNDS: usize = 5;

fn main() {
    let workspace = std::env::args().nth(1).unwrap_or_else(|| ".".to_owned());
    let filesystem = Arc::new(WorkspaceFs::open(&workspace).expect("workspace root"));
    let index = Arc::new(
        ProjectIndex::open(
            Arc::clone(&filesystem),
            IgnoreRules::default(),
            IndexOptions::default(),
        )
        .expect("open index"),
    );
    let engine = SearchEngine::new(index);

    // Needles are composed at runtime so the harness source never contains
    // its own probe needles verbatim: the harness itself is indexed as a
    // workspace file, and a verbatim needle would make "absent" probes find
    // the measurement code instead of nothing.
    let warm_needle = format!("ZX{}", "NON_MATCH_CMARKER_2718");
    let absent = format!("UNMAT{}", "CHABLE_ZX_2026");
    let absent_long = format!("ABSENT_{}", "MUCH_LONGER_PROBE_2026");
    let targets = [
        ("absent", absent.as_str()),
        ("present-path", "ProjectIndex"),
        ("present-core", "WorkspaceSession"),
        ("absent-long", absent_long.as_str()),
    ];

    // Warm-up: decode the generation, prime file caches.
    let warm = engine
        .search_exact(warm_needle.as_str())
        .expect("warmup search");
    println!(
        "warmup: files_opened={} source_bytes_read={}",
        warm.statistics.files_opened, warm.statistics.source_bytes_read
    );

    for round in 1..=ROUNDS {
        for (label, query) in targets {
            let mut request = SearchRequest::exact(query);
            request.limit = 200;
            let started = Instant::now();
            let response = engine.search(&request).expect("search");
            let elapsed = started.elapsed();
            println!(
                "round={round} label={label} elapsed_ms={:.1} matches={} files_opened={} source_bytes_read={} files_pruned={}",
                elapsed.as_secs_f64() * 1_000.0,
                response.matches.len(),
                response.statistics.files_opened,
                response.statistics.source_bytes_read,
                response.statistics.files_pruned,
            );
        }
    }
}
