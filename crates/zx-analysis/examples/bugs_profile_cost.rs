//! Measurement harness for `BUGS-DEFAULT-CACHE`.
//!
//! Documents the practical effect of the Fast default (an omitted-depth
//! `{"op":"bugs"}` request now runs the fast survey instead of deep analysis)
//! and the proven-current report-cache contract: identical requests against an
//! unchanged generation are served from cache without re-analysis.
//!
//! Timings are release-build measurements; find the before/after table in
//! ZX_REPAIR_WORK_20261019/stageC2-measure.

use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};

use tempfile::TempDir;
use zx_analysis::{BugSearchDepth, BugSearchEngine, BugSearchRequest};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

const FILES: usize = 240;

fn build_fixture() -> TempDir {
    let temporary = TempDir::new().expect("temporary benchmark workspace");
    fs::create_dir(temporary.path().join(".zx")).unwrap();
    fs::create_dir(temporary.path().join("src")).unwrap();
    for number in 0..FILES {
        let body = format!(
            r#"// file {number}
pub const LIMIT_{number}: usize = {number};

pub fn item_{number}(input: usize) -> usize {{
    let staged = input * LIMIT_{number};
    if staged > LIMIT_{number} {{
        todo!("handle overflow {number}");
    }}
    staged
}}

pub fn raw_access_{number}() -> u32 {{
    unsafe {{ usize::try_from(LIMIT_{number}).unwrap_or(0) as u32 }}
}}

#[ignore]
#[test]
fn outdated_example_{number}() {{ assert_eq!(1, 2); }}
"#
        );
        fs::write(
            temporary.path().join(format!("src/item-{number:04}.rs")),
            body,
        )
        .unwrap();
    }
    temporary
}

fn timed_report(engine: &BugSearchEngine, request: &BugSearchRequest) -> (Duration, usize, u64) {
    let started = Instant::now();
    let report = engine.search(request).unwrap();
    let findings = report.findings.len();
    (started.elapsed(), findings, report.generation)
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn main() {
    let temporary = build_fixture();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(
            Arc::clone(&filesystem),
            IgnoreRules::default(),
            IndexOptions::default(),
        )
        .unwrap(),
    );
    let engine = BugSearchEngine::new(index);
    let fast = BugSearchRequest::project(BugSearchDepth::Fast);
    let deep = BugSearchRequest::project(BugSearchDepth::Deep);
    let exhaustive = BugSearchRequest::project(BugSearchDepth::Exhaustive);

    let fast_cold = timed_report(&engine, &fast);
    let fast_warm = timed_report(&engine, &fast);
    let (fast_hits, fast_runs) = engine.report_cache_statistics();
    assert_eq!(
        (fast_hits, fast_runs),
        (1, 1),
        "warm hit must not re-analyze"
    );

    let deep_cold = timed_report(&engine, &deep);
    let deep_warm = timed_report(&engine, &deep);

    let exhaustive_cold = timed_report(&engine, &exhaustive);
    let exhaustive_warm = timed_report(&engine, &exhaustive);

    println!("files={FILES}");
    println!(
        "fast cold      : {:.1} ms (findings {}, gen {})",
        ms(fast_cold.0),
        fast_cold.1,
        fast_cold.2
    );
    println!(
        "fast cache hit : {:.1} ms (findings {}, gen {})",
        ms(fast_warm.0),
        fast_warm.1,
        fast_warm.2
    );
    println!(
        "deep cold      : {:.1} ms (findings {}, gen {})",
        ms(deep_cold.0),
        deep_cold.1,
        deep_cold.2
    );
    println!(
        "deep cache hit : {:.1} ms (findings {}, gen {})",
        ms(deep_warm.0),
        deep_warm.1,
        deep_warm.2
    );
    println!(
        "exhaustive cold: {:.1} ms (findings {}, gen {})",
        ms(exhaustive_cold.0),
        exhaustive_cold.1,
        exhaustive_cold.2
    );
    println!(
        "exhaustive hit : {:.1} ms (findings {}, gen {})",
        ms(exhaustive_warm.0),
        exhaustive_warm.1,
        exhaustive_warm.2
    );
}
