use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_search::{SearchEngine, SearchMode, SearchRequest, SearchScope};

fn measured<T>(operation: impl FnOnce() -> T) -> (Duration, T) {
    let started = Instant::now();
    let value = operation();
    (started.elapsed(), value)
}

fn main() {
    for files in [100, 500, 1_000, 5_000] {
        run_scale(files);
    }
}

fn run_scale(file_count: usize) {
    let temporary = TempDir::new().expect("temporary search benchmark workspace");
    fs::create_dir(temporary.path().join(".zx")).unwrap();
    fs::create_dir(temporary.path().join("src")).unwrap();
    fs::create_dir(temporary.path().join("other")).unwrap();
    for number in 0..file_count {
        let directory = if number.is_multiple_of(2) {
            "src"
        } else {
            "other"
        };
        fs::write(
            temporary
                .path()
                .join(directory)
                .join(format!("file-{number:05}.txt")),
            format!("needle item {number}\nsecond NEEDLE line\n"),
        )
        .unwrap();
    }
    let index = Arc::new(
        ProjectIndex::open(
            Arc::new(WorkspaceFs::open(temporary.path()).unwrap()),
            IgnoreRules::default(),
            IndexOptions::default(),
        )
        .unwrap(),
    );
    index.scan().unwrap();
    let search = SearchEngine::new(Arc::clone(&index));

    let mut project = SearchRequest::exact("needle");
    project.limit = 10_000;
    let (project_time, project_result) = measured(|| search.search(&project).unwrap());

    let mut insensitive = SearchRequest::exact("needle");
    insensitive.mode = SearchMode::ExactCaseInsensitive;
    insensitive.limit = 10_000;
    let (insensitive_time, insensitive_result) = measured(|| search.search(&insensitive).unwrap());

    let first = index.snapshot().files().next().unwrap().clone();
    let mut single = SearchRequest::exact("needle");
    single.scope = SearchScope::File(first.id);
    let (single_time, single_result) = measured(|| search.search(&single).unwrap());

    let mut directory = SearchRequest::exact("needle");
    directory.scope = SearchScope::Directory("src".into());
    directory.limit = 10_000;
    let (directory_time, directory_result) = measured(|| search.search(&directory).unwrap());

    let mut large = SearchRequest::exact("line");
    large.limit = 10_000;
    let (large_time, large_result) = measured(|| search.search(&large).unwrap());
    let matched = project_result.matches.first().unwrap();
    let (context_time, context) = measured(|| search.context_from_match(matched, 0, 1).unwrap());

    println!("files={file_count}");
    report(
        "project exact",
        project_time,
        project_result.matches.len(),
        project_result.statistics.source_bytes_read,
    );
    report(
        "case insensitive",
        insensitive_time,
        insensitive_result.matches.len(),
        insensitive_result.statistics.source_bytes_read,
    );
    report(
        "single file",
        single_time,
        single_result.matches.len(),
        single_result.statistics.source_bytes_read,
    );
    report(
        "directory",
        directory_time,
        directory_result.matches.len(),
        directory_result.statistics.source_bytes_read,
    );
    report(
        "large result",
        large_time,
        large_result.matches.len(),
        large_result.statistics.source_bytes_read,
    );
    report("context", context_time, 1, context.bytes.len() as u64);
}

fn report(label: &str, elapsed: Duration, matches: usize, bytes: u64) {
    println!(
        "  {label}: {:.2} ms, matches={matches}, bytes={bytes}",
        elapsed.as_secs_f64() * 1_000.0
    );
}
