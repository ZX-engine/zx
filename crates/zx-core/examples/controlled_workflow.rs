use std::{fmt::Write as _, fs, hint::black_box, path::Path, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_core::{ByteEdit, EditEngine, SearchEngine, SearchRequest, ZXEngine};

const FILES: usize = 500;
const MATCHES: usize = 110;

#[derive(Default)]
struct Counters {
    source_bytes_read: u64,
    duplicated_source_bytes: u64,
    source_bytes_written: u64,
    full_reads: u64,
    full_writes: u64,
    filesystem_operations: u64,
}

fn main() {
    let direct = fixture();
    let zx = fixture();
    let started = Instant::now();
    let direct_counters = direct_workflow(direct.path());
    let direct_time = started.elapsed();
    let started = Instant::now();
    let zx_counters = zx_workflow(zx.path());
    let zx_time = started.elapsed();
    println!(
        "controlled_ai_style,direct_ms,zx_ms,ratio_direct_over_zx,direct_read_bytes,zx_read_bytes,direct_duplicate_bytes,zx_duplicate_bytes,direct_written_bytes,zx_written_bytes,direct_full_reads,zx_full_reads,direct_full_writes,zx_full_writes,direct_fs_ops,zx_fs_ops"
    );
    println!(
        "workflow,{:.3},{:.3},{:.4},{},{},{},{},{},{},{},{},{},{},{},not_observed",
        direct_time.as_secs_f64() * 1_000.0,
        zx_time.as_secs_f64() * 1_000.0,
        direct_time.as_secs_f64() / zx_time.as_secs_f64(),
        direct_counters.source_bytes_read,
        zx_counters.source_bytes_read,
        direct_counters.duplicated_source_bytes,
        zx_counters.duplicated_source_bytes,
        direct_counters.source_bytes_written,
        zx_counters.source_bytes_written,
        direct_counters.full_reads,
        zx_counters.full_reads,
        direct_counters.full_writes,
        zx_counters.full_writes,
        direct_counters.filesystem_operations,
    );
}

fn fixture() -> TempDir {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(
        temporary.path().join("Cargo.toml"),
        "[package]\nname='controlled-workflow'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::create_dir(temporary.path().join("src")).unwrap();
    for number in 0..FILES {
        let content = if number == 0 {
            (0..MATCHES).fold(String::new(), |mut content, match_number| {
                writeln!(content, "needle item {match_number:03}").unwrap();
                content
            })
        } else {
            format!("ordinary project content {number:03}\n")
        };
        fs::write(
            temporary
                .path()
                .join("src")
                .join(format!("file-{number:04}.txt")),
            content,
        )
        .unwrap();
    }
    temporary
}

fn direct_workflow(root: &Path) -> Counters {
    let mut counters = Counters::default();
    let files = direct_discover(root, &mut counters);
    let unique_bytes = files
        .iter()
        .map(|path| fs::metadata(path).unwrap().len())
        .sum::<u64>();
    counters.filesystem_operations += u64::try_from(files.len()).unwrap();
    let first = direct_search(&files, b"needle", &mut counters);
    let target = &first[0].0;
    let context = direct_read(target, &mut counters);
    black_box(&context[..context.len().min(256)]);
    direct_batch(target, &first[..10], b"target", &mut counters);
    let second = direct_search(&files, b"needle", &mut counters);
    let range = direct_read(target, &mut counters);
    black_box(&range[..range.len().min(128)]);
    direct_batch(target, &second[..100], b"target", &mut counters);
    let verified = direct_read(target, &mut counters);
    assert!(!verified.windows(6).any(|window| window == b"needle"));
    counters.duplicated_source_bytes = counters.source_bytes_read.saturating_sub(unique_bytes);
    counters
}

fn direct_discover(root: &Path, counters: &mut Counters) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(root.join("src")).unwrap() {
        counters.filesystem_operations += 1;
        let path = entry.unwrap().path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn direct_search(
    files: &[std::path::PathBuf],
    query: &[u8],
    counters: &mut Counters,
) -> Vec<(std::path::PathBuf, usize, usize)> {
    let mut matches = Vec::new();
    for path in files {
        let bytes = direct_read(path, counters);
        for start in find_all(&bytes, query) {
            matches.push((path.clone(), start, start + query.len()));
        }
    }
    matches
}

fn direct_read(path: &Path, counters: &mut Counters) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    counters.source_bytes_read += u64::try_from(bytes.len()).unwrap();
    counters.full_reads += 1;
    counters.filesystem_operations += 1;
    bytes
}

fn direct_batch(
    path: &Path,
    matches: &[(std::path::PathBuf, usize, usize)],
    replacement: &[u8],
    counters: &mut Counters,
) {
    let mut bytes = direct_read(path, counters);
    for (_, start, end) in matches.iter().rev() {
        bytes.splice(*start..*end, replacement.iter().copied());
    }
    fs::write(path, &bytes).unwrap();
    counters.source_bytes_written += u64::try_from(bytes.len()).unwrap();
    counters.full_writes += 1;
    counters.filesystem_operations += 1;
}

fn zx_workflow(root: &Path) -> Counters {
    let engine = ZXEngine::default();
    let session = engine.init_workspace(root).unwrap();
    let scan = session.scan_index().unwrap();
    let index = Arc::new(session.open_index().unwrap());
    let initial_bytes = index
        .snapshot()
        .files()
        .map(|record| record.size)
        .sum::<u64>();
    let search = SearchEngine::new(Arc::clone(&index));
    let editor = EditEngine::new(Arc::clone(&index));
    let mut request = SearchRequest::exact("needle");
    request.limit = 200;
    let first = search.search(&request).unwrap();
    let context = search.context_from_match(&first.matches[0], 2, 2).unwrap();
    let context_bytes = u64::try_from(context.bytes.len()).unwrap();
    black_box(context.bytes);
    let record = index
        .snapshot()
        .file(first.matches[0].file_id)
        .unwrap()
        .clone();
    let edits = first.matches[..10]
        .iter()
        .map(|matched| ByteEdit {
            start_byte: matched.start_byte,
            end_byte: matched.end_byte,
            replacement: b"target".to_vec(),
        })
        .collect::<Vec<_>>();
    let first_edit = editor
        .apply_ranges(record.id, record.content_hash, &edits)
        .unwrap();
    let second = search.search(&request).unwrap();
    let range = index.read_range(record.id, 0, 128).unwrap();
    let range_bytes = u64::try_from(range.len()).unwrap();
    black_box(range);
    let current = index.snapshot().file(record.id).unwrap().clone();
    let edits = second.matches[..100]
        .iter()
        .map(|matched| ByteEdit {
            start_byte: matched.start_byte,
            end_byte: matched.end_byte,
            replacement: b"target".to_vec(),
        })
        .collect::<Vec<_>>();
    let second_edit = editor
        .apply_ranges(current.id, current.content_hash, &edits)
        .unwrap();
    let verified = index.read_file(record.id).unwrap();
    let verified_bytes = u64::try_from(verified.len()).unwrap();
    assert!(!verified.windows(6).any(|window| window == b"needle"));
    engine.shutdown();
    let source_bytes_read = initial_bytes
        + first.statistics.source_bytes_read
        + context_bytes
        + second.statistics.source_bytes_read
        + first_edit.bytes_read
        + range_bytes
        + second_edit.bytes_read
        + verified_bytes;
    Counters {
        source_bytes_read,
        duplicated_source_bytes: source_bytes_read.saturating_sub(initial_bytes),
        source_bytes_written: first_edit.bytes_written + second_edit.bytes_written,
        full_reads: u64::try_from(
            scan.content_files_read
                + first.statistics.files_opened
                + second.statistics.files_opened
                + 3,
        )
        .unwrap(),
        full_writes: 2,
        filesystem_operations: 0,
    }
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(index, window)| (window == needle).then_some(index))
        .collect()
}
