//! Best-effort local JSONL lifecycle diagnostics.
use serde_json::json;
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

fn log_path() -> PathBuf {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| env::var_os("XDG_STATE_HOME").map(PathBuf::from))
        .or_else(|| {
            env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("state"))
        })
        .unwrap_or_else(env::temp_dir);

    base.join("ZX").join("logs").join("zx-runtime.jsonl")
}

fn bounded(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// Append one local event. Logging errors never change the command outcome.
/// Never pass source contents, request JSON, credentials, or secrets as detail.
pub fn record_event(
    component: &str,
    event: &str,
    outcome: &str,
    elapsed_ms: Option<u64>,
    detail: Option<&str>,
) {
    let path = log_path();
    let Some(parent) = path.parent() else {
        return;
    };

    if fs::create_dir_all(parent).is_err() {
        return;
    }

    if fs::metadata(&path).is_ok_and(|metadata| metadata.len() >= MAX_LOG_BYTES) {
        let previous = parent.join("zx-runtime.previous.jsonl");
        let _ = fs::remove_file(&previous);

        if fs::rename(&path, previous).is_err() {
            return;
        }
    }

    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        });

    let row = json!({
        "timestamp_unix_ms": timestamp_ms,
        "pid": std::process::id(),
        "component": bounded(component, 48),
        "event": bounded(event, 48),
        "outcome": bounded(outcome, 32),
        "elapsed_ms": elapsed_ms,
        "detail": detail.map(|value| bounded(value, 160)),
    });

    let line = format!("{row}\n");

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(line.as_bytes());
    }
}
