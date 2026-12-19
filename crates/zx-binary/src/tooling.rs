use std::{
    env,
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use zx_process::ManagedChild;

const OUTPUT_LIMIT: usize = 2 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub(crate) executable: PathBuf,
    pub(crate) status: Option<ExitStatus>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) timed_out: bool,
    pub(crate) truncated: bool,
}

#[must_use]
pub(crate) fn resolve_tool(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return None;
    }
    let path = env::var_os("PATH")?;
    let current_dir = env::current_dir()
        .ok()
        .and_then(|path| path.canonicalize().ok());
    let mut candidates = Vec::new();
    for directory in env::split_paths(&path).filter(|directory| directory.is_absolute()) {
        candidates.push(directory.join(name));
        #[cfg(windows)]
        if Path::new(name).extension().is_none() {
            candidates.push(directory.join(format!("{name}.exe")));
        }
    }
    candidates.into_iter().find_map(|candidate| {
        let metadata = fs::metadata(&candidate).ok()?;
        if !metadata.is_file() {
            return None;
        }
        let candidate = candidate.canonicalize().ok()?;
        if current_dir
            .as_ref()
            .is_some_and(|directory| candidate.starts_with(directory))
            || is_inside_zx_workspace(&candidate)
        {
            return None;
        }
        Some(candidate)
    })
}

fn is_inside_zx_workspace(candidate: &Path) -> bool {
    candidate
        .ancestors()
        .filter(|ancestor| ancestor.parent().is_some())
        .any(|ancestor| ancestor.join(".zx").is_dir())
}

pub(crate) fn run_bounded(
    executable: &Path,
    args: &[OsString],
    timeout: Duration,
) -> Option<BoundedOutput> {
    if !executable.is_absolute() || !executable.is_file() {
        return None;
    }
    let mut command = Command::new(executable);
    command.args(args);
    sanitize_environment(&mut command, executable);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ManagedChild::spawn(&mut command).ok()?;
    let stdout = child
        .stdout
        .take()
        .map(|pipe| thread::spawn(move || read_capped(pipe, OUTPUT_LIMIT)));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| thread::spawn(move || read_capped(pipe, OUTPUT_LIMIT)));
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < timeout => thread::sleep(POLL_INTERVAL),
            Ok(None) => {
                timed_out = true;
                let _ = child.stop_tree();
                break child.wait().ok();
            }
            Err(_) => {
                let _ = child.stop_tree();
                break child.wait().ok();
            }
        }
    };
    // A helper process may outlive the direct tool and keep inherited output
    // handles open. Close the full process scope before joining pipe readers.
    let _ = child.stop_tree();
    let (stdout, stdout_truncated) = join_reader(stdout);
    let (stderr, stderr_truncated) = join_reader(stderr);
    Some(BoundedOutput {
        executable: executable.to_path_buf(),
        status,
        stdout,
        stderr,
        timed_out,
        truncated: stdout_truncated || stderr_truncated,
    })
}

fn sanitize_environment(command: &mut Command, executable: &Path) {
    command.env_clear();
    if let Some(parent) = executable.parent() {
        command.env("PATH", parent);
    }
    for key in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.env("LC_ALL", "C").env("LANG", "C");
}

fn read_capped<R: Read>(mut reader: R, limit: usize) -> (Vec<u8>, bool) {
    let mut output = Vec::with_capacity(limit.min(64 * 1024));
    let mut buffer = [0_u8; 16 * 1024];
    let mut truncated = false;
    while let Ok(read) = reader.read(&mut buffer) {
        if read == 0 {
            break;
        }
        let remaining = limit.saturating_sub(output.len());
        if remaining == 0 {
            truncated = true;
            continue;
        }
        let take = read.min(remaining);
        output.extend_from_slice(&buffer[..take]);
        if take < read {
            truncated = true;
        }
    }
    (output, truncated)
}

fn join_reader(handle: Option<thread::JoinHandle<(Vec<u8>, bool)>>) -> (Vec<u8>, bool) {
    handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_rejects_relative_paths() {
        assert!(resolve_tool("./objdump").is_none());
        assert!(resolve_tool("../objdump").is_none());
    }
}
