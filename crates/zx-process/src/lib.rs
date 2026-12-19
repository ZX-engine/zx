//! Owned child-process supervision shared by proof and adapter execution.
#[cfg(unix)]
use std::process::{ExitStatus, Stdio};
use std::{
    io,
    process::{Child, Command},
};

#[cfg(windows)]
mod windows_job;

#[cfg(unix)]
mod unix_parent;

/// Reports whether the immediate parent process runs the same executable image
/// as this process. The internal runtime transport accepts a child only when
/// its parent is the trusted ZX executable itself (the MCP adapter's child
/// layout); a plain terminal invocation has a shell parent, and a generic
/// environment variable cannot forge that OS-side parent identity.
///
/// This is fail-closed: an exited parent, an inaccessible parent, an
/// unresolvable own executable, or any platform report failure is a mismatch.
#[must_use]
pub fn parent_image_matches_current() -> bool {
    #[cfg(windows)]
    {
        windows_job::parent_image_matches_current()
    }
    #[cfg(unix)]
    {
        unix_parent::parent_image_matches_current()
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

/// Whether the cancellation diagnostics are enabled.
///
/// The acceptance evidence needs the per-hop cancellation trace. It is
/// opt-in so that normal operation keeps stderr clean.
#[cfg(windows)]
fn zxdiag_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("ZX_DIAGNOSTICS").is_some())
}

/// Emits one cancellation diagnostic line when diagnostics are enabled.
#[cfg(windows)]
macro_rules! zxdiag {
    ($($arg:tt)*) => {
        if crate::zxdiag_enabled() {
            eprintln!($($arg)*);
        }
    };
}

#[cfg(windows)]
pub(crate) use zxdiag;

/// Monotonic millisecond clock used only by the cancellation diagnostics.
#[cfg(windows)]
fn zxdiag_now_ms() -> u128 {
    static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let origin = ORIGIN.get_or_init(std::time::Instant::now);
    origin.elapsed().as_millis()
}

/// Child with RAII cleanup. Windows descendants belong to a non-breakaway job;
/// Unix process groups cannot contain a child deliberately escaping its group.
#[derive(Debug)]
pub struct ManagedChild {
    child: Child,
    #[cfg(windows)]
    job: Option<windows_job::Job>,
    stopped: bool,
}

impl ManagedChild {
    /// Starts a child inside the platform's process containment scope.
    ///
    /// # Errors
    /// Returns spawn or containment errors; a child never runs uncontained on Windows.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        configure_process_group(command);
        #[cfg(windows)]
        {
            let (child, job) = windows_job::spawn(command)?;
            Ok(Self {
                child,
                job: Some(job),
                stopped: false,
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                child: command.spawn()?,
                stopped: false,
            })
        }
    }

    /// Terminates the owned process scope and reports any platform limitation.
    pub fn stop_tree(&mut self) -> Option<String> {
        if self.stopped {
            return None;
        }
        self.stopped = true;
        #[cfg(windows)]
        {
            zxdiag!(
                "ZXDIAG t={} stop_tree: pid={} job_present={}",
                zxdiag_now_ms(),
                self.child.id(),
                self.job.is_some()
            );
            // Closing the last handle also enforces KILL_ON_JOB_CLOSE, even if
            // the explicit termination call reports an error.
            self.job
                .take()
                .and_then(|job| job.terminate().err())
                .map(|error| format!("job termination reported an error: {error}"))
        }
        #[cfg(not(windows))]
        {
            terminate_process_tree(&mut self.child)
        }
    }
}

impl std::ops::Deref for ManagedChild {
    type Target = Child;
    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl std::ops::DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // A failed termination must never be silently discarded: the owned
        // process tree may still be running.
        if let Some(detail) = self.stop_tree() {
            eprintln!("zx-process: process tree termination reported an error: {detail}");
        }
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn configure_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(not(unix))]
fn configure_process_group(_command: &mut Command) {}

#[cfg(unix)]
fn terminate_process_tree(child: &mut Child) -> Option<String> {
    let pid = child.id();
    let result = Command::new("/bin/kill")
        .args(["-KILL", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if result.as_ref().is_ok_and(ExitStatus::success) {
        None
    } else {
        let _ = child.kill();
        Some("process-group termination unavailable; killed direct child only".into())
    }
}

#[cfg(not(any(unix, windows)))]
fn terminate_process_tree(child: &mut Child) -> Option<String> {
    let _ = child.kill();
    Some("process-tree termination is unsupported on this platform".into())
}

#[cfg(all(test, windows))]
mod process_tree_tests {
    use super::ManagedChild;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Waits until the process is reported as no longer running.
    fn wait_until_stopped(pid: u32, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline {
            if !crate::windows_job::process_is_running(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        !crate::windows_job::process_is_running(pid)
    }

    /// `ManagedChild::stop_tree` must terminate the whole owned tree, not only
    /// the direct child, and it must do so through the Windows Job Object.
    #[cfg(windows)]
    #[test]
    fn stop_tree_terminates_the_direct_child_and_its_grandchild() {
        // The child starts a grandchild and then blocks. Both must be inside
        // the Job Object, so terminating the job must take down both.
        let mut command = Command::new("powershell.exe");
        command
            .args([
                "-NoProfile",
                "-Command",
                "Start-Process -NoNewWindow -FilePath ping.exe -ArgumentList '-n','120','127.0.0.1' | Out-Null; Start-Sleep -Seconds 120",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = ManagedChild::spawn(&mut command).expect("managed child must spawn");

        // Wait for the grandchild to appear so the tree is really in flight.
        let child_pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut grandchildren: Vec<u32> = Vec::new();
        while Instant::now() < deadline && grandchildren.is_empty() {
            grandchildren = crate::windows_job::direct_child_process_ids(child_pid);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !grandchildren.is_empty(),
            "the fixture must create a grandchild inside the job"
        );

        let stopped = child.stop_tree();
        assert!(
            stopped.is_none(),
            "a successful job termination must not report an error: {stopped:?}"
        );

        assert!(
            wait_until_stopped(child_pid, Duration::from_secs(5)),
            "the direct child must be stopped"
        );
        for grandchild in grandchildren {
            assert!(
                wait_until_stopped(grandchild, Duration::from_secs(5)),
                "the grandchild {grandchild} must be stopped with the job"
            );
        }
    }

    /// Stopping twice must stay safe and must not report a second error.
    #[cfg(windows)]
    #[test]
    fn stop_tree_is_idempotent() {
        let mut command = Command::new("powershell.exe");
        command
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 120"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = ManagedChild::spawn(&mut command).expect("managed child must spawn");
        assert!(child.stop_tree().is_none());
        assert!(
            child.stop_tree().is_none(),
            "a repeated stop must not report an error"
        );
    }
}

#[cfg(windows)]
pub use windows_job::{direct_child_process_ids, process_creation_time, process_is_running};

/// Reports whether a process is still running.
///
/// On Windows this is the operating system's own answer, taken from the
/// process handle. On other platforms the process table is not inspected, so
/// the answer is `false` and callers must not rely on it there.
#[cfg(not(windows))]
#[must_use]
pub fn process_is_running(_process_id: u32) -> bool {
    false
}

/// Reports the creation time of a process, in 100-nanosecond units.
///
/// The creation time is the stable half of a process identity: PIDs are
/// reused, so a PID alone cannot prove that the process observed now is the
/// same process that was observed before.
#[cfg(not(windows))]
#[must_use]
pub fn process_creation_time(_process_id: u32) -> Option<u64> {
    None
}

/// Lists the direct children of a process by PID.
#[cfg(not(windows))]
#[must_use]
pub fn direct_child_process_ids(_parent_process_id: u32) -> Vec<u32> {
    Vec::new()
}

#[cfg(test)]
mod parent_identity_tests {
    use super::parent_image_matches_current;
    #[cfg(windows)]
    use std::process::Command;

    #[test]
    fn identity_probe_child_reports_parent_image_match() {
        // In fixture mode this test binary re-executes itself as a probe and
        // reports whether its parent image matches its own executable.
        if let Ok(mode) = std::env::var("ZX_PARENT_PROBE") {
            let matched = parent_image_matches_current();
            std::process::exit(i32::from(matched == (mode == "expect_match")));
        }
    }

    #[test]
    #[cfg(windows)]
    fn direct_child_of_the_test_image_matches_its_own_parent_image() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "identity_probe_child_reports_parent_image_match",
                "--nocapture",
            ])
            .env("ZX_PARENT_PROBE", "expect_match")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "spawned child of the same image must verify its parent: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[cfg(windows)]
    fn shell_intermediary_breaks_the_parent_image_match() {
        let output = Command::new("cmd.exe")
            .args([
                "/C",
                std::env::current_exe().unwrap().to_str().unwrap(),
                "--exact",
                "identity_probe_child_reports_parent_image_match",
                "--nocapture",
            ])
            .env("ZX_PARENT_PROBE", "expect_mismatch")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child spawned through a shell must not verify its parent image: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn identity_probe_never_panics_outside_expected_platforms() {
        // The function is total: on every platform it must answer with a bool
        // rather than panicking (a shell parent legitimately reports false).
        let _ = parent_image_matches_current();
    }
}
