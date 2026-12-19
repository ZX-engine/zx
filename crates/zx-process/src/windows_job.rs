//! Assign a suspended child to a non-breakaway job before any user code runs.
#![allow(unsafe_code)]

use std::{
    ffi::OsString,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, GetCurrentProcessId, GetProcessTimes, OpenProcess,
            OpenThread, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW, ResumeThread, THREAD_SUSPEND_RESUME, WaitForSingleObject,
        },
    },
};

/// `SYNCHRONIZE` access right: the process handle is only waited on, never
/// written to.
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;

#[derive(Debug)]
pub(super) struct Job(OwnedHandle);

impl Job {
    fn create() -> io::Result<Self> {
        // SAFETY: null security/name pointers request an unnamed, non-inherited
        // job; the returned owned handle is checked before wrapping it.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a newly created, valid handle owned by this function.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the live job handle and correctly sized initialized structure
        // remain valid for this synchronous call. Breakaway flags stay unset.
        let success = unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                ptr::from_ref(&limits).cast(),
                u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap(),
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(super) fn terminate(&self) -> io::Result<()> {
        // SAFETY: this handle owns only this launch's job and is still live.
        let rc = unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) };
        if rc == 0 {
            let error = io::Error::last_os_error();
            crate::zxdiag!(
                "ZXDIAG t={} TerminateJobObject FAILED raw_os_error={:?} message={error}",
                crate::zxdiag_now_ms(),
                error.raw_os_error()
            );
            return Err(error);
        }
        crate::zxdiag!("ZXDIAG t={} TerminateJobObject OK", crate::zxdiag_now_ms());
        Ok(())
    }
}

/// Reports whether a process is still running.
///
/// A plain "does this PID resolve" check is not sufficient: a process that has
/// been terminated but whose handles are still open (a zombie entry in the
/// process table) still resolves by PID. `WaitForSingleObject` on the process
/// handle is the canonical test: it returns `WAIT_OBJECT_0` for a process that
/// has exited and `WAIT_TIMEOUT` only while the process is still running.
#[must_use]
pub fn process_is_running(process_id: u32) -> bool {
    // SAFETY: the handle is opened for synchronization only and is closed
    // before this function returns.
    let handle = unsafe { OpenProcess(SYNCHRONIZE_ACCESS, 0, process_id) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: the handle is live and owned by this scope.
    let waited = unsafe { WaitForSingleObject(handle, 0) };
    // SAFETY: the handle is owned by this scope and is not used afterwards.
    unsafe { CloseHandle(handle) };
    waited == WAIT_TIMEOUT
}

/// Reports the creation time of a process, in 100-nanosecond units.
///
/// The creation time is the stable half of a process identity: PIDs are
/// reused, so a PID alone cannot prove that the process observed now is the
/// same process that was observed before.
#[must_use]
pub fn process_creation_time(process_id: u32) -> Option<u64> {
    // SAFETY: the handle is opened for query rights only and is closed before
    // this function returns.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if handle.is_null() {
        return None;
    }
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit_time = creation;
    let mut kernel_time = creation;
    let mut user_time = creation;
    // SAFETY: all structures are live and correctly sized for the call.
    let ok = unsafe {
        GetProcessTimes(
            handle,
            &raw mut creation,
            &raw mut exit_time,
            &raw mut kernel_time,
            &raw mut user_time,
        )
    };
    // SAFETY: the handle is owned by this scope and is not used afterwards.
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    Some(u64::from(creation.dwHighDateTime) << 32 | u64::from(creation.dwLowDateTime))
}

/// Lists the direct children of a process by PID.
#[must_use]
pub fn direct_child_process_ids(parent_process_id: u32) -> Vec<u32> {
    let mut children = Vec::new();
    // SAFETY: the snapshot has no borrowed pointers and the handle is owned.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return children;
    }
    // SAFETY: raw is a checked, newly owned handle from CreateToolhelp32Snapshot.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX),
        ..Default::default()
    };
    // SAFETY: snapshot and output structure remain live during enumeration.
    let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), ptr::from_mut(&mut entry)) };
    while found != 0 {
        if entry.th32ParentProcessID == parent_process_id {
            children.push(entry.th32ProcessID);
        }
        // SAFETY: snapshot and entry remain live and initialized.
        found = unsafe { Process32NextW(snapshot.as_raw_handle(), ptr::from_mut(&mut entry)) };
    }
    children
}

pub(super) fn spawn(command: &mut Command) -> io::Result<(Child, Job)> {
    let job = Job::create()?;
    command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
    let mut child = command.spawn()?;
    let setup = (|| {
        // SAFETY: both handles are live; the child is suspended and cannot
        // create descendants before job ownership is established.
        if unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), child.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        resume_initial_thread(child.id())
    })();
    if let Err(error) = setup {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok((child, job))
}

fn resume_initial_thread(process_id: u32) -> io::Result<()> {
    // SAFETY: snapshot creation has no borrowed pointers. The handle is checked
    // and owned; THREADENTRY32 is initialized with the API-required size.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a newly created valid snapshot handle owned here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(size_of::<THREADENTRY32>()).unwrap(),
        ..Default::default()
    };
    // SAFETY: snapshot and output structure remain live during enumeration.
    let mut found = unsafe { Thread32First(snapshot.as_raw_handle(), &raw mut entry) };
    while found != 0 {
        if entry.th32OwnerProcessID == process_id {
            // SAFETY: the retained suspended child cannot exit or create more
            // threads itself. Open only its initial thread with resume rights.
            let raw = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the checked thread handle is newly owned by this scope.
            let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
            // SAFETY: the owned handle identifies the suspended child's thread.
            if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        // SAFETY: snapshot and output structure remain live and initialized.
        found = unsafe { Thread32Next(snapshot.as_raw_handle(), &raw mut entry) };
    }
    Err(io::Error::other(
        "suspended managed child has no discoverable initial thread",
    ))
}

/// Reports whether the immediate parent process runs the same executable image
/// as this process.
///
/// The internal runtime transport accepts a child only when the parent that
/// spawned it is the trusted ZX executable itself, as the MCP adapter does.
/// shells cannot forge that OS-side identity by setting an environment
/// variable, so the parent image is the internal-invocation proof.
///
/// This is fail-closed: an exited parent, an inaccessible parent, an
/// unresolvable own executable, or any query failure reports a mismatch.
pub fn parent_image_matches_current() -> bool {
    let Some(parent_pid) = parent_process_id() else {
        return false;
    };
    let Ok(own_image) = std::env::current_exe() else {
        return false;
    };
    // SAFETY: OpenProcess is called with read-only, query-level rights for a
    // recently enumerated PID; the returned handle is checked before wrapping.
    let raw_parent = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, parent_pid) };
    if raw_parent.is_null() {
        return false;
    }
    // SAFETY: raw_parent is a checked, newly owned handle from OpenProcess.
    let parent = unsafe { OwnedHandle::from_raw_handle(raw_parent) };
    match parent_image_name(parent.as_raw_handle()) {
        Some(parent_image) => executable_names_equal(&parent_image, &own_image),
        None => false,
    }
}

fn parent_process_id() -> Option<u32> {
    let own = unsafe { GetCurrentProcessId() };
    // SAFETY: the snapshot has no borrowed pointers and the handle is owned.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: raw is a newly created valid snapshot handle owned here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap(),
        ..Default::default()
    };
    // SAFETY: snapshot and output structure remain live during enumeration and
    // Process32FirstW/NextW only write into the keyed-out entry buffer.
    let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), ptr::from_mut(&mut entry)) };
    while found != 0 {
        if entry.th32ProcessID == own {
            return Some(entry.th32ParentProcessID);
        }
        // SAFETY: snapshot and entry remain live and initialized.
        found = unsafe { Process32NextW(snapshot.as_raw_handle(), ptr::from_mut(&mut entry)) };
    }
    None
}

fn parent_image_name(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    let mut buffer = [0_u16; 2048];
    let mut length: u32 = u32::try_from(buffer.len()).unwrap();
    // SAFETY: the handle is live for the duration; the buffer is retained and
    // sized exactly at `length` until the call returns.
    let success = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            ptr::from_mut(&mut length),
        )
    };
    if success == 0 || (length as usize) > buffer.len() {
        return None;
    }
    let image = OsString::from_wide(&buffer[..length as usize]);
    Some(image.to_string_lossy().into_owned())
}

fn executable_names_equal(parent_image: &str, own_image: &std::path::Path) -> bool {
    let parent_name = Path::new(parent_image).file_name();
    let own_name = own_image.file_name();
    match (parent_name, own_name) {
        (Some(parent), Some(own)) => {
            parent.to_string_lossy().to_lowercase() == own.to_string_lossy().to_lowercase()
        }
        _ => false,
    }
}
