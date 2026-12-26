#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::io::{
        AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle,
    };
    use std::ptr;

    use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };

    pub struct JobObject {
        handle: OwnedHandle,
    }

    /// Owns a Win32 process handle, closing it once on drop and hiding `cfg(windows)` from callers.
    pub struct ProcessGuard(OwnedHandle);

    impl ProcessGuard {
        /// Takes exclusive ownership of `raw`, closing it once via `OwnedHandle` on drop.
        ///
        /// # Safety
        /// `raw` must be a non-null, currently open kernel process handle whose exclusive ownership
        /// is transferred to this guard and not shared with any other owner or closed elsewhere
        /// before drop.
        pub unsafe fn from_raw_handle(raw: RawHandle) -> Self {
            // SAFETY: caller guarantees raw is a non-null exclusively owned open process handle not
            // owned or closed elsewhere; OwnedHandle closes it once with CloseHandle on drop.
            let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
            Self(owned)
        }

        pub fn as_borrowed_handle(&self) -> BorrowedHandle<'_> {
            self.0.as_handle()
        }
    }

    impl AsRawHandle for ProcessGuard {
        fn as_raw_handle(&self) -> RawHandle {
            self.0.as_raw_handle()
        }
    }

    impl std::fmt::Debug for ProcessGuard {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ProcessGuard").finish_non_exhaustive()
        }
    }

    impl JobObject {
        /// Creates a private, non-inheritable Job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
        /// Failure to create or configure the Job is a hard error (design §6.2, §6.3).
        pub fn create_kill_on_close() -> io::Result<Self> {
            // SAFETY: default null security attributes and name produce a fresh owned non-inheritable job handle or null.
            let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: CreateJobObjectW returned a non-null fresh handle exclusively owned by this guard.
            let guard = unsafe { OwnedHandle::from_raw_handle(raw) };
            // SAFETY: guard holds a live job handle borrowed for SetHandleInformation; clears inheritance only.
            if unsafe {
                SetHandleInformation(guard.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, 0)
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: zeroed JOBOBJECT_EXTENDED_LIMIT_INFORMATION is valid once LimitFlags is set and size passed.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: handle is a live job object and info points to a correctly sized limit struct for the duration of the call.
            if unsafe {
                SetInformationJobObject(
                    guard.as_raw_handle() as HANDLE,
                    JobObjectExtendedLimitInformation,
                    &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const _,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { handle: guard })
        }

        pub fn assign_borrowed(&self, process: BorrowedHandle<'_>) -> io::Result<()> {
            self.assign_raw(process.as_raw_handle() as HANDLE)
        }

        pub fn contains_borrowed(&self, process: BorrowedHandle<'_>) -> bool {
            self.contains_raw(process.as_raw_handle() as HANDLE)
        }

        pub fn assign_process(&self, process_handle: usize) -> io::Result<()> {
            if process_handle == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "process handle is null",
                ));
            }
            self.assign_raw(process_handle as HANDLE)
        }

        pub fn contains_process(&self, process_handle: usize) -> bool {
            if process_handle == 0 {
                return false;
            }
            self.contains_raw(process_handle as HANDLE)
        }

        pub fn as_borrowed_handle(&self) -> BorrowedHandle<'_> {
            self.handle.as_handle()
        }

        fn assign_raw(&self, process: HANDLE) -> io::Result<()> {
            if process.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "process handle is null",
                ));
            }
            // SAFETY: self.handle is an open job handle owned by self; process is a non-null borrowed process handle valid for the call.
            let ok =
                unsafe { AssignProcessToJobObject(self.handle.as_raw_handle() as HANDLE, process) };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        fn contains_raw(&self, process: HANDLE) -> bool {
            if process.is_null() {
                return false;
            }
            let mut result = 0;
            // SAFETY: self.handle is an open job handle and &mut result points to a writable stack BOOL.
            let ok = unsafe {
                IsProcessInJob(process, self.handle.as_raw_handle() as HANDLE, &mut result)
            };
            ok != 0 && result != 0
        }
    }

    impl std::fmt::Debug for JobObject {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("JobObject")
                .field("kill_on_close", &true)
                .finish()
        }
    }
}

#[cfg(windows)]
pub use imp::{JobObject, ProcessGuard};

#[cfg(not(windows))]
mod stub {
    #[derive(Debug)]
    pub struct JobObject;

    #[derive(Debug)]
    pub struct ProcessGuard;

    impl JobObject {
        pub fn create_kill_on_close() -> std::io::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Job objects are only supported on Windows",
            ))
        }
    }
}

#[cfg(not(windows))]
pub use stub::{JobObject, ProcessGuard};

#[cfg(all(test, windows))]
mod tests {
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    use super::{JobObject, ProcessGuard};

    #[test]
    fn job_accepts_borrowed_and_process_guard_handles() {
        let mut child = Command::new("cmd.exe")
            .args(["/c", "ping -n 5 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .expect("spawn short-lived child");

        let job = JobObject::create_kill_on_close().expect("create kill-on-close job");
        // SAFETY: child owns a live process handle for the duration of child; borrow_raw only
        // borrows it while child is kept alive and unmodified on the same stack frame.
        let borrowed =
            unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(child.as_raw_handle()) };
        job.assign_borrowed(borrowed)
            .expect("assign via BorrowedHandle");
        assert!(job.contains_borrowed(borrowed));
        assert!(job.contains_process(child.as_raw_handle() as usize));

        // SAFETY: child.id() is a live child process id and requested access mask is valid for a
        // parent querying/assigning its own child; fresh owned handle is null-checked below.
        let raw_guard = unsafe {
            OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                child.id(),
            )
        };
        assert!(!raw_guard.is_null());
        // SAFETY: OpenProcess returned a fresh owned non-null process handle transferred once to guard.
        let guard = unsafe { ProcessGuard::from_raw_handle(raw_guard) };
        assert!(job.contains_borrowed(guard.as_borrowed_handle()));
        drop(guard);

        drop(job);
        let _ = child.wait();
    }
}
