#[cfg(windows)]
mod imp {
    use std::io;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };

    pub struct JobObject {
        handle: HANDLE,
    }

    unsafe impl Send for JobObject {}
    unsafe impl Sync for JobObject {}

    impl JobObject {
        /// Creates a private, non-inheritable Job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
        /// Failure to create or configure the Job is a hard error (design §6.2, §6.3).
        pub fn create_kill_on_close() -> io::Result<Self> {
            unsafe {
                let handle = CreateJobObjectW(ptr::null(), ptr::null());
                if handle.is_null() {
                    return Err(io::Error::last_os_error());
                }
                if SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) == 0 {
                    let err = io::Error::last_os_error();
                    CloseHandle(handle);
                    return Err(err);
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const _,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ) == 0
                {
                    let err = io::Error::last_os_error();
                    CloseHandle(handle);
                    return Err(err);
                }
                Ok(Self { handle })
            }
        }

        pub fn assign_process(&self, process_handle: usize) -> io::Result<()> {
            if process_handle == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "process handle is null",
                ));
            }
            let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle as HANDLE) };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub fn contains_process(&self, process_handle: usize) -> bool {
            if process_handle == 0 {
                return false;
            }
            let mut result = 0;
            let ok = unsafe { IsProcessInJob(process_handle as HANDLE, self.handle, &mut result) };
            ok != 0 && result != 0
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    CloseHandle(self.handle);
                }
                self.handle = ptr::null_mut();
            }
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
pub use imp::JobObject;

#[cfg(not(windows))]
mod stub {
    #[derive(Debug)]
    pub struct JobObject;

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
pub use stub::JobObject;
