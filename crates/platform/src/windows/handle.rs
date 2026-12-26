use std::ffi::c_void;
use std::mem::ManuallyDrop;

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};

pub fn is_valid_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

/// Owns a Win32 kernel object handle and closes it at most once on drop.
#[derive(Debug)]
pub struct HandleGuard(pub(crate) HANDLE);

// SAFETY: the guard exclusively owns the handle; closing or moving ownership across threads is safe.
unsafe impl Send for HandleGuard {}
// SAFETY: shared references only expose the raw handle value and never close it.
unsafe impl Sync for HandleGuard {}

impl HandleGuard {
    pub fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    /// # Safety
    /// `handle` must be an owned kernel object handle (or NULL/INVALID_HANDLE_VALUE, a no-op).
    pub unsafe fn from_raw_handle(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }

    pub fn into_raw(self) -> HANDLE {
        let guard = ManuallyDrop::new(self);
        // SAFETY: ManuallyDrop prevents Drop from running, so reading the handle moves it out once.
        unsafe { std::ptr::read(&guard.0) }
    }

    pub fn is_valid(&self) -> bool {
        is_valid_handle(self.0)
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if is_valid_handle(self.0) {
            // SAFETY: handle was owned by this guard and is non-null, non-INVALID_HANDLE_VALUE; closed once here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

impl std::os::windows::io::AsRawHandle for HandleGuard {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.0
    }
}

impl std::os::windows::io::IntoRawHandle for HandleGuard {
    fn into_raw_handle(self) -> std::os::windows::io::RawHandle {
        self.into_raw()
    }
}

/// Owns a `LocalAlloc`-family allocation (`Convert*SidToStringSidW`, security descriptors, etc.)
/// released with `LocalFree` on drop.
#[derive(Debug)]
pub struct LocalFreeGuard(pub(crate) HLOCAL);

// SAFETY: exclusive ownership of the local memory block; freeing it on another thread is supported.
unsafe impl Send for LocalFreeGuard {}
// SAFETY: shared references do not mutate or free the underlying block.
unsafe impl Sync for LocalFreeGuard {}

impl LocalFreeGuard {
    pub fn new(ptr: HLOCAL) -> Self {
        Self(ptr)
    }

    /// # Safety
    /// `ptr` must be NULL or an owned `LocalAlloc`-compatible allocation released with `LocalFree`.
    pub unsafe fn from_raw_handle(ptr: HLOCAL) -> Self {
        Self(ptr)
    }

    pub fn as_raw(&self) -> HLOCAL {
        self.0
    }

    pub fn as_ptr<T>(&self) -> *mut T {
        self.0.cast::<T>()
    }

    pub fn into_raw(self) -> HLOCAL {
        let guard = ManuallyDrop::new(self);
        // SAFETY: ManuallyDrop prevents Drop from running, so the allocation pointer is moved out once.
        unsafe { std::ptr::read(&guard.0) }
    }
}

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer came from a LocalAlloc-compatible allocator and is owned solely by this guard.
            unsafe {
                let _ = LocalFree(self.0.cast::<c_void>());
            }
        }
    }
}

/// Owns an SCM handle (`SC_HANDLE`) and closes it with `CloseServiceHandle` on drop.
#[derive(Debug)]
pub struct ScHandleGuard(pub(crate) SC_HANDLE);

// SAFETY: SCM handles may be used across threads; this guard is the sole owner.
unsafe impl Send for ScHandleGuard {}
// SAFETY: shared access only borrows the handle value for SCM calls.
unsafe impl Sync for ScHandleGuard {}

impl ScHandleGuard {
    pub fn new(handle: SC_HANDLE) -> Self {
        Self(handle)
    }

    /// # Safety
    /// `handle` must be NULL or an owned SCM handle opened via `OpenSCManagerW`/`OpenServiceW`/`CreateServiceW`.
    pub unsafe fn from_raw_handle(handle: SC_HANDLE) -> Self {
        Self(handle)
    }

    pub fn as_raw(&self) -> SC_HANDLE {
        self.0
    }

    pub fn into_raw(self) -> SC_HANDLE {
        let guard = ManuallyDrop::new(self);
        // SAFETY: ManuallyDrop prevents Drop from running, so the SCM handle is moved out once.
        unsafe { std::ptr::read(&guard.0) }
    }
}

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle was opened via SCM APIs and is owned solely by this guard.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}
