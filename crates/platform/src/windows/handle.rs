use std::ffi::c_void;
use std::mem::ManuallyDrop;

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};

/// Pure pointer-value check: returns true iff `handle` is non-NULL and not `INVALID_HANDLE_VALUE`.
/// This does not query the kernel and does not prove the handle is open or owned by the caller.
pub fn is_valid_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

/// Owns a Win32 kernel object handle and closes it at most once on drop via `CloseHandle`.
///
/// Obtaining a guard transfers exclusive ownership. Borrowed handles (for example from
/// `AsRawHandle` on a `File` or another guard) must never be passed to `from_raw_handle`.
///
/// ```compile_fail
/// use gpui_proxy_platform::windows::HandleGuard;
/// // Calling the ownership constructor without unsafe must not compile.
/// let borrowed = std::fs::File::open("missing").unwrap();
/// let raw = std::os::windows::io::AsRawHandle::as_raw_handle(&borrowed);
/// let _guard = HandleGuard::from_raw_handle(raw);
/// ```
///
/// ```compile_fail
/// use gpui_proxy_platform::windows::HandleGuard;
/// // Direct tuple construction is private even inside unsafe code.
/// let _guard = unsafe { HandleGuard(std::ptr::null_mut()) };
/// ```
#[derive(Debug)]
pub struct HandleGuard(HANDLE);

// SAFETY: the guard exclusively owns the handle; moving ownership across threads is safe.
unsafe impl Send for HandleGuard {}
// SAFETY: shared references only expose the raw handle value and never close it.
unsafe impl Sync for HandleGuard {}

impl HandleGuard {
    /// Takes exclusive ownership of `handle`, which will be closed once with `CloseHandle` on drop.
    ///
    /// # Safety
    /// - `handle` must be NULL, `INVALID_HANDLE_VALUE`, or a valid, currently open kernel object
    ///   handle returned by a Win32 creation/open API (or `DuplicateHandle` / `into_raw`).
    /// - The caller must exclusively own `handle` and transfer that ownership to this guard. The
    ///   handle must not be a borrowed handle (e.g. `file.as_raw_handle()`), an unowned pseudo-handle
    ///   (e.g. `GetCurrentProcess()`), or shared with another owner that will close it.
    /// - `handle` must remain open and unclosed until this guard's Drop or `into_raw`.
    pub unsafe fn from_raw_handle(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }

    /// Transfers ownership of the raw handle out of the guard without closing it. The caller becomes
    /// responsible for closing the returned handle (or wrapping it in another owning guard).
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
            // SAFETY: handle was exclusively owned by this guard per constructor contract and is closed once here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

impl std::os::windows::io::AsRawHandle for HandleGuard {
    /// Returns a borrowed handle valid only while this guard is alive; ownership is not transferred.
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.0
    }
}

impl std::os::windows::io::IntoRawHandle for HandleGuard {
    fn into_raw_handle(self) -> std::os::windows::io::RawHandle {
        self.into_raw()
    }
}

/// Owns a `LocalAlloc`-family allocation and releases it at most once on drop via `LocalFree`.
///
/// ```compile_fail
/// use gpui_proxy_platform::windows::LocalFreeGuard;
/// let _guard = LocalFreeGuard::from_raw_handle(std::ptr::null_mut());
/// ```
#[derive(Debug)]
pub struct LocalFreeGuard(HLOCAL);

// SAFETY: exclusive ownership of the local memory block; freeing it on another thread is supported.
unsafe impl Send for LocalFreeGuard {}
// SAFETY: shared references do not mutate or free the underlying block.
unsafe impl Sync for LocalFreeGuard {}

impl LocalFreeGuard {
    /// Takes exclusive ownership of `ptr`, which will be freed with `LocalFree` on drop.
    ///
    /// # Safety
    /// - `ptr` must be NULL or a valid, currently allocated block obtained from a `LocalAlloc`-family
    ///   allocator (`LocalAlloc`, `ConvertSidToStringSidW`, `ConvertStringSidToSidW`,
    ///   `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `GetSecurityInfo`,
    ///   `GetNamedSecurityInfoW`, etc.).
    /// - The caller must transfer exclusive ownership of that exact allocation to this guard. The
    ///   pointer must not be borrowed, stack/heap/Rust-allocated memory, or already freed/released.
    pub unsafe fn from_raw_handle(ptr: HLOCAL) -> Self {
        Self(ptr)
    }

    pub fn as_raw(&self) -> HLOCAL {
        self.0
    }

    pub fn as_ptr<T>(&self) -> *mut T {
        self.0.cast::<T>()
    }

    /// Transfers ownership of the allocation pointer out without calling `LocalFree`.
    pub fn into_raw(self) -> HLOCAL {
        let guard = ManuallyDrop::new(self);
        // SAFETY: ManuallyDrop prevents Drop from running, so the allocation pointer is moved out once.
        unsafe { std::ptr::read(&guard.0) }
    }
}

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer is exclusively owned per constructor contract and comes from LocalAlloc-family allocator.
            unsafe {
                let _ = LocalFree(self.0.cast::<c_void>());
            }
        }
    }
}

/// Owns an SCM handle (`SC_HANDLE`) and closes it at most once on drop via `CloseServiceHandle`.
///
/// ```compile_fail
/// use gpui_proxy_platform::windows::ScHandleGuard;
/// let _guard = ScHandleGuard::from_raw_handle(std::ptr::null_mut());
/// ```
#[derive(Debug)]
pub struct ScHandleGuard(SC_HANDLE);

// SAFETY: SCM handles may be used across threads; this guard is the sole owner.
unsafe impl Send for ScHandleGuard {}
// SAFETY: shared access only borrows the handle value for SCM calls.
unsafe impl Sync for ScHandleGuard {}

impl ScHandleGuard {
    /// Takes exclusive ownership of `handle`, which will be closed with `CloseServiceHandle` on drop.
    ///
    /// # Safety
    /// - `handle` must be NULL or a valid, currently open SCM handle obtained from `OpenSCManagerW`,
    ///   `OpenServiceW`, `CreateServiceW`, or an owned `ScHandleGuard::into_raw`.
    /// - The caller must transfer exclusive ownership of that handle to this guard. It must not be
    ///   a borrowed SCM handle or shared with another owner that will close it. It must stay open
    ///   until this guard drops or `into_raw` is called.
    pub unsafe fn from_raw_handle(handle: SC_HANDLE) -> Self {
        Self(handle)
    }

    pub fn as_raw(&self) -> SC_HANDLE {
        self.0
    }

    /// Transfers ownership of the SCM handle out of the guard without calling `CloseServiceHandle`.
    pub fn into_raw(self) -> SC_HANDLE {
        let guard = ManuallyDrop::new(self);
        // SAFETY: ManuallyDrop prevents Drop from running, so the SCM handle is moved out once.
        unsafe { std::ptr::read(&guard.0) }
    }
}

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SCM handle was exclusively owned by this guard per contract and closed once here.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}
