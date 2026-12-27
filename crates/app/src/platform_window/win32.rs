#![cfg(windows)]

use std::{ffi::c_void, ptr};

use gpui_kit::Window;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows_sys::Win32::{
    Foundation::HWND,
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::{
        ICON_BIG, ICON_SMALL, IMAGE_ICON, IsIconic, IsWindowVisible, LR_DEFAULTSIZE, LR_SHARED,
        LoadImageW, SW_HIDE, SW_RESTORE, SW_SHOW, SendMessageW, ShowWindow, WM_SETICON,
    },
};

pub(crate) const ICON_RESOURCE_ID: u16 = 1;
const SMALL_ICON_PX: i32 = 16;

fn hwnd(window: &Window) -> Option<HWND> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get() as *mut c_void),
        _ => None,
    }
}

pub(crate) fn set_icon(window: &Window) {
    let Some(hwnd) = hwnd(window) else {
        return;
    };
    // SAFETY: hwnd comes from a live GPUI window handle on the UI thread; GetModuleHandleW(NULL)
    // borrows the current module handle without ownership; LoadImageW uses LR_SHARED (no handle to
    // destroy) with resource id 1 as MAKEINTRESOURCE, and SendMessageW runs synchronously on hwnd.
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        if instance.is_null() {
            return;
        }
        let icon_big = LoadImageW(
            instance,
            ICON_RESOURCE_ID as *const u16,
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        );
        if !icon_big.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon_big as isize);
        }
        let icon_small = LoadImageW(
            instance,
            ICON_RESOURCE_ID as *const u16,
            IMAGE_ICON,
            SMALL_ICON_PX,
            SMALL_ICON_PX,
            LR_SHARED,
        );
        let icon_small = if icon_small.is_null() {
            icon_big
        } else {
            icon_small
        };
        if !icon_small.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon_small as isize);
        }
    }
}

pub(crate) fn hide_to_tray(window: &mut Window) {
    if let Some(hwnd) = hwnd(window) {
        // SAFETY: hwnd is a valid window handle obtained from the GPUI window on the UI thread; ShowWindow only borrows it.
        unsafe { ShowWindow(hwnd, SW_HIDE) };
    }
}

pub(crate) fn show_and_activate(window: &mut Window) {
    if let Some(hwnd) = hwnd(window) {
        // SAFETY: hwnd is a valid window handle obtained from the GPUI window on the UI thread; IsIconic and ShowWindow only query/borrow it.
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
        }
    }
    window.activate_window();
}

pub(crate) fn toggle(window: &mut Window) {
    if is_presentable(window) {
        hide_to_tray(window);
    } else {
        show_and_activate(window);
    }
}

pub(crate) fn is_presentable(window: &Window) -> bool {
    match hwnd(window) {
        // SAFETY: hwnd is a valid window handle obtained from the GPUI window; IsWindowVisible and IsIconic are read-only queries.
        Some(hwnd) => unsafe { IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 },
        None => window.is_visible(),
    }
}

pub(crate) fn open_file_with_default_app(path: &std::path::Path) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    super::ensure_editor_file_openable(path)?;
    let file_w = gpui_proxy_platform::windows::wide_null(path.as_os_str())
        .map_err(|_| "Merge 文件路径编码无效".to_owned())?;
    let verb_w = gpui_proxy_platform::windows::wide_null("open")
        .map_err(|_| "系统打开指令编码失败".to_owned())?;
    // SAFETY: file_w and verb_w are NUL-terminated UTF-16 buffers alive for the duration of the
    // call; verb is "open" (never "runas", so no UAC elevation), lpParameters and lpDirectory are
    // null, and ensure_editor_file_openable verified an existing regular non-symlink absolute file.
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_w.as_ptr(),
            file_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = result as isize;
    if code <= 32 {
        Err(format!(
            "系统默认程序未能打开文件（错误码 {code}）；可先使用「打开目录」手动选择编辑器"
        ))
    } else {
        Ok(())
    }
}
