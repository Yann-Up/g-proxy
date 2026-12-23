use std::ffi::c_void;

use gpui_kit::{Window, WindowVisibility};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOW, ShowWindow};

fn hwnd(window: &Window) -> Option<HWND> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get() as *mut c_void),
        _ => None,
    }
}

pub fn hide_to_tray(window: &mut Window) {
    if let Some(hwnd) = hwnd(window) {
        unsafe { ShowWindow(hwnd, SW_HIDE) };
    }
}

pub fn show_and_activate(window: &mut Window) {
    if let Some(hwnd) = hwnd(window) {
        unsafe { ShowWindow(hwnd, SW_SHOW) };
    }
    window.activate_window();
}

pub fn toggle(window: &mut Window) {
    match window.visibility() {
        WindowVisibility::Visible => hide_to_tray(window),
        WindowVisibility::Hidden => show_and_activate(window),
    }
}
