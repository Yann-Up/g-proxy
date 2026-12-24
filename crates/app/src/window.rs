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

pub const ICON_RESOURCE_ID: u16 = 1;

fn hwnd(window: &Window) -> Option<HWND> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get() as *mut c_void),
        _ => None,
    }
}

pub fn set_icon(window: &Window) {
    let Some(hwnd) = hwnd(window) else {
        return;
    };
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        if instance.is_null() {
            return;
        }
        let icon = LoadImageW(
            instance,
            ICON_RESOURCE_ID as *const u16,
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        );
        if !icon.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon as isize);
        }
    }
}

pub fn hide_to_tray(window: &mut Window) {
    if let Some(hwnd) = hwnd(window) {
        unsafe { ShowWindow(hwnd, SW_HIDE) };
    }
}

pub fn show_and_activate(window: &mut Window) {
    if let Some(hwnd) = hwnd(window) {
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

pub fn toggle(window: &mut Window) {
    if is_presentable(window) {
        hide_to_tray(window);
    } else {
        show_and_activate(window);
    }
}

pub fn is_presentable(window: &Window) -> bool {
    match hwnd(window) {
        Some(hwnd) => unsafe { IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 },
        None => window.is_visible(),
    }
}
