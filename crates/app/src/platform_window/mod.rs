#[cfg(windows)]
mod win32;

#[cfg(windows)]
pub(crate) use win32::{
    ICON_RESOURCE_ID, hide_to_tray, is_presentable, set_icon, show_and_activate, toggle,
};

#[cfg(not(windows))]
pub(crate) const ICON_RESOURCE_ID: u16 = 1;

#[cfg(not(windows))]
pub(crate) fn set_icon(_window: &gpui_kit::Window) {}

#[cfg(not(windows))]
pub(crate) fn hide_to_tray(_window: &mut gpui_kit::Window) {}

#[cfg(not(windows))]
pub(crate) fn show_and_activate(window: &mut gpui_kit::Window) {
    window.activate_window();
}

#[cfg(not(windows))]
pub(crate) fn toggle(window: &mut gpui_kit::Window) {
    if window.is_visible() {
        hide_to_tray(window);
    } else {
        show_and_activate(window);
    }
}

#[cfg(not(windows))]
pub(crate) fn is_presentable(window: &gpui_kit::Window) -> bool {
    window.is_visible()
}
