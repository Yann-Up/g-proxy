#[cfg(windows)]
mod win32;

#[cfg(windows)]
pub(crate) use win32::{
    ICON_RESOURCE_ID, hide_to_tray, is_presentable, open_file_with_default_app, set_icon,
    show_and_activate, toggle,
};

pub(crate) fn ensure_editor_file_openable(path: &std::path::Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err("待打开文件路径不是有效的绝对路径".to_owned());
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| "Merge 文件尚未生成或不可访问，无法在外部编辑器打开".to_owned())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Merge 目标不是普通文件，已拒绝在外部打开".to_owned());
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn open_file_with_default_app(_path: &std::path::Path) -> Result<(), String> {
    Err("当前平台不支持通过系统默认程序打开文件，请使用「打开目录」".to_owned())
}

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
