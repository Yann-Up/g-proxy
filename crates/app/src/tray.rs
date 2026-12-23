use anyhow::{Context, Result};
use async_channel::Sender;
use gpui_proxy_app_service::UiEvent;
use std::thread;
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem},
};

const EXIT_MENU_ID: &str = "exit";
const ICON_SIZE: u32 = 32;

pub struct AppTray {
    _tray_icon: TrayIcon,
    _menu: Menu,
}

pub fn build_tray(events: Sender<UiEvent>) -> Result<AppTray> {
    let menu = Menu::new();
    let status_item = MenuItem::new("GProxy · UI Preview", false, None);
    let exit_item = MenuItem::with_id(EXIT_MENU_ID, "退出", true, None);
    menu.append(&status_item)
        .context("append status item to tray menu")?;
    menu.append(&exit_item)
        .context("append exit item to tray menu")?;

    let icon = Icon::from_rgba(blue_icon_rgba(), ICON_SIZE, ICON_SIZE)
        .context("create tray icon from RGBA")?;
    let tray_icon = TrayIconBuilder::new()
        .with_tooltip("GProxy")
        .with_menu(Box::new(menu.clone()))
        .with_icon(icon)
        .with_menu_on_left_click(false)
        .build()
        .context("build system tray icon")?;

    let tray_id = tray_icon.id().clone();
    let click_events = events.clone();
    thread::Builder::new()
        .name("tray-click-events".to_owned())
        .spawn(move || {
            while let Ok(event) = TrayIconEvent::receiver().recv() {
                let TrayIconEvent::Click {
                    id,
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                else {
                    continue;
                };
                if id == tray_id && click_events.send_blocking(UiEvent::ToggleWindow).is_err() {
                    break;
                }
            }
        })
        .context("spawn tray click event forwarder")?;

    thread::Builder::new()
        .name("tray-menu-events".to_owned())
        .spawn(move || {
            while let Ok(event) = MenuEvent::receiver().recv() {
                if event.id == EXIT_MENU_ID && events.send_blocking(UiEvent::ExitRequested).is_err()
                {
                    break;
                }
            }
        })
        .context("spawn tray menu event forwarder")?;

    Ok(AppTray {
        _tray_icon: tray_icon,
        _menu: menu,
    })
}

fn blue_icon_rgba() -> Vec<u8> {
    let mut rgba = Vec::with_capacity((ICON_SIZE * ICON_SIZE * 4) as usize);
    for _ in 0..(ICON_SIZE * ICON_SIZE) {
        rgba.extend_from_slice(&[0x2f, 0x80, 0xed, 0xff]);
    }
    rgba
}
