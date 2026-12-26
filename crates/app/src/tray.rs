use crate::platform_window::ICON_RESOURCE_ID;
use crate::tun;
use anyhow::{Context, Result};
use async_channel::Sender;
use gpui_proxy_app_service::{ActorPhase, AppSnapshot, CoreLifecycleState, HostKind, UiEvent};
use std::thread;
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem},
};

const EXIT_MENU_ID: &str = "exit";
const TOGGLE_CORE_MENU_ID: &str = "tray-toggle-core";
const TOGGLE_PROXY_MENU_ID: &str = "tray-toggle-system-proxy";
const TOGGLE_TUN_MENU_ID: &str = "tray-toggle-tun";
const ICON_SIZE: u32 = 32;

pub enum TrayAction {
    Core,
    SystemProxy,
    Tun,
}

pub struct AppTray {
    tray_icon: TrayIcon,
    _menu: Menu,
    status_item: MenuItem,
    core_item: MenuItem,
    proxy_item: MenuItem,
    tun_item: MenuItem,
}

pub fn build_tray(events: Sender<UiEvent>, tray_actions: Sender<TrayAction>) -> Result<AppTray> {
    let menu = Menu::new();
    let status_item = MenuItem::new("GProxy · 正在初始化", false, None);
    let core_item = MenuItem::with_id(TOGGLE_CORE_MENU_ID, "启动内核", true, None);
    let proxy_item = MenuItem::with_id(TOGGLE_PROXY_MENU_ID, "开启系统代理", true, None);
    let tun_item = MenuItem::with_id(TOGGLE_TUN_MENU_ID, "开启 TUN 模式", true, None);
    let exit_item = MenuItem::with_id(EXIT_MENU_ID, "退出 GProxy", true, None);
    menu.append(&status_item)
        .context("append status item to tray menu")?;
    menu.append(&core_item)
        .context("append core toggle item to tray menu")?;
    menu.append(&proxy_item)
        .context("append system proxy item to tray menu")?;
    menu.append(&tun_item)
        .context("append TUN item to tray menu")?;
    menu.append(&exit_item)
        .context("append exit item to tray menu")?;

    let icon = Icon::from_resource(ICON_RESOURCE_ID, Some((ICON_SIZE, ICON_SIZE)))
        .context("load application icon from Windows resources")?;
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
                if id == tray_id {
                    match click_events.try_send(UiEvent::ToggleWindow) {
                        Ok(()) => {}
                        Err(async_channel::TrySendError::Full(_)) => continue,
                        Err(async_channel::TrySendError::Closed(_)) => break,
                    }
                }
            }
        })
        .context("spawn tray click event forwarder")?;

    thread::Builder::new()
        .name("tray-menu-events".to_owned())
        .spawn(move || {
            while let Ok(event) = MenuEvent::receiver().recv() {
                if event.id == EXIT_MENU_ID {
                    if events.send_blocking(UiEvent::ExitRequested).is_err() {
                        break;
                    }
                } else if event.id == TOGGLE_CORE_MENU_ID {
                    match tray_actions.try_send(TrayAction::Core) {
                        Ok(()) | Err(async_channel::TrySendError::Full(_)) => {}
                        Err(async_channel::TrySendError::Closed(_)) => break,
                    }
                } else if event.id == TOGGLE_PROXY_MENU_ID {
                    match tray_actions.try_send(TrayAction::SystemProxy) {
                        Ok(()) | Err(async_channel::TrySendError::Full(_)) => {}
                        Err(async_channel::TrySendError::Closed(_)) => break,
                    }
                } else if event.id == TOGGLE_TUN_MENU_ID {
                    match tray_actions.try_send(TrayAction::Tun) {
                        Ok(()) | Err(async_channel::TrySendError::Full(_)) => {}
                        Err(async_channel::TrySendError::Closed(_)) => break,
                    }
                }
            }
        })
        .context("spawn tray menu event forwarder")?;

    Ok(AppTray {
        tray_icon,
        _menu: menu,
        status_item,
        core_item,
        proxy_item,
        tun_item,
    })
}

impl AppTray {
    pub fn update_state(
        &self,
        snapshot: &AppSnapshot,
        core_busy: bool,
        sysproxy_busy: bool,
        tun_busy: bool,
    ) {
        let core_running = snapshot.core.is_running();
        let switching = snapshot.host_switch.is_some() || snapshot.tun.switching;
        let tun_on = snapshot.tun.active && snapshot.active_host == HostKind::Service;
        let proxy_blocked = tun::sysproxy_blocked_by_tun(snapshot);
        let core_text = match snapshot.core.state {
            CoreLifecycleState::Running => "内核运行中",
            CoreLifecycleState::Starting => "内核启动中",
            CoreLifecycleState::Restarting { .. } => "内核重启中",
            CoreLifecycleState::Stopping => "内核停止中",
            CoreLifecycleState::Crashed => "内核异常退出",
            CoreLifecycleState::Stopped => "内核已停止",
        };
        let mode_text = if switching {
            "TUN 切换中"
        } else if tun_on {
            "TUN 模式"
        } else if snapshot.system_proxy.enabled {
            "系统代理：开"
        } else {
            "系统代理：关"
        };
        self.status_item
            .set_text(format!("{core_text} · {mode_text}"));
        self.core_item.set_text(if core_running {
            "停止内核"
        } else {
            "启动内核"
        });
        let ready = snapshot.phase == ActorPhase::Ready && !core_busy && !switching;
        self.core_item.set_enabled(ready);
        self.proxy_item
            .set_text(if proxy_blocked && !snapshot.system_proxy.enabled {
                if switching {
                    "系统代理（宿主切换中暂锁）"
                } else {
                    "系统代理（与 TUN 互斥）"
                }
            } else if snapshot.system_proxy.enabled {
                "关闭系统代理"
            } else {
                "开启系统代理"
            });
        self.proxy_item.set_enabled(
            snapshot.phase == ActorPhase::Ready
                && !sysproxy_busy
                && !(proxy_blocked && !snapshot.system_proxy.enabled),
        );
        self.tun_item.set_text(if switching {
            "正在切换 TUN 宿主…"
        } else if tun_on {
            "关闭 TUN 并返回普通模式"
        } else if !snapshot.service.installed {
            "开启 TUN（需先安装特权服务）…"
        } else {
            "开启 TUN 模式"
        });
        self.tun_item
            .set_enabled(snapshot.phase == ActorPhase::Ready && !switching && !tun_busy);
        let _ = self
            .tray_icon
            .set_tooltip(Some(format!("GProxy · {core_text} · {mode_text}")));
    }
}
