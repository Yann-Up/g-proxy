use crate::platform_window::ICON_RESOURCE_ID;
use crate::terminal_proxy::TerminalShell;
use crate::tun;
use anyhow::{Context, Result};
use async_channel::Sender;
use gpui_proxy_app_service::{
    ActorPhase, AppSnapshot, CommandKind, CoreLifecycleState, HostKind, ProxyMode, UiEvent,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu},
};

const EXIT_MENU_ID: &str = "exit";
const OPEN_WINDOW_MENU_ID: &str = "tray-open-window";
const TOGGLE_CORE_MENU_ID: &str = "tray-toggle-core";
const TOGGLE_PROXY_MENU_ID: &str = "tray-toggle-system-proxy";
const TOGGLE_TUN_MENU_ID: &str = "tray-toggle-tun";
const MODE_RULE_MENU_ID: &str = "tray-mode-rule";
const MODE_GLOBAL_MENU_ID: &str = "tray-mode-global";
const MODE_DIRECT_MENU_ID: &str = "tray-mode-direct";
const COPY_POWERSHELL_MENU_ID: &str = "tray-copy-powershell";
const COPY_CMD_MENU_ID: &str = "tray-copy-cmd";
const COPY_BASH_MENU_ID: &str = "tray-copy-bash";
const COPY_DOTENV_MENU_ID: &str = "tray-copy-dotenv";
const NODE_MENU_ID_PREFIX: &str = "tray-node-";
const MAX_TRAY_NODE_GROUPS: usize = 8;
const MAX_TRAY_NODES_PER_GROUP: usize = 32;
const ICON_SIZE: u32 = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrayAction {
    Core,
    SystemProxy,
    Tun,
    OpenWindow,
    SetMode(ProxyMode),
    SelectNode { group: String, node: String },
    CopyTerminal(TerminalShell),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayNodeMenuItem {
    pub(crate) node_name: String,
    pub(crate) label: String,
    pub(crate) selected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayGroupMenuEntry {
    pub(crate) group_name: String,
    pub(crate) label: String,
    pub(crate) nodes: Vec<TrayNodeMenuItem>,
}

pub(crate) fn build_tray_group_menu_entries(snapshot: &AppSnapshot) -> Vec<TrayGroupMenuEntry> {
    if !snapshot.core.is_running() {
        return Vec::new();
    }
    snapshot
        .proxies
        .groups
        .iter()
        .filter(|g| g.group_type.eq_ignore_ascii_case("Selector") && !g.nodes.is_empty())
        .take(MAX_TRAY_NODE_GROUPS)
        .map(|group| {
            let group_label = match group.selected.as_deref() {
                Some(sel) if !sel.is_empty() => format!("{} · {}", group.name, sel),
                _ => group.name.clone(),
            };
            let nodes = group
                .nodes
                .iter()
                .take(MAX_TRAY_NODES_PER_GROUP)
                .map(|node| {
                    let label = match node.delay_ms {
                        Some(ms) => format!("{} ({ms} ms)", node.name),
                        None => node.name.clone(),
                    };
                    TrayNodeMenuItem {
                        node_name: node.name.clone(),
                        label,
                        selected: group.selected.as_deref() == Some(node.name.as_str()),
                    }
                })
                .collect();
            TrayGroupMenuEntry {
                group_name: group.name.clone(),
                label: group_label,
                nodes,
            }
        })
        .collect()
}

pub(crate) fn resolve_tray_menu_action(
    id: &str,
    node_targets: &HashMap<String, (String, String)>,
) -> Option<TrayAction> {
    if let Some(action) = tray_action_for_menu_id(id) {
        return Some(action);
    }
    node_targets
        .get(id)
        .map(|(group, node)| TrayAction::SelectNode {
            group: group.clone(),
            node: node.clone(),
        })
}

pub(crate) fn tray_action_for_menu_id(id: &str) -> Option<TrayAction> {
    match id {
        TOGGLE_CORE_MENU_ID => Some(TrayAction::Core),
        TOGGLE_PROXY_MENU_ID => Some(TrayAction::SystemProxy),
        TOGGLE_TUN_MENU_ID => Some(TrayAction::Tun),
        OPEN_WINDOW_MENU_ID => Some(TrayAction::OpenWindow),
        MODE_RULE_MENU_ID => Some(TrayAction::SetMode(ProxyMode::Rule)),
        MODE_GLOBAL_MENU_ID => Some(TrayAction::SetMode(ProxyMode::Global)),
        MODE_DIRECT_MENU_ID => Some(TrayAction::SetMode(ProxyMode::Direct)),
        COPY_POWERSHELL_MENU_ID => Some(TrayAction::CopyTerminal(TerminalShell::PowerShell)),
        COPY_CMD_MENU_ID => Some(TrayAction::CopyTerminal(TerminalShell::Cmd)),
        COPY_BASH_MENU_ID => Some(TrayAction::CopyTerminal(TerminalShell::Bash)),
        COPY_DOTENV_MENU_ID => Some(TrayAction::CopyTerminal(TerminalShell::DotEnv)),
        _ => None,
    }
}

pub(crate) struct AppTray {
    tray_icon: TrayIcon,
    _menu: Menu,
    status_item: MenuItem,
    open_item: MenuItem,
    core_item: MenuItem,
    proxy_item: MenuItem,
    tun_item: MenuItem,
    mode_submenu: Submenu,
    mode_rule_item: CheckMenuItem,
    mode_global_item: CheckMenuItem,
    mode_direct_item: CheckMenuItem,
    nodes_submenu: Submenu,
    node_menu_targets: Arc<Mutex<HashMap<String, (String, String)>>>,
    last_nodes_menu: Mutex<Option<Vec<TrayGroupMenuEntry>>>,
    copy_submenu: Submenu,
}

pub(crate) fn build_tray(
    events: Sender<UiEvent>,
    tray_actions: Sender<TrayAction>,
) -> Result<AppTray> {
    let menu = Menu::new();
    let status_item = MenuItem::new("GProxy · 正在初始化", false, None);
    let open_item = MenuItem::with_id(OPEN_WINDOW_MENU_ID, "打开主窗口", true, None);
    let core_item = MenuItem::with_id(TOGGLE_CORE_MENU_ID, "启动内核", true, None);
    let proxy_item = MenuItem::with_id(TOGGLE_PROXY_MENU_ID, "开启系统代理", true, None);
    let tun_item = MenuItem::with_id(TOGGLE_TUN_MENU_ID, "开启 TUN 模式", true, None);

    let mode_submenu = Submenu::new("代理模式", true);
    let mode_rule_item = CheckMenuItem::with_id(MODE_RULE_MENU_ID, "规则", true, true, None);
    let mode_global_item = CheckMenuItem::with_id(MODE_GLOBAL_MENU_ID, "全局", true, false, None);
    let mode_direct_item = CheckMenuItem::with_id(MODE_DIRECT_MENU_ID, "直连", true, false, None);
    mode_submenu
        .append(&mode_rule_item)
        .context("append rule mode item to tray menu")?;
    mode_submenu
        .append(&mode_global_item)
        .context("append global mode item to tray menu")?;
    mode_submenu
        .append(&mode_direct_item)
        .context("append direct mode item to tray menu")?;

    let nodes_submenu = Submenu::new("快捷切换节点", true);
    let nodes_empty_item = MenuItem::new("内核启动后显示可选节点", false, None);
    nodes_submenu
        .append(&nodes_empty_item)
        .context("append placeholder item to tray nodes submenu")?;
    let node_menu_targets: Arc<Mutex<HashMap<String, (String, String)>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let copy_submenu = Submenu::new("复制代理环境变量", true);
    let copy_powershell_item = MenuItem::with_id(COPY_POWERSHELL_MENU_ID, "PowerShell", true, None);
    let copy_cmd_item = MenuItem::with_id(COPY_CMD_MENU_ID, "CMD", true, None);
    let copy_bash_item = MenuItem::with_id(COPY_BASH_MENU_ID, "Bash", true, None);
    let copy_dotenv_item = MenuItem::with_id(COPY_DOTENV_MENU_ID, ".env", true, None);
    copy_submenu
        .append(&copy_powershell_item)
        .context("append PowerShell copy item to tray menu")?;
    copy_submenu
        .append(&copy_cmd_item)
        .context("append CMD copy item to tray menu")?;
    copy_submenu
        .append(&copy_bash_item)
        .context("append Bash copy item to tray menu")?;
    copy_submenu
        .append(&copy_dotenv_item)
        .context("append .env copy item to tray menu")?;

    let exit_item = MenuItem::with_id(EXIT_MENU_ID, "退出 GProxy", true, None);
    menu.append(&status_item)
        .context("append status item to tray menu")?;
    menu.append(&open_item)
        .context("append open window item to tray menu")?;
    menu.append(&PredefinedMenuItem::separator())
        .context("append tray separator")?;
    menu.append(&core_item)
        .context("append core toggle item to tray menu")?;
    menu.append(&proxy_item)
        .context("append system proxy item to tray menu")?;
    menu.append(&tun_item)
        .context("append TUN item to tray menu")?;
    menu.append(&mode_submenu)
        .context("append proxy mode submenu to tray menu")?;
    menu.append(&nodes_submenu)
        .context("append nodes submenu to tray menu")?;
    menu.append(&copy_submenu)
        .context("append terminal copy submenu to tray menu")?;
    menu.append(&PredefinedMenuItem::separator())
        .context("append pre-exit tray separator")?;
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

    let node_targets_for_thread = node_menu_targets.clone();
    thread::Builder::new()
        .name("tray-menu-events".to_owned())
        .spawn(move || {
            while let Ok(event) = MenuEvent::receiver().recv() {
                if event.id == EXIT_MENU_ID {
                    if events.send_blocking(UiEvent::ExitRequested).is_err() {
                        break;
                    }
                } else {
                    let action = {
                        let guard = node_targets_for_thread
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        resolve_tray_menu_action(event.id.as_ref(), &guard)
                    };
                    if let Some(action) = action {
                        match tray_actions.try_send(action) {
                            Ok(()) | Err(async_channel::TrySendError::Full(_)) => {}
                            Err(async_channel::TrySendError::Closed(_)) => break,
                        }
                    }
                }
            }
        })
        .context("spawn tray menu event forwarder")?;

    Ok(AppTray {
        tray_icon,
        _menu: menu,
        status_item,
        open_item,
        core_item,
        proxy_item,
        tun_item,
        mode_submenu,
        mode_rule_item,
        mode_global_item,
        mode_direct_item,
        nodes_submenu,
        node_menu_targets,
        last_nodes_menu: Mutex::new(None),
        copy_submenu,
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
        self.open_item.set_enabled(true);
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

        let mode_busy = snapshot
            .busy
            .active
            .as_ref()
            .is_some_and(|op| op.kind == CommandKind::SetMode);
        let mode_ready = snapshot.phase == ActorPhase::Ready && !mode_busy;
        self.mode_submenu.set_enabled(mode_ready);
        let current_mode = snapshot.settings.mode;
        self.mode_rule_item
            .set_checked(current_mode == ProxyMode::Rule);
        self.mode_global_item
            .set_checked(current_mode == ProxyMode::Global);
        self.mode_direct_item
            .set_checked(current_mode == ProxyMode::Direct);
        self.mode_rule_item.set_enabled(mode_ready);
        self.mode_global_item.set_enabled(mode_ready);
        self.mode_direct_item.set_enabled(mode_ready);
        self.copy_submenu.set_enabled(true);
        self.sync_nodes_submenu(snapshot);

        let _ = self
            .tray_icon
            .set_tooltip(Some(format!("GProxy · {core_text} · {mode_text}")));
    }

    fn sync_nodes_submenu(&self, snapshot: &AppSnapshot) {
        let entries = build_tray_group_menu_entries(snapshot);
        {
            let mut last = self
                .last_nodes_menu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if last.as_ref() == Some(&entries) {
                return;
            }
            *last = Some(entries.clone());
        }

        while self.nodes_submenu.remove_at(0).is_some() {}

        let mut next_targets = HashMap::new();
        if entries.is_empty() {
            let placeholder = MenuItem::new(
                if snapshot.core.is_running() {
                    "当前配置暂无可手动切换的策略组"
                } else {
                    "内核启动后显示可选节点"
                },
                false,
                None,
            );
            let _ = self.nodes_submenu.append(&placeholder);
        } else {
            let mut seq = 0usize;
            for group in entries {
                let group_sub = Submenu::new(group.label, true);
                for node in group.nodes {
                    seq += 1;
                    let id = format!("{NODE_MENU_ID_PREFIX}{seq}");
                    next_targets.insert(id.clone(), (group.group_name.clone(), node.node_name));
                    let item = CheckMenuItem::with_id(id, node.label, true, node.selected, None);
                    let _ = group_sub.append(&item);
                }
                let _ = self.nodes_submenu.append(&group_sub);
            }
        }

        let mut targets = self
            .node_menu_targets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *targets = next_targets;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_menu_ids_map_to_expected_actions_and_unknown_ids_ignored() {
        assert_eq!(
            tray_action_for_menu_id(OPEN_WINDOW_MENU_ID),
            Some(TrayAction::OpenWindow)
        );
        assert_eq!(
            tray_action_for_menu_id(MODE_RULE_MENU_ID),
            Some(TrayAction::SetMode(ProxyMode::Rule))
        );
        assert_eq!(
            tray_action_for_menu_id(MODE_GLOBAL_MENU_ID),
            Some(TrayAction::SetMode(ProxyMode::Global))
        );
        assert_eq!(
            tray_action_for_menu_id(MODE_DIRECT_MENU_ID),
            Some(TrayAction::SetMode(ProxyMode::Direct))
        );
        assert_eq!(
            tray_action_for_menu_id(COPY_POWERSHELL_MENU_ID),
            Some(TrayAction::CopyTerminal(TerminalShell::PowerShell))
        );
        assert_eq!(
            tray_action_for_menu_id(COPY_CMD_MENU_ID),
            Some(TrayAction::CopyTerminal(TerminalShell::Cmd))
        );
        assert_eq!(
            tray_action_for_menu_id(COPY_BASH_MENU_ID),
            Some(TrayAction::CopyTerminal(TerminalShell::Bash))
        );
        assert_eq!(
            tray_action_for_menu_id(COPY_DOTENV_MENU_ID),
            Some(TrayAction::CopyTerminal(TerminalShell::DotEnv))
        );
        assert_eq!(tray_action_for_menu_id(EXIT_MENU_ID), None);
        assert_eq!(tray_action_for_menu_id("unknown-menu"), None);

        let mut targets = HashMap::new();
        targets.insert(
            "tray-node-1".to_owned(),
            ("Proxy".to_owned(), "JP-01".to_owned()),
        );
        assert_eq!(
            resolve_tray_menu_action("tray-node-1", &targets),
            Some(TrayAction::SelectNode {
                group: "Proxy".to_owned(),
                node: "JP-01".to_owned(),
            })
        );
    }

    #[test]
    fn tray_group_entries_include_only_selector_groups_when_running() {
        use gpui_proxy_app_service::{
            CoreLifecycleState, ProxiesSnapshot, ProxyGroupSnapshot, ProxyNodeSnapshot,
        };
        use std::sync::Arc;

        let mut snap = AppSnapshot {
            proxies: Arc::new(ProxiesSnapshot {
                groups: vec![
                    ProxyGroupSnapshot {
                        name: "Auto".to_owned(),
                        group_type: "URLTest".to_owned(),
                        selected: Some("HK-01".to_owned()),
                        selection_seq: 1,
                        nodes: vec![ProxyNodeSnapshot {
                            name: "HK-01".to_owned(),
                            proxy_type: "SS".to_owned(),
                            delay_ms: Some(30),
                            tested: true,
                        }],
                    },
                    ProxyGroupSnapshot {
                        name: "Proxy".to_owned(),
                        group_type: "Selector".to_owned(),
                        selected: Some("US-01".to_owned()),
                        selection_seq: 2,
                        nodes: vec![
                            ProxyNodeSnapshot {
                                name: "US-01".to_owned(),
                                proxy_type: "VLESS".to_owned(),
                                delay_ms: Some(140),
                                tested: true,
                            },
                            ProxyNodeSnapshot {
                                name: "JP-01".to_owned(),
                                proxy_type: "Trojan".to_owned(),
                                delay_ms: None,
                                tested: false,
                            },
                        ],
                    },
                ],
                ..ProxiesSnapshot::default()
            }),
            ..AppSnapshot::default()
        };
        assert!(build_tray_group_menu_entries(&snap).is_empty());

        snap.core.state = CoreLifecycleState::Running;
        let entries = build_tray_group_menu_entries(&snap);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].group_name, "Proxy");
        assert_eq!(entries[0].label, "Proxy · US-01");
        assert_eq!(entries[0].nodes.len(), 2);
        assert_eq!(entries[0].nodes[0].label, "US-01 (140 ms)");
        assert!(entries[0].nodes[0].selected);
        assert_eq!(entries[0].nodes[1].label, "JP-01");
        assert!(!entries[0].nodes[1].selected);
    }
}
