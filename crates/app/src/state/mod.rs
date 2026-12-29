pub(crate) mod busy;
mod contexts;
pub(crate) mod exit;
pub(crate) mod formatting;
mod inputs;
pub(crate) mod merge;
pub(crate) mod merge_model;
pub(crate) mod selection;
mod sync;
pub(crate) mod uwp_loopback;

use std::{
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use gpui_kit::assets::IconName;
use gpui_kit::*;
use gpui_proxy_app_service::{AppActorHandle, AppSnapshot, NotificationLevel, UiEvent};

use crate::state::busy::BusyTracker;
use crate::state::contexts::ConnectionsState;
use crate::state::contexts::DeepLinkModalState;
use crate::state::contexts::LifecycleFlags;
use crate::state::contexts::LogsState;
use crate::state::contexts::ProfilesState;
use crate::state::contexts::ProxiesState;
use crate::state::contexts::RulesState;
use crate::state::contexts::SettingsState;
use crate::state::contexts::ShellState;
use crate::state::contexts::TunState;
use crate::state::contexts::resolve_app_home_dir;
use crate::tray::AppTray;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Proxies,
    Connections,
    Profiles,
    Rules,
    Logs,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuleViewTab {
    Rules,
    Providers,
}

impl RuleViewTab {
    pub(crate) const ALL: [Self; 2] = [Self::Rules, Self::Providers];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Rules => crate::i18n::tr("分流规则", "Rules"),
            Self::Providers => crate::i18n::tr("规则集合", "Rule Providers"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    #[default]
    Proxy,
    Preferences,
    TunDns,
    Core,
    Tools,
}

impl SettingsTab {
    pub(crate) const ALL: [Self; 5] = [
        Self::Proxy,
        Self::Preferences,
        Self::TunDns,
        Self::Core,
        Self::Tools,
    ];

    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Proxy => 0,
            Self::Preferences => 1,
            Self::TunDns => 2,
            Self::Core => 3,
            Self::Tools => 4,
        }
    }

    pub(crate) const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::Proxy),
            1 => Some(Self::Preferences),
            2 => Some(Self::TunDns),
            3 => Some(Self::Core),
            4 => Some(Self::Tools),
            _ => None,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Proxy => crate::i18n::tr("代理与网络", "Proxy & Network"),
            Self::Preferences => crate::i18n::tr("系统偏好", "Preferences"),
            Self::TunDns => crate::i18n::tr("TUN 与 DNS", "TUN & DNS"),
            Self::Core => crate::i18n::tr("内核与资源", "Core & Updates"),
            Self::Tools => crate::i18n::tr("快捷键与工具", "Hotkeys & Tools"),
        }
    }

    pub(crate) const fn icon(self) -> IconName {
        match self {
            Self::Proxy => IconName::Globe,
            Self::Preferences => IconName::SlidersHorizontal,
            Self::TunDns => IconName::Shield,
            Self::Core => IconName::Cpu,
            Self::Tools => IconName::Wrench,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeDelayFilter {
    All,
    Available,
    Pending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoreAction {
    Start,
    Stop,
    Restart,
    Recover,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DelayProbeProgress {
    Batch {
        current_group: String,
        finished: usize,
        total: usize,
    },
    SingleGroup {
        group: String,
        total_nodes: usize,
    },
    Finished {
        summary: String,
        success: bool,
    },
}

pub(crate) enum PendingClose {
    Connection(String),
    All,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogsViewMode {
    Core,
    UiEvents,
}

pub(crate) struct LogEntry {
    pub(crate) stamp: String,
    pub(crate) level: &'static str,
    pub(crate) message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsPatchOrigin {
    Form,
    Preference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SettingsCompletion {
    pub(crate) next_dirty: bool,
    pub(crate) sync_inputs: bool,
    pub(crate) status: &'static str,
    pub(crate) level: NotificationLevel,
}

pub(crate) fn resolve_settings_save(
    origin: SettingsPatchOrigin,
    submitted_seq: Option<u64>,
    current_seq: u64,
    current_dirty: bool,
) -> SettingsCompletion {
    match origin {
        SettingsPatchOrigin::Preference => SettingsCompletion {
            next_dirty: current_dirty,
            sync_inputs: false,
            status: "偏好设置已保存",
            level: NotificationLevel::Success,
        },
        SettingsPatchOrigin::Form => {
            if submitted_seq == Some(current_seq) {
                SettingsCompletion {
                    next_dirty: false,
                    sync_inputs: true,
                    status: "设置已保存并提交生效",
                    level: NotificationLevel::Success,
                }
            } else {
                SettingsCompletion {
                    next_dirty: true,
                    sync_inputs: false,
                    status: "已保存刚提交的值；保存期间的新输入尚未保存",
                    level: NotificationLevel::Info,
                }
            }
        }
    }
}

impl Page {
    pub(crate) const ALL: [Self; 6] = [
        Self::Proxies,
        Self::Connections,
        Self::Profiles,
        Self::Rules,
        Self::Logs,
        Self::Settings,
    ];

    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Proxies => crate::i18n::tr("代理", "Proxies"),
            Self::Connections => crate::i18n::tr("连接", "Connections"),
            Self::Profiles => crate::i18n::tr("订阅", "Profiles"),
            Self::Rules => crate::i18n::tr("规则", "Rules"),
            Self::Logs => crate::i18n::tr("日志", "Logs"),
            Self::Settings => crate::i18n::tr("设置", "Settings"),
        }
    }

    pub(crate) fn icon(self) -> IconName {
        match self {
            Self::Proxies => IconName::Globe,
            Self::Connections => IconName::Activity,
            Self::Profiles => IconName::Layers,
            Self::Rules => IconName::Waypoints,
            Self::Logs => IconName::Terminal,
            Self::Settings => IconName::SlidersHorizontal,
        }
    }
}

impl NodeDelayFilter {
    pub(crate) const ALL: [Self; 3] = [Self::All, Self::Available, Self::Pending];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Available => "有延迟",
            Self::Pending => "未测/超时",
        }
    }
}

pub(crate) const MAX_UI_LOGS: usize = 200;

pub struct AppView {
    pub(crate) snapshot: AppSnapshot,
    pub(crate) self_weak: WeakEntity<Self>,
    pub(crate) actor: AppActorHandle,
    pub(crate) tray: Rc<AppTray>,
    pub(crate) window_handle: AnyWindowHandle,
    pub(crate) ui_events: async_channel::Sender<UiEvent>,
    pub(crate) _subscriptions: Vec<Subscription>,
    pub(crate) shell: ShellState,
    pub(crate) proxies: ProxiesState,
    pub(crate) connections: ConnectionsState,
    pub(crate) profiles: ProfilesState,
    pub(crate) merge: merge_model::MergeUiState,
    pub(crate) rules: RulesState,
    pub(crate) logs: LogsState,
    pub(crate) settings: SettingsState,
    pub(crate) tun: TunState,
    pub(crate) deep_link: DeepLinkModalState,
    pub(crate) lifecycle: LifecycleFlags,
    pub(crate) busy: BusyTracker,
}

gpui_kit::actions!(gproxy, [QuitApp, ToggleTrafficPause, ToggleTun]);

impl AppView {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        window: &mut Window,
        actor: AppActorHandle,
        tray: Rc<AppTray>,
        close_to_tray_flag: Arc<AtomicBool>,
        exit_done_flag: Arc<AtomicBool>,
        ui_events: async_channel::Sender<UiEvent>,
        started_at: Instant,
        theme_preset_path: std::path::PathBuf,
        run_startup_recovery: bool,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut snap_rx = actor.subscribe_snapshots();
        let initial = snap_rx.borrow_and_update().clone();
        let initial_traffic = actor.traffic_snapshot();
        let initial_memory = actor.memory_snapshot();
        let initial_logs = actor.logs_snapshot();
        let (visibility_poll_wake, visibility_poll_rx) = async_channel::bounded::<()>(1);
        let self_weak = cx.weak_entity();
        let window_handle = window.window_handle();
        let app_home_dir = resolve_app_home_dir();
        let core_dir = gpui_proxy_app_service::default_core_data_dir();
        close_to_tray_flag.store(initial.settings.close_to_tray, Ordering::SeqCst);
        tray.update_state(&initial, false, false, false);

        let shell = ShellState::new(theme_preset_path, cx);
        let proxies = ProxiesState::new(window, &initial, cx);
        let connections =
            ConnectionsState::new(window, &initial, initial_traffic, initial_memory, cx);
        let profiles = ProfilesState::new(window, cx);
        let merge = merge_model::MergeUiState::new(window, cx);
        let rules = RulesState::new(window, &initial, cx);
        let logs = LogsState::new(initial_logs, window, cx);
        let settings = SettingsState::new(window, &initial, &core_dir, cx);
        let tun = TunState::new(cx);
        let deep_link = DeepLinkModalState::new(window, cx);
        let lifecycle = LifecycleFlags::new(
            window,
            close_to_tray_flag,
            exit_done_flag,
            visibility_poll_wake,
            app_home_dir,
            started_at,
            &initial,
        );
        let mut view = Self {
            snapshot: initial,
            actor,
            tray,
            ui_events,
            self_weak,
            window_handle,
            _subscriptions: Vec::new(),
            shell,
            proxies,
            connections,
            profiles,
            merge,
            rules,
            logs,
            settings,
            tun,
            deep_link,
            lifecycle,
            busy: BusyTracker::default(),
        };
        view.subscribe_inputs(cx);
        view.finish_initialization(cx, snap_rx, visibility_poll_rx, run_startup_recovery);
        if crate::sandbox_mode_enabled() {
            view.apply_status(
                "沙箱开发模式：系统代理、自启、clash:// 与热键仅在沙箱内存模拟，特权 TUN 服务与真实提权已隔离，数据写入独立沙箱目录。"
                    .to_owned(),
                NotificationLevel::Info,
                cx,
            );
        }
        view
    }
}
