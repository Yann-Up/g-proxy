use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    p2::{
        ConnectionNetworkFilter, ConnectionSort, GeoResourceState, LogLevelFilter, RuleSort,
        TrafficStats, filter_log_indices, format_rate, reconcile_connection_selection,
        traffic_stats, traffic_window_samples,
    },
    theme,
    tray::AppTray,
    tun::{self, ElevatedServiceAction, ElevationLauncher, ElevationUiState},
};
use core_manager::{ShareLinkPreview, preview_share_links};
use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::{Input, InputEvent, InputState, TextareaState};
use gpui_kit::component::label::Label;
use gpui_kit::component::notification::Notification;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable, TitleBar, WindowExt as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    ActorPhase, AppActorHandle, AppError, AppPaths, AppSnapshot, CommandOutcome, ConnectionEntry,
    CoreLifecycleState, CoreRecoveryStatus, LogLine, LogSnapshot, MemorySnapshot,
    NotificationLevel, ProfileKind, ProfileSummary, ProxiesSnapshot, ProxyGroupSnapshot, ProxyMode,
    ProxyNodeSnapshot, RuleEntry, SettingsPatch, SettingsSnapshot, ShutdownReport,
    StreamConnectionStatus, SystemProxyOwnership, TrafficSnapshot, UiEvent,
};

gpui_kit::actions!(gproxy, [QuitApp, ToggleTrafficPause, ToggleTun]);

const MAX_UI_LOGS: usize = 200;
const GITHUB_REPO_URL: &str = "https://github.com/yann-up/g-proxy";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Proxies,
    Connections,
    Profiles,
    Rules,
    Logs,
    Settings,
}

impl Page {
    const ALL: [Self; 6] = [
        Self::Proxies,
        Self::Connections,
        Self::Profiles,
        Self::Rules,
        Self::Logs,
        Self::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Proxies => "代理",
            Self::Connections => "连接",
            Self::Profiles => "订阅",
            Self::Rules => "规则",
            Self::Logs => "日志",
            Self::Settings => "设置",
        }
    }

    fn icon(self) -> IconName {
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeDelayFilter {
    All,
    Available,
    Pending,
}

impl NodeDelayFilter {
    const ALL: [Self; 3] = [Self::All, Self::Available, Self::Pending];

    fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Available => "有延迟",
            Self::Pending => "未测/超时",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoreAction {
    Start,
    Stop,
    Restart,
    Recover,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DelayProbeProgress {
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum BusyOp {
    RecoverStartup,
    Core,
    Sysproxy,
    AddSubscription,
    Profile { id: String, kind: ProfileActionKind },
    Mode,
    GroupDelay(String),
    Settings,
    ResourceCheck,
    FetchConnections,
    FetchRules,
    ImportLinks,
    ProfileAutoUpdate(String),
    ProfileInterval(String),
    AutoLaunch,
    DeepLinkRegistration,
    CustomCore,
    RequestUrlImport,
    TunSwitch,
    TunStack,
    ServiceReconnect,
    ServiceRefresh,
    Elevation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ProfileActionKind {
    Activate,
    Refresh,
    Delete,
}

struct OptimisticSelection {
    node: String,
    selection_seq: u64,
    core_generation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectionTicket {
    seq: u64,
    generation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectionNotice {
    pub(crate) status: String,
    pub(crate) level: NotificationLevel,
    pub(crate) action_error: Option<String>,
}

#[derive(Default)]
pub(crate) struct NodeSelectionState {
    latest: HashMap<String, SelectionTicket>,
    optimistic: HashMap<String, OptimisticSelection>,
    pub(crate) action_error: Option<String>,
}

impl NodeSelectionState {
    pub(crate) fn begin(&mut self, group: &str, seq: u64, node: &str, generation: Option<String>) {
        self.latest.insert(
            group.to_owned(),
            SelectionTicket {
                seq,
                generation: generation.clone(),
            },
        );
        self.optimistic.insert(
            group.to_owned(),
            OptimisticSelection {
                node: node.to_owned(),
                selection_seq: seq,
                core_generation: generation,
            },
        );
        self.action_error = None;
    }

    pub(crate) fn prune(&mut self, proxies: &ProxiesSnapshot) {
        self.optimistic.retain(|group_name, opt| {
            if opt.core_generation != proxies.core_generation {
                return false;
            }
            proxies
                .find_group(group_name)
                .is_some_and(|group| group.selection_seq < opt.selection_seq)
        });
        self.latest
            .retain(|_, ticket| ticket.generation == proxies.core_generation);
    }

    #[cfg(test)]
    pub(crate) fn has_optimistic(&self, group: &str) -> bool {
        self.optimistic.contains_key(group)
    }

    pub(crate) fn display_selected<'a>(
        &'a self,
        group: &'a ProxyGroupSnapshot,
        current_gen: &Option<String>,
    ) -> Option<&'a str> {
        if let Some(opt) = self.optimistic.get(&group.name)
            && &opt.core_generation == current_gen
            && group.selection_seq < opt.selection_seq
        {
            return Some(opt.node.as_str());
        }
        group.selected.as_deref()
    }

    pub(crate) fn complete(
        &mut self,
        group: &str,
        completed_seq: u64,
        current_generation: &Option<String>,
        node: &str,
        result: Result<CommandOutcome, AppError>,
    ) -> Option<SelectionNotice> {
        let is_current = self.latest.get(group).is_some_and(|ticket| {
            ticket.seq == completed_seq && &ticket.generation == current_generation
        });
        if !is_current {
            return None;
        }
        self.latest.remove(group);
        if self
            .optimistic
            .get(group)
            .is_some_and(|opt| opt.selection_seq == completed_seq)
        {
            self.optimistic.remove(group);
        }
        Some(match result {
            Ok(CommandOutcome::NodeSelected(selected)) => {
                self.action_error = None;
                SelectionNotice {
                    status: format!("已切换 {} → {}", selected.group, selected.node),
                    level: NotificationLevel::Success,
                    action_error: None,
                }
            }
            Ok(_) => {
                self.action_error = None;
                SelectionNotice {
                    status: format!("{group} 的节点选择已合并到较新的请求"),
                    level: NotificationLevel::Info,
                    action_error: None,
                }
            }
            Err(err) => {
                let message = format!("切换到 {node} 失败：{}", err.message);
                self.action_error = Some(message.clone());
                SelectionNotice {
                    status: message,
                    level: NotificationLevel::Error,
                    action_error: self.action_error.clone(),
                }
            }
        })
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExitResolution {
    Quit { clean_exit: bool },
    KeepOpen { status: String },
}

pub(crate) fn resolve_exit_report(
    force: bool,
    result: Result<ShutdownReport, AppError>,
) -> ExitResolution {
    match result {
        Ok(report) if force || report.clean_exit => ExitResolution::Quit {
            clean_exit: report.clean_exit,
        },
        Ok(report) => {
            let detail = report
                .errors
                .first()
                .map(|err| err.message.clone())
                .unwrap_or_else(|| "部分资源未能确认恢复".to_owned());
            ExitResolution::KeepOpen {
                status: format!("退出清理未完成：{detail}（可重试安全退出，或确认后强制退出）"),
            }
        }
        Err(err) => ExitResolution::KeepOpen {
            status: format!("退出清理请求失败：{}（可重试安全退出）", err.message),
        },
    }
}

pub(crate) fn accessible_delay_label(delay_ms: Option<u32>, tested: bool) -> String {
    match delay_ms {
        Some(ms) => format!("{ms} 毫秒"),
        None if tested => "超时".to_owned(),
        None => "未测速".to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OverviewDelayPresentation {
    pub(crate) value: String,
    pub(crate) caption: &'static str,
    pub(crate) color: u32,
}

pub(crate) fn overview_delay_presentation(
    delay_ms: Option<u32>,
    tested: bool,
) -> OverviewDelayPresentation {
    match delay_ms {
        Some(ms) => OverviewDelayPresentation {
            value: ms.to_string(),
            caption: "ms 延迟",
            color: theme::colors().accent_text,
        },
        None if tested => OverviewDelayPresentation {
            value: "—".to_owned(),
            caption: "超时",
            color: theme::colors().danger,
        },
        None => OverviewDelayPresentation {
            value: "—".to_owned(),
            caption: "尚未测速",
            color: theme::colors().muted_text,
        },
    }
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

pub struct AppView {
    pub(crate) page: Page,
    pub(crate) filter: NodeDelayFilter,
    pub(crate) selected_group: Option<String>,
    pub(crate) snapshot: AppSnapshot,
    pub(crate) status: String,
    pub(crate) status_level: NotificationLevel,
    pub(crate) subscription_error: Option<String>,
    pub(crate) settings_error: Option<String>,
    pub(crate) action_error: Option<String>,
    pub(crate) profile_errors: HashMap<String, String>,
    pub(crate) settings_dirty: bool,
    settings_edit_seq: u64,
    pub(crate) activate_on_add: bool,
    pub(crate) confirm_delete: Option<String>,
    pub(crate) shutdown_in_progress: bool,
    pub(crate) exit_failed: bool,
    pub(crate) log_filter: Option<&'static str>,
    pub(crate) testing_all: bool,
    delay_probe_progress: Option<DelayProbeProgress>,
    delay_probe_seq: u64,
    pub(crate) pending_mode: Option<ProxyMode>,
    pub(crate) pending_core_action: Option<CoreAction>,
    pub(crate) self_weak: WeakEntity<Self>,
    pub(crate) conn_search_input: Entity<InputState>,
    pub(crate) conn_query: String,
    pub(crate) conn_network_filter: ConnectionNetworkFilter,
    pub(crate) conn_sort: ConnectionSort,
    pub(crate) conn_sort_asc: bool,
    pub(crate) selected_connection_id: Option<String>,
    pub(crate) confirm_close_target: Option<PendingClose>,
    pub(crate) closing_connection_ids: BTreeSet<String>,
    pub(crate) close_all_busy: bool,
    pub(crate) conn_table_scroll: UniformListScrollHandle,
    pub(crate) conn_h_scroll: ScrollHandle,
    pub(crate) conn_rows_cache: Arc<Vec<ConnectionEntry>>,
    pub(crate) conn_filtered_cache: Arc<Vec<usize>>,
    pub(crate) rule_search_input: Entity<InputState>,
    pub(crate) rule_query: String,
    pub(crate) rule_sort: RuleSort,
    pub(crate) rule_sort_asc: bool,
    pub(crate) rule_table_scroll: UniformListScrollHandle,
    pub(crate) rule_rows_cache: Arc<Vec<RuleEntry>>,
    pub(crate) rule_filtered_cache: Arc<Vec<usize>>,
    pub(crate) traffic_paused: bool,
    pub(crate) traffic_display: TrafficSnapshot,
    pub(crate) traffic_stats_cache: TrafficStats,
    pub(crate) traffic_samples_cache: Arc<[(f64, f64)]>,
    pub(crate) traffic_focus: FocusHandle,
    pub(crate) memory_display: MemorySnapshot,
    pub(crate) log_level_filter: LogLevelFilter,
    pub(crate) log_search_input: Entity<InputState>,
    pub(crate) log_query: String,
    pub(crate) log_paused: bool,
    pub(crate) log_follow: bool,
    pub(crate) logs_view_mode: LogsViewMode,
    pub(crate) log_table_scroll: UniformListScrollHandle,
    pub(crate) log_display: LogSnapshot,
    pub(crate) log_entries_cache: Arc<Vec<LogLine>>,
    pub(crate) log_filtered_cache: Arc<Vec<usize>>,
    pub(crate) links_input: Entity<TextareaState>,
    pub(crate) links_name_input: Entity<InputState>,
    pub(crate) links_preview: Option<ShareLinkPreview>,
    pub(crate) links_error: Option<String>,
    pub(crate) links_import_summary: Option<String>,
    pub(crate) activate_links: bool,
    pub(crate) deep_link_name_input: Entity<InputState>,
    pub(crate) deep_link_activate: bool,
    pub(crate) deep_link_busy: bool,
    pub(crate) deep_link_error: Option<String>,
    pub(crate) custom_core_input: Entity<InputState>,
    pub(crate) custom_core_error: Option<String>,
    pub(crate) resource_status: crate::p2::CoreResourceStatus,
    resource_status_seq: u64,
    auto_launch_read_seq: u64,
    pub(crate) app_home_dir: std::path::PathBuf,
    pub(crate) window_visible: bool,
    pub(crate) visibility_poll_paused: bool,
    pub(crate) visibility_poll_wake: async_channel::Sender<()>,
    selection_state: NodeSelectionState,
    pub(crate) local_busy: BTreeSet<BusyOp>,
    pub(crate) node_visible_indices: Arc<Vec<usize>>,
    node_cache_proxies: Option<Arc<ProxiesSnapshot>>,
    node_cache_group: Option<String>,
    node_cache_filter: NodeDelayFilter,
    node_cache_query: String,
    theme_preset_path: std::path::PathBuf,
    pub(crate) ui_logs: VecDeque<LogEntry>,
    last_notification_seq: u64,
    last_seen_core_state: CoreLifecycleState,
    pub(crate) actor: AppActorHandle,
    pub(crate) tray: AppTray,
    pub(crate) tun_action_error: Option<String>,
    pub(crate) tun_confirm_enable: bool,
    pub(crate) service_guide_open: bool,
    pub(crate) elevation_confirm: Option<ElevatedServiceAction>,
    pub(crate) elevation_exe_path: Option<std::path::PathBuf>,
    pub(crate) elevation_preview: Option<tun::ElevationPreviewData>,
    pub(crate) elevation_state: ElevationUiState,
    pub(crate) disconnect_tracker: tun::DisconnectIncidentTracker,
    pub(crate) service_status_query_seq: u64,
    pub(crate) elevation_launch_query_floor: u64,
    pub(crate) post_exit_refresh: tun::PostExitRefreshScheduler,
    pub(crate) elevation_launcher: Arc<dyn ElevationLauncher>,
    pub(crate) tun_stack_pending: Option<String>,
    pub(crate) tun_confirm_btn_focus: FocusHandle,
    pub(crate) elevation_confirm_btn_focus: FocusHandle,
    pub(crate) service_guide_install_focus: FocusHandle,
    pub(crate) window_handle: AnyWindowHandle,
    pub(crate) ui_events: async_channel::Sender<UiEvent>,
    pub(crate) url_input: Entity<InputState>,
    name_input: Entity<InputState>,
    search_input: Entity<InputState>,
    mixed_port_input: Entity<InputState>,
    controller_port_input: Entity<InputState>,
    test_url_input: Entity<InputState>,
    bypass_input: Entity<InputState>,
    nav_focus: FocusHandle,
    sidebar_collapsed: bool,
    theme_preset: theme::ThemePreset,
    theme_menu_open: bool,
    close_to_tray_flag: Arc<AtomicBool>,
    exit_done_flag: Arc<AtomicBool>,
    _subscriptions: Vec<Subscription>,
    started_at: Instant,
    first_render_logged: bool,
    #[cfg(feature = "frame-probe")]
    frame_probe: Option<Vec<Instant>>,
}

impl AppView {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        window: &mut Window,
        actor: AppActorHandle,
        tray: AppTray,
        close_to_tray_flag: Arc<AtomicBool>,
        exit_done_flag: Arc<AtomicBool>,
        ui_events: async_channel::Sender<UiEvent>,
        started_at: Instant,
        theme_preset_path: std::path::PathBuf,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut snap_rx = actor.subscribe_snapshots();
        let initial = snap_rx.borrow_and_update().clone();
        let initial_notification_seq = initial.last_notification.as_ref().map_or(0, |n| n.seq);
        let initial_core_state = initial.core.state;

        let url_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("粘贴 http:// 或 https:// 订阅地址"));
        let name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("留空则使用订阅返回的名称"));
        let search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("输入节点名称或协议关键字"));
        let mixed_port_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.settings.mixed_port.to_string())
        });
        let controller_port_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.settings.controller_port.to_string())
        });
        let test_url_input = cx
            .new(|cx| InputState::new(window, cx).default_value(initial.settings.test_url.clone()));
        let bypass_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.settings.system_proxy_bypass.clone())
        });
        let conn_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("按域名、IP、进程、规则或出站链过滤")
        });
        let rule_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("按类型、匹配内容或目标策略过滤"));
        let log_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索内核日志正文"));
        let links_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("每行粘贴一个分享链接（支持 ss://、vmess://、trojan://、vless://）")
        });
        let links_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("本地配置名称（默认：分享链接导入）")
        });
        let deep_link_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("订阅名称（可选，留空自动命名）"));
        let custom_core_input = cx.new(|cx| {
            let current = initial
                .settings
                .custom_core_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            InputState::new(window, cx)
                .default_value(current)
                .placeholder("mihomo.exe 完整路径，例如 D:\\tools\\mihomo.exe")
        });

        let app_home_dir = AppPaths::from_env()
            .map(|p| p.root().to_path_buf())
            .unwrap_or_else(|_| {
                std::env::var_os("APPDATA")
                    .filter(|v| !v.is_empty())
                    .map(|v| std::path::PathBuf::from(v).join("gpui-proxy"))
                    .unwrap_or_else(|| std::path::PathBuf::from("data"))
            });
        let initial_env_core = std::env::var_os("GPUI_PROXY_CORE_PATH")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from);
        let resource_status = crate::p2::pending_core_resource_status(
            initial.settings.custom_core_path.as_deref(),
            initial_env_core.as_deref(),
            &app_home_dir,
        );
        let initial_window_visible = crate::platform_window::is_presentable(window);
        let (visibility_poll_wake, visibility_poll_rx) = async_channel::bounded::<()>(1);
        let self_weak = cx.weak_entity();
        let initial_conn_rows = initial.connections.connections.clone();
        let initial_rule_rows = initial.rules.rules.clone();
        let initial_traffic = actor.traffic_snapshot();
        let initial_traffic_stats = traffic_stats(&initial_traffic.samples);
        let initial_traffic_samples = traffic_window_samples(&initial_traffic.samples);
        let initial_memory = actor.memory_snapshot();
        let initial_logs = actor.logs_snapshot();
        let initial_log_entries = Arc::new(initial_logs.entries.clone());
        let initial_log_filtered =
            filter_log_indices(&initial_logs.entries, LogLevelFilter::All, "");

        let mut subscriptions = Vec::new();
        subscriptions.push(cx.subscribe(&url_input, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.submit_subscription(cx);
            } else if matches!(event, InputEvent::Change)
                && this.subscription_error.take().is_some()
            {
                cx.notify();
            }
        }));
        subscriptions.push(
            cx.subscribe(&name_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_subscription(cx);
                }
            }),
        );
        subscriptions.push(
            cx.subscribe(&search_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.cx_notify_search(cx);
                }
            }),
        );
        subscriptions.push(cx.subscribe(
            &conn_search_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.conn_query = entity.read(cx).value().to_string();
                    this.rebuild_connection_cache();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &rule_search_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.rule_query = entity.read(cx).value().to_string();
                    this.rebuild_rule_cache();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &log_search_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.log_query = entity.read(cx).value().to_string();
                    this.rebuild_log_cache();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(
            cx.subscribe(&links_input, |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    let text = entity.read(cx).value().to_string();
                    this.links_preview = Some(preview_share_links(&text));
                    this.links_error = None;
                    cx.notify();
                }
            }),
        );
        subscriptions.push(
            cx.subscribe(&custom_core_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.apply_custom_core_path(false, cx);
                }
            }),
        );
        for input in [
            &mixed_port_input,
            &controller_port_input,
            &test_url_input,
            &bypass_input,
        ] {
            subscriptions.push(cx.subscribe(
                input,
                |this, _, event: &InputEvent, cx| match event {
                    InputEvent::Change => {
                        this.settings_dirty = true;
                        this.settings_edit_seq = this.settings_edit_seq.wrapping_add(1);
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => this.submit_settings_form(cx),
                    _ => {}
                },
            ));
        }

        close_to_tray_flag.store(initial.settings.close_to_tray, Ordering::SeqCst);
        let window_handle = window.window_handle();
        tray.update_state(&initial, false, false, false);
        let selected_group = initial
            .proxies
            .groups
            .first()
            .map(|group| group.name.clone());

        let mut view = Self {
            page: Page::Proxies,
            filter: NodeDelayFilter::All,
            selected_group,
            snapshot: initial,
            status: "正在初始化界面状态，检查运行环境…".to_owned(),
            status_level: NotificationLevel::Info,
            subscription_error: None,
            settings_error: None,
            action_error: None,
            profile_errors: HashMap::new(),
            settings_dirty: false,
            settings_edit_seq: 0,
            activate_on_add: true,
            confirm_delete: None,
            shutdown_in_progress: false,
            exit_failed: false,
            log_filter: None,
            testing_all: false,
            delay_probe_progress: None,
            delay_probe_seq: 0,
            pending_mode: None,
            pending_core_action: None,
            self_weak,
            conn_search_input,
            conn_query: String::new(),
            conn_network_filter: ConnectionNetworkFilter::All,
            conn_sort: ConnectionSort::Download,
            conn_sort_asc: false,
            selected_connection_id: None,
            confirm_close_target: None,
            closing_connection_ids: BTreeSet::new(),
            close_all_busy: false,
            conn_table_scroll: UniformListScrollHandle::new(),
            conn_h_scroll: ScrollHandle::new(),
            conn_rows_cache: Arc::new(initial_conn_rows),
            conn_filtered_cache: Arc::new(Vec::new()),
            rule_search_input,
            rule_query: String::new(),
            rule_sort: RuleSort::Position,
            rule_sort_asc: true,
            rule_table_scroll: UniformListScrollHandle::new(),
            rule_rows_cache: Arc::new(initial_rule_rows),
            rule_filtered_cache: Arc::new(Vec::new()),
            traffic_paused: false,
            traffic_display: initial_traffic,
            traffic_stats_cache: initial_traffic_stats,
            traffic_samples_cache: initial_traffic_samples,
            traffic_focus: cx.focus_handle(),
            memory_display: initial_memory,
            log_level_filter: LogLevelFilter::All,
            log_search_input,
            log_query: String::new(),
            log_paused: false,
            log_follow: true,
            logs_view_mode: LogsViewMode::Core,
            log_table_scroll: UniformListScrollHandle::new(),
            log_display: initial_logs,
            log_entries_cache: initial_log_entries,
            log_filtered_cache: Arc::new(initial_log_filtered),
            links_input,
            links_name_input,
            links_preview: None,
            links_error: None,
            links_import_summary: None,
            activate_links: true,
            deep_link_name_input,
            deep_link_activate: true,
            deep_link_busy: false,
            deep_link_error: None,
            custom_core_input,
            custom_core_error: None,
            resource_status,
            resource_status_seq: 0,
            auto_launch_read_seq: 0,
            app_home_dir,
            window_visible: initial_window_visible,
            visibility_poll_paused: false,
            visibility_poll_wake,
            selection_state: NodeSelectionState::default(),
            local_busy: BTreeSet::new(),
            node_visible_indices: Arc::new(Vec::new()),
            node_cache_proxies: None,
            node_cache_group: None,
            node_cache_filter: NodeDelayFilter::All,
            node_cache_query: String::new(),
            theme_preset_path,
            ui_logs: VecDeque::with_capacity(MAX_UI_LOGS),
            last_notification_seq: initial_notification_seq,
            last_seen_core_state: initial_core_state,
            actor,
            tray,
            tun_action_error: None,
            tun_confirm_enable: false,
            service_guide_open: false,
            elevation_confirm: None,
            elevation_exe_path: std::env::current_exe().ok(),
            elevation_preview: None,
            elevation_state: ElevationUiState::Idle,
            disconnect_tracker: tun::DisconnectIncidentTracker::default(),
            service_status_query_seq: 0,
            elevation_launch_query_floor: 0,
            post_exit_refresh: tun::PostExitRefreshScheduler::default(),
            elevation_launcher: Arc::new(tun::WindowsElevationLauncher),
            tun_stack_pending: None,
            tun_confirm_btn_focus: cx.focus_handle(),
            elevation_confirm_btn_focus: cx.focus_handle(),
            service_guide_install_focus: cx.focus_handle(),
            window_handle,
            url_input,
            name_input,
            search_input,
            mixed_port_input,
            controller_port_input,
            test_url_input,
            bypass_input,
            nav_focus: cx.focus_handle(),
            sidebar_collapsed: false,
            theme_preset: theme::current_preset(),
            theme_menu_open: false,
            ui_events,
            close_to_tray_flag,
            exit_done_flag,
            _subscriptions: subscriptions,
            started_at,
            first_render_logged: false,
            #[cfg(feature = "frame-probe")]
            frame_probe: if std::env::var("GPUI_PROXY_FRAME_PROBE").ok().as_deref() == Some("1") {
                Some(Vec::with_capacity(8192))
            } else {
                None
            },
        };
        view.rebuild_connection_cache();
        view.rebuild_rule_cache();
        view.refresh_node_filter_cache_if_needed(cx);
        view.refresh_resource_status_async(cx);
        view.push_log("INFO", "界面已启动，正在加载初始状态".to_owned());
        view.local_busy.insert(BusyOp::RecoverStartup);

        let mut traffic_rx = view.actor.subscribe_traffic();
        cx.spawn(async move |this, cx| {
            while traffic_rx.changed().await.is_ok() {
                let traffic = traffic_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.on_traffic_snapshot(traffic, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let mut memory_rx = view.actor.subscribe_memory();
        cx.spawn(async move |this, cx| {
            while memory_rx.changed().await.is_ok() {
                let memory = memory_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.on_memory_snapshot(memory, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let mut logs_rx = view.actor.subscribe_logs();
        cx.spawn(async move |this, cx| {
            while logs_rx.changed().await.is_ok() {
                let needs_clone = this
                    .update(cx, |this, _| {
                        should_clone_log_snapshot(
                            this.log_paused,
                            this.window_visible,
                            this.page,
                            this.logs_view_mode,
                        )
                    })
                    .unwrap_or(false);
                if !needs_clone {
                    continue;
                }
                let snapshot = logs_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.on_log_snapshot_batch(snapshot, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let initial_visibility_actor = view.actor.clone();
        cx.spawn(async move |_this, _cx| {
            let _ = initial_visibility_actor
                .set_window_visible(initial_window_visible)
                .await;
        })
        .detach();

        cx.spawn(async move |this, cx| {
            loop {
                let paused = this
                    .update(cx, |this, _| this.visibility_poll_paused)
                    .unwrap_or(true);
                if paused {
                    if visibility_poll_rx.recv().await.is_err() {
                        break;
                    }
                    continue;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                let step = this.update(cx, |this, cx| {
                    if this.visibility_poll_paused {
                        return None;
                    }
                    let shown = this
                        .window_handle
                        .update(cx, |_, window, _| crate::platform_window::is_presentable(window))
                        .unwrap_or(true);
                    if shown != this.window_visible {
                        this.note_window_visibility_changed(shown, cx);
                    }
                    #[cfg(feature = "frame-probe")]
                    let write_job = {
                        let mut write_job = None;
                        if let Some(probe) = this.frame_probe.as_mut() {
                        let now = Instant::now();
                        let recent: Vec<Instant> = probe
                            .iter()
                            .filter(|t| now.duration_since(**t).as_millis() < 3000)
                            .copied()
                            .collect();
                        if recent.len() > 10 {
                            let mut intervals: Vec<f64> = recent
                                .windows(2)
                                .map(|w| w[1].duration_since(w[0]).as_secs_f64())
                                .filter(|d| *d > 0.0 && *d < 1.0)
                                .collect();
                            intervals.sort_by(|a, b| a.total_cmp(b));
                            if !intervals.is_empty() {
                                let median = intervals[intervals.len() / 2];
                                let p95 = intervals[(intervals.len() * 95 / 100).min(intervals.len() - 1)];
                                let fps = 1.0 / median;
                                let p95_ms = p95 * 1000.0;
                                let json = format!(
                                    "{{\"frames_3s\":{},\"median_fps\":{:.1},\"median_ms\":{:.2},\"p95_ms\":{:.2}}}",
                                    intervals.len(), fps, median * 1000.0, p95_ms
                                );
                                write_job = Some((this.app_home_dir.join("ui-frame-stats.json"), json));
                            }
                        }
                        if probe.len() > 2000 {
                            let tail = probe.split_off(probe.len() - 500);
                            *probe = tail;
                        }
                        }
                        write_job
                    };
                    #[cfg(not(feature = "frame-probe"))]
                    let write_job: Option<(std::path::PathBuf, String)> = None;
                    write_job
                });
                match step {
                    Ok(Some((path, json))) => {
                        let bg = cx.background_executor();
                        let _ = bg.spawn(async move { std::fs::write(path, json) }).await;
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        })
        .detach();

        cx.spawn(async move |this, cx| {
            loop {
                if snap_rx.changed().await.is_err() {
                    break;
                }
                let snapshot = snap_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.apply_snapshot(snapshot, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let startup_actor = view.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = startup_actor.recover_startup().await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::RecoverStartup);
                match result {
                    Ok(report) => {
                        if let CoreRecoveryStatus::Failed(err) = &report.core {
                            let message = format!(
                                "内核自动启动或恢复失败：{}。请检查配置后手动重启内核",
                                err.message
                            );
                            this.action_error = Some(message.clone());
                            this.apply_status(message, NotificationLevel::Error, cx);
                        } else if !report.is_clean() || report.unclean_exit_detected {
                            this.apply_status(
                                "启动恢复已执行：存在需要留意的上次会话或外部系统代理状态"
                                    .to_owned(),
                                NotificationLevel::Warning,
                                cx,
                            );
                        } else if report.core_running {
                            this.apply_status(
                                "启动恢复完成，Mihomo 内核已启动".to_owned(),
                                NotificationLevel::Success,
                                cx,
                            );
                        } else {
                            this.apply_status(
                                "启动恢复检查完成，运行环境就绪".to_owned(),
                                NotificationLevel::Success,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        this.action_error = Some(format!("启动恢复失败：{}", err.message));
                        this.apply_status(
                            format!("启动恢复失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();

        view
    }

    pub fn initial_focus_handle(&self, _cx: &App) -> Option<FocusHandle> {
        Some(self.nav_focus.clone())
    }

    pub fn set_status(&mut self, status: String, cx: &mut Context<Self>) {
        self.apply_status(status, NotificationLevel::Info, cx);
    }

    fn cx_notify_search(&mut self, cx: &mut Context<Self>) {
        cx.notify();
    }

    pub(crate) fn apply_status(
        &mut self,
        message: String,
        level: NotificationLevel,
        cx: &mut Context<Self>,
    ) {
        let message = sanitize_user_message(message);
        self.push_log(log_level_tag(level), message.clone());
        self.status = message;
        self.status_level = level;
        cx.notify();
    }

    pub(crate) fn push_log(&mut self, level: &'static str, message: String) {
        if self.ui_logs.len() >= MAX_UI_LOGS {
            self.ui_logs.pop_front();
        }
        self.ui_logs.push_back(LogEntry {
            stamp: utc_hms_now(),
            level,
            message,
        });
    }

    fn push_toast(&self, level: NotificationLevel, message: String, cx: &mut App) {
        let handle = self.window_handle;
        let _ = handle.update(cx, move |_, window, app| {
            let note = match level {
                NotificationLevel::Info => Notification::info(message.clone()),
                NotificationLevel::Success => Notification::success(message.clone()),
                NotificationLevel::Warning => Notification::warning(message.clone()),
                NotificationLevel::Error => Notification::error(message.clone()),
            }
            .autohide(true)
            .closable(true);
            window.push_notification(note, app);
        });
    }

    pub(crate) fn apply_snapshot(&mut self, snapshot: AppSnapshot, cx: &mut Context<Self>) {
        if snapshot.core.state != self.last_seen_core_state {
            self.last_seen_core_state = snapshot.core.state;
            let detail = match &snapshot.core.last_error {
                Some(err) if snapshot.core.state == CoreLifecycleState::Crashed => {
                    format!(
                        "内核状态变为 {}：{err}",
                        core_state_label(snapshot.core.state)
                    )
                }
                _ => format!("内核状态变为 {}", core_state_label(snapshot.core.state)),
            };
            let level = if snapshot.core.state == CoreLifecycleState::Crashed {
                "WARN"
            } else {
                "INFO"
            };
            self.push_log(level, detail);
        }

        self.selection_state.prune(&snapshot.proxies);

        let group_still_exists = self
            .selected_group
            .as_deref()
            .is_some_and(|name| snapshot.proxies.find_group(name).is_some());
        if !group_still_exists {
            self.selected_group = snapshot
                .proxies
                .groups
                .first()
                .map(|group| group.name.clone());
        }

        if !self.settings_dirty {
            self.sync_settings_inputs_from(&snapshot.settings, cx);
        }
        self.close_to_tray_flag
            .store(snapshot.settings.close_to_tray, Ordering::SeqCst);

        if let Some(note) = &snapshot.last_notification
            && let Some((seq, level, message)) =
                resolve_notification_message(note, self.last_notification_seq)
        {
            self.last_notification_seq = seq;
            self.status = message.clone();
            self.status_level = level;
            self.push_log(log_level_tag(level), message.clone());
            self.push_toast(level, message, cx);
        }

        self.tray.update_state(
            &snapshot,
            self.local_busy.contains(&BusyOp::Core),
            self.local_busy.contains(&BusyOp::Sysproxy),
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
        let mut selected_conn = self.selected_connection_id.clone();
        if reconcile_connection_selection(&mut selected_conn, &snapshot.connections.connections) {
            self.selected_connection_id = selected_conn;
        }
        if matches!(
            self.confirm_close_target.as_ref(),
            Some(PendingClose::Connection(id))
                if !snapshot.connections.connections.iter().any(|c| &c.id == id)
        ) {
            self.confirm_close_target = None;
        }
        let conns_changed = snapshot.connections != self.snapshot.connections;
        let rules_changed = snapshot.rules != self.snapshot.rules;
        if conns_changed {
            self.conn_rows_cache = Arc::new(snapshot.connections.connections.clone());
        }
        if rules_changed {
            self.rule_rows_cache = Arc::new(snapshot.rules.rules.clone());
        }
        let old_custom_core = self.snapshot.settings.custom_core_path.clone();
        let prompt_opened = snapshot.deep_link.pending_import.is_some()
            && self.snapshot.deep_link.pending_import.is_none();
        if prompt_opened {
            let name_input = self.deep_link_name_input.clone();
            let _ = self.window_handle.update(cx, move |_, window, app| {
                name_input.update(app, |state, cx| state.focus(window, cx));
            });
        }
        self.apply_tun_snapshot_extras(&snapshot);
        self.snapshot = snapshot;
        if conns_changed {
            self.rebuild_connection_cache();
        }
        if rules_changed {
            self.rebuild_rule_cache();
        }
        if self.snapshot.settings.custom_core_path != old_custom_core {
            self.refresh_resource_status_async(cx);
        }
        cx.notify();
    }

    fn sync_settings_inputs_from(&self, settings: &SettingsSnapshot, cx: &mut App) {
        let mixed_port = self.mixed_port_input.clone();
        let controller_port = self.controller_port_input.clone();
        let test_url = self.test_url_input.clone();
        let bypass = self.bypass_input.clone();
        let mixed_value = settings.mixed_port.to_string();
        let controller_value = settings.controller_port.to_string();
        let test_url_value = settings.test_url.clone();
        let bypass_value = settings.system_proxy_bypass.clone();
        let _ = self.window_handle.update(cx, move |_, window, app| {
            sync_input_value(&mixed_port, &mixed_value, window, app);
            sync_input_value(&controller_port, &controller_value, window, app);
            sync_input_value(&test_url, &test_url_value, window, app);
            sync_input_value(&bypass, &bypass_value, window, app);
        });
    }

    fn clear_pending_core(&mut self) {
        self.local_busy.remove(&BusyOp::Core);
        self.pending_core_action.take();
        self.tray.update_state(
            &self.snapshot,
            false,
            self.local_busy.contains(&BusyOp::Sysproxy),
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
    }

    pub(crate) fn submit_subscription(&mut self, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::AddSubscription) {
            return;
        }
        let url = self.url_input.read(cx).value().trim().to_string();
        if let Err(error) = validate_subscription_url(&url) {
            let message = error.to_owned();
            self.subscription_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Error, cx);
            return;
        }
        let name_value = self.name_input.read(cx).value().trim().to_string();
        let name = if name_value.is_empty() {
            None
        } else {
            Some(name_value)
        };
        let activate = self.activate_on_add;
        self.subscription_error = None;
        self.local_busy.insert(BusyOp::AddSubscription);
        self.status = "正在下载、解析并应用订阅配置…".to_owned();
        self.status_level = NotificationLevel::Info;
        self.push_log("INFO", "开始提交添加订阅请求（地址不写入日志）".to_owned());
        cx.notify();

        let actor = self.actor.clone();
        let url_input = self.url_input.clone();
        let name_input = self.name_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor.add_subscription(url, name, activate).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::AddSubscription);
                match result {
                    Ok(added) => {
                        let message = if added.skipped_count > 0 {
                            format!(
                                "已添加订阅「{}」：导入 {} 个节点，跳过 {} 个不兼容项",
                                added.name, added.imported_count, added.skipped_count
                            )
                        } else {
                            format!(
                                "已添加订阅「{}」：导入 {} 个节点",
                                added.name, added.imported_count
                            )
                        };
                        let _ = window_handle.update(cx, |_, window, app| {
                            url_input.update(app, |state, cx| {
                                state.set_value("", window, cx);
                            });
                            name_input.update(app, |state, cx| {
                                state.set_value("", window, cx);
                            });
                        });
                        this.subscription_error = None;
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("添加订阅失败：{}", err.message);
                        this.subscription_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn run_profile_action(
        &mut self,
        profile_id: String,
        kind: ProfileActionKind,
        cx: &mut Context<Self>,
    ) {
        let key = BusyOp::Profile {
            id: profile_id.clone(),
            kind,
        };
        if self.profile_action_busy(&profile_id) {
            return;
        }
        if kind == ProfileActionKind::Delete {
            self.confirm_delete = None;
        }
        self.local_busy.insert(key.clone());
        self.profile_errors.remove(&profile_id);
        let label = match kind {
            ProfileActionKind::Activate => "启用配置",
            ProfileActionKind::Refresh => "更新订阅",
            ProfileActionKind::Delete => "删除配置",
        };
        self.status = format!("正在{label}…");
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = match kind {
                ProfileActionKind::Activate => actor
                    .activate_subscription(&profile_id)
                    .await
                    .map(|r| format!("已启用配置「{}」", r.name)),
                ProfileActionKind::Refresh => {
                    actor.refresh_subscription(&profile_id).await.map(|r| {
                        format!(
                            "订阅「{}」更新完成：导入 {} 个节点",
                            r.name, r.imported_count
                        )
                    })
                }
                ProfileActionKind::Delete => actor
                    .delete_subscription(&profile_id)
                    .await
                    .map(|_| "订阅配置已删除".to_owned()),
            };
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&key);
                match result {
                    Ok(message) => {
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let detail = format!("{label}失败：{}", err.message);
                        this.profile_errors.insert(profile_id, detail.clone());
                        this.apply_status(detail, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    fn profile_action_busy(&self, profile_id: &str) -> bool {
        self.local_busy
            .iter()
            .any(|op| matches!(op, BusyOp::Profile { id, .. } if id == profile_id))
            || self.snapshot.busy.refreshing_profiles.contains(profile_id)
            || self
                .snapshot
                .busy
                .active
                .as_ref()
                .and_then(|active| active.profile_id.as_deref())
                == Some(profile_id)
    }

    fn profile_specific_busy(&self, profile_id: &str, kind: ProfileActionKind) -> bool {
        self.local_busy.iter().any(
            |op| matches!(op, BusyOp::Profile { id, kind: k } if id == profile_id && *k == kind),
        ) || (kind == ProfileActionKind::Refresh
            && self.snapshot.busy.refreshing_profiles.contains(profile_id))
    }

    pub(crate) fn run_core_action(&mut self, action: CoreAction, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::Core)
            || self.local_busy.contains(&BusyOp::RecoverStartup)
            || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        if self.snapshot.host_switch.is_some() || self.snapshot.tun.switching {
            self.apply_status(
                "TUN 宿主切换尚未完成，已暂时锁定普通内核启停；请等待切换结束或点击「重试切换 / 对账」"
                    .to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        self.local_busy.insert(BusyOp::Core);
        self.pending_core_action = Some(action);
        self.action_error = None;
        let loading = match action {
            CoreAction::Start => "正在启动 Mihomo 内核…",
            CoreAction::Stop => "正在停止 Mihomo 内核…",
            CoreAction::Restart => "正在重启 Mihomo 内核…",
            CoreAction::Recover => "正在恢复 Mihomo 内核…",
        };
        self.status = loading.to_owned();
        self.status_level = NotificationLevel::Info;
        self.tray.update_state(
            &self.snapshot,
            true,
            self.local_busy.contains(&BusyOp::Sysproxy),
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = match action {
                CoreAction::Start => actor.start_core().await,
                CoreAction::Stop => actor.stop_core().await,
                CoreAction::Restart => actor.restart_core().await,
                CoreAction::Recover => actor.recover_core().await,
            };
            let _ = this.update(cx, |this, cx| {
                this.clear_pending_core();
                match result {
                    Ok(status) => {
                        let message =
                            format!("内核操作完成：当前状态 {}", core_state_label(status.state));
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("内核操作失败：{}", err.message);
                        this.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub fn toggle_core(&mut self, cx: &mut Context<Self>) {
        let action = if self.snapshot.core.is_running() {
            CoreAction::Stop
        } else {
            CoreAction::Start
        };
        self.run_core_action(action, cx);
    }

    pub(crate) fn toggle_system_proxy_from_tray(&mut self, cx: &mut Context<Self>) {
        let enabled = !self.snapshot.system_proxy.enabled;
        self.set_system_proxy(enabled, cx);
    }

    pub(crate) fn set_system_proxy(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::Sysproxy) || self.snapshot.phase != ActorPhase::Ready {
            return;
        }
        if enabled && tun::sysproxy_blocked_by_tun(&self.snapshot) {
            let message = if let Some(hint) = tun::system_proxy_mutex_hint(&self.snapshot) {
                format!("系统代理开启未执行：{hint}")
            } else {
                "系统代理开启未执行：TUN 或宿主切换状态互斥".to_owned()
            };
            self.tun_action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        self.local_busy.insert(BusyOp::Sysproxy);
        self.status = if enabled {
            "正在开启系统代理…"
        } else {
            "正在关闭并恢复系统代理…"
        }
        .to_owned();
        self.status_level = NotificationLevel::Info;
        self.tray.update_state(
            &self.snapshot,
            self.local_busy.contains(&BusyOp::Core),
            true,
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_system_proxy(enabled).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::Sysproxy);
                this.tray.update_state(
                    &this.snapshot,
                    this.local_busy.contains(&BusyOp::Core),
                    false,
                    this.local_busy.contains(&BusyOp::TunSwitch),
                );
                match result {
                    Ok(()) => {
                        let message = if enabled {
                            "系统代理已开启".to_owned()
                        } else {
                            "系统代理已关闭并恢复原设置".to_owned()
                        };
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("系统代理操作失败：{}", err.message);
                        this.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn set_proxy_mode(&mut self, mode: ProxyMode, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::Mode) || mode == self.snapshot.settings.mode {
            return;
        }
        self.local_busy.insert(BusyOp::Mode);
        self.pending_mode = Some(mode);
        self.status = format!("正在切换为{}模式…", mode_label(mode));
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_mode(mode).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::Mode);
                this.pending_mode = None;
                match result {
                    Ok(()) => this.apply_status(
                        format!("已切换为{}模式", mode_label(mode)),
                        NotificationLevel::Success,
                        cx,
                    ),
                    Err(err) => {
                        let message = format!("模式切换失败：{}", err.message);
                        this.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn select_proxy_node(&mut self, group: &str, node: &str, cx: &mut Context<Self>) {
        let submission = self
            .actor
            .submit_select_node(group.to_string(), node.to_string());
        let seq = submission.selection_seq.unwrap_or(0);
        self.selection_state.begin(
            group,
            seq,
            node,
            self.snapshot.proxies.core_generation.clone(),
        );
        self.status = format!("正在切换 {group} 到 {node}…");
        self.status_level = NotificationLevel::Info;
        self.action_error = self.selection_state.action_error.clone();
        cx.notify();

        let group = group.to_string();
        let node = node.to_string();
        cx.spawn(async move |this, cx| {
            let completion = submission.await;
            let _ = this.update(cx, |this, cx| {
                let current_generation = this.snapshot.proxies.core_generation.clone();
                if let Some(notice) = this.selection_state.complete(
                    &group,
                    seq,
                    &current_generation,
                    &node,
                    completion.result,
                ) {
                    this.action_error = notice.action_error;
                    this.apply_status(notice.status, notice.level, cx);
                }
            });
        })
        .detach();
    }

    fn group_delay_busy(&self, group: &str) -> bool {
        self.local_busy
            .iter()
            .any(|op| matches!(op, BusyOp::GroupDelay(g) if g == group))
            || self.snapshot.busy.testing_groups.contains(group)
    }

    fn schedule_delay_probe_clear(&mut self, seq: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(6)).await;
            let _ = this.update(cx, |this, cx| {
                if this.delay_probe_seq == seq
                    && matches!(
                        this.delay_probe_progress,
                        Some(DelayProbeProgress::Finished { .. })
                    )
                {
                    this.delay_probe_progress = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn test_group_delay(&mut self, group: String, cx: &mut Context<Self>) {
        if self.group_delay_busy(&group) || self.testing_all {
            return;
        }
        if !self.snapshot.core.is_running() {
            let message = "内核未运行，请先启动内核再测试节点延迟".to_owned();
            self.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let total_nodes = self
            .snapshot
            .proxies
            .find_group(&group)
            .map_or(0, |g| g.nodes.len());
        self.local_busy.insert(BusyOp::GroupDelay(group.clone()));
        self.delay_probe_seq = self.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.delay_probe_seq;
        self.delay_probe_progress = Some(DelayProbeProgress::SingleGroup {
            group: group.clone(),
            total_nodes,
        });
        self.status = format!("正在测试策略组「{group}」的节点延迟…");
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.test_group_delay(&group, None, None).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::GroupDelay(group.clone()));
                match result {
                    Ok(delay) => {
                        let available = delay.delays.len();
                        let message = format!(
                            "策略组「{group}」测速完成：{available} / {total_nodes} 个节点返回延迟"
                        );
                        if this.delay_probe_seq == probe_seq {
                            this.delay_probe_progress = Some(DelayProbeProgress::Finished {
                                summary: format!("{group}：{available} / {total_nodes} 可用"),
                                success: true,
                            });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("策略组「{group}」测速失败：{}", err.message);
                        if this.delay_probe_seq == probe_seq {
                            this.delay_probe_progress = Some(DelayProbeProgress::Finished {
                                summary: format!("{group} 测速失败"),
                                success: false,
                            });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn test_all_delays(&mut self, cx: &mut Context<Self>) {
        if self.testing_all {
            return;
        }
        if !self.snapshot.core.is_running() || self.snapshot.proxies.groups.is_empty() {
            let message = "内核未运行或暂无策略组，无法批量测速".to_owned();
            self.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let groups: Vec<String> = self
            .snapshot
            .proxies
            .groups
            .iter()
            .map(|group| group.name.clone())
            .collect();
        let total = groups.len();
        self.testing_all = true;
        self.delay_probe_seq = self.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.delay_probe_seq;
        self.delay_probe_progress = Some(DelayProbeProgress::Batch {
            current_group: groups.first().cloned().unwrap_or_default(),
            finished: 0,
            total,
        });
        self.status = format!("正在依次测试 {total} 个策略组延迟…");
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let mut succeeded = 0usize;
            let mut failed = 0usize;
            for (index, group) in groups.iter().enumerate() {
                if index > 0 {
                    let finished = succeeded + failed;
                    let current_group = group.clone();
                    let _ = this.update(cx, |this, cx| {
                        if this.delay_probe_seq == probe_seq {
                            this.delay_probe_progress = Some(DelayProbeProgress::Batch {
                                current_group,
                                finished,
                                total,
                            });
                            cx.notify();
                        }
                    });
                }
                match actor.test_group_delay(group, None, None).await {
                    Ok(_) => succeeded += 1,
                    Err(_) => failed += 1,
                }
                let finished = succeeded + failed;
                let next_group = groups
                    .get(index + 1)
                    .cloned()
                    .unwrap_or_else(|| group.clone());
                let _ = this.update(cx, |this, cx| {
                    if this.delay_probe_seq == probe_seq {
                        this.delay_probe_progress = Some(DelayProbeProgress::Batch {
                            current_group: next_group,
                            finished,
                            total,
                        });
                    }
                    this.status = format!("正在批量测速：{finished} / {total} 组已完成");
                    cx.notify();
                });
            }
            let _ = this.update(cx, |this, cx| {
                this.testing_all = false;
                let level = if failed == 0 {
                    NotificationLevel::Success
                } else {
                    NotificationLevel::Warning
                };
                if this.delay_probe_seq == probe_seq {
                    let summary = if failed == 0 {
                        format!("批量测速完成：{succeeded} / {total} 组成功")
                    } else {
                        format!("批量测速完成：{succeeded} 成功，{failed} 失败")
                    };
                    this.delay_probe_progress = Some(DelayProbeProgress::Finished {
                        summary,
                        success: failed == 0,
                    });
                    this.schedule_delay_probe_clear(probe_seq, cx);
                }
                this.apply_status(
                    format!("批量测速完成：{succeeded} 组成功，{failed} 组失败"),
                    level,
                    cx,
                );
            });
        })
        .detach();
    }

    pub(crate) fn update_settings_patch(
        &mut self,
        patch: SettingsPatch,
        origin: SettingsPatchOrigin,
        cx: &mut Context<Self>,
    ) {
        if self.settings_busy() {
            return;
        }
        self.local_busy.insert(BusyOp::Settings);
        let submitted_seq = match origin {
            SettingsPatchOrigin::Form => Some(self.settings_edit_seq),
            SettingsPatchOrigin::Preference => None,
        };
        match origin {
            SettingsPatchOrigin::Form => self.settings_error = None,
            SettingsPatchOrigin::Preference => self.action_error = None,
        }
        self.status = "正在校验并保存设置…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.update_settings(patch).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::Settings);
                match result {
                    Ok(settings) => {
                        let resolution = resolve_settings_save(
                            origin,
                            submitted_seq,
                            this.settings_edit_seq,
                            this.settings_dirty,
                        );
                        this.settings_dirty = resolution.next_dirty;
                        if resolution.sync_inputs {
                            this.settings_error = None;
                            this.sync_settings_inputs_from(&settings, cx);
                        }
                        this.apply_status(resolution.status.to_owned(), resolution.level, cx);
                    }
                    Err(err) => {
                        let message = format!("保存设置失败：{}", err.message);
                        match origin {
                            SettingsPatchOrigin::Form => {
                                this.settings_error = Some(message.clone())
                            }
                            SettingsPatchOrigin::Preference => {
                                this.action_error = Some(message.clone())
                            }
                        }
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    fn settings_busy(&self) -> bool {
        self.local_busy.contains(&BusyOp::Settings)
            || self.snapshot.busy.active.as_ref().is_some_and(|active| {
                matches!(
                    active.kind,
                    gpui_proxy_app_service::CommandKind::UpdateSettings
                )
            })
    }

    pub(crate) fn submit_settings_form(&mut self, cx: &mut Context<Self>) {
        if self.settings_busy() {
            return;
        }
        let mixed_raw = self.mixed_port_input.read(cx).value().to_string();
        let controller_raw = self.controller_port_input.read(cx).value().to_string();
        let test_url = self.test_url_input.read(cx).value().trim().to_string();
        let bypass = self.bypass_input.read(cx).value().trim().to_string();

        let mixed_port = match validate_port(&mixed_raw) {
            Ok(port) => port,
            Err(err) => {
                self.settings_form_error(format!("混合代理端口：{err}"), cx);
                return;
            }
        };
        let controller_port = match validate_port(&controller_raw) {
            Ok(port) => port,
            Err(err) => {
                self.settings_form_error(format!("控制器端口：{err}"), cx);
                return;
            }
        };
        if mixed_port == controller_port {
            self.settings_form_error("混合代理端口与外部控制器端口不能相同".to_owned(), cx);
            return;
        }
        if test_url.is_empty() || validate_http_url(&test_url).is_err() {
            self.settings_form_error(
                "延迟测试 URL 必须是有效的 http:// 或 https:// 地址".to_owned(),
                cx,
            );
            return;
        }
        if bypass.is_empty() {
            self.settings_form_error("系统代理绕过列表不能为空".to_owned(), cx);
            return;
        }

        self.update_settings_patch(
            SettingsPatch {
                mixed_port: Some(mixed_port),
                controller_port: Some(controller_port),
                test_url: Some(test_url),
                system_proxy_bypass: Some(bypass),
                ..Default::default()
            },
            SettingsPatchOrigin::Form,
            cx,
        );
    }

    fn settings_form_error(&mut self, message: String, cx: &mut Context<Self>) {
        self.settings_error = Some(message.clone());
        self.apply_status(message, NotificationLevel::Error, cx);
    }

    pub(crate) fn handle_window_close_request(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.exit_done_flag.load(Ordering::SeqCst) {
            return true;
        }
        if self.close_to_tray_flag.load(Ordering::SeqCst) {
            crate::platform_window::hide_to_tray(window);
            self.note_window_hidden_to_tray(cx);
            return false;
        }
        self.request_exit(false, cx);
        false
    }

    pub(crate) fn request_exit(&mut self, force: bool, cx: &mut Context<Self>) {
        if self.shutdown_in_progress {
            return;
        }
        self.shutdown_in_progress = true;
        self.exit_failed = false;
        self.status = if force {
            "正在强制退出并执行可完成的清理…".to_owned()
        } else {
            "正在安全退出：停止内核并恢复系统代理…".to_owned()
        };
        self.status_level = NotificationLevel::Info;
        self.push_log("INFO", self.status.clone());
        cx.notify();

        let actor = self.actor.clone();
        let exit_done = self.exit_done_flag.clone();
        cx.spawn(async move |this, cx| {
            let result = if force {
                actor.force_shutdown().await
            } else {
                actor.shutdown().await
            };
            let decision = resolve_exit_report(force, result);
            let mut should_quit = false;
            let _ = this.update(cx, |this, cx| match decision {
                ExitResolution::Quit { clean_exit } => {
                    should_quit = true;
                    this.shutdown_in_progress = false;
                    this.exit_failed = false;
                    exit_done.store(true, Ordering::SeqCst);
                    if clean_exit {
                        this.push_log("INFO", "优雅退出清理完成，正在关闭窗口".to_owned());
                    } else {
                        this.push_log(
                            "WARN",
                            "强制退出终止：部分清理未完成，异常标记已保留供下次启动恢复".to_owned(),
                        );
                    }
                }
                ExitResolution::KeepOpen { status } => {
                    this.shutdown_in_progress = false;
                    this.exit_failed = true;
                    let _ = this.window_handle.update(cx, |_, window, _| {
                        crate::platform_window::show_and_activate(window);
                    });
                    this.note_window_visibility_changed(true, cx);
                    this.apply_status(status, NotificationLevel::Error, cx);
                }
            });
            if should_quit {
                cx.update(|app| app.quit());
            }
        })
        .detach();
    }

    pub(crate) fn refresh_resource_status_async(&mut self, cx: &mut Context<Self>) {
        self.resource_status_seq = self.resource_status_seq.wrapping_add(1);
        let seq = self.resource_status_seq;
        let actor = self.actor.clone();
        self.local_busy.insert(BusyOp::ResourceCheck);
        self.resource_status.source_label = "正在后台检查…".to_owned();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = actor.inspect_core_resources().await;
            let _ = this.update(cx, |this, cx| {
                if this.resource_status_seq != seq {
                    return;
                }
                this.local_busy.remove(&BusyOp::ResourceCheck);
                if let Ok(status) = result {
                    this.resource_status = crate::p2::CoreResourceStatus {
                        resolved_core: status.resolved_core,
                        core_exists: status.core_exists,
                        source_label: status.source_label,
                        core_bytes: status.core_bytes,
                        geodata: status
                            .geodata
                            .into_iter()
                            .map(|geo| GeoResourceState {
                                name: geo.name,
                                present: geo.present,
                                bytes: geo.bytes,
                            })
                            .collect(),
                    };
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn refresh_auto_launch_live(&mut self, cx: &mut Context<Self>) {
        self.auto_launch_read_seq = self.auto_launch_read_seq.wrapping_add(1);
        let seq = self.auto_launch_read_seq;
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.refresh_auto_launch_status().await;
            let _ = this.update(cx, |this, cx| {
                if this.auto_launch_read_seq == seq && result.is_ok() {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn navigate(&mut self, page: Page, cx: &mut Context<Self>) {
        let previous = self.page;
        self.page = page;
        self.status = format!("已打开{}页面", page.title());
        self.status_level = NotificationLevel::Info;
        if previous != page {
            self.handle_page_transition(previous, page, cx);
        }
        if page == Page::Settings {
            self.refresh_auto_launch_live(cx);
        }
        cx.notify();
    }

    fn selected_group_name(&self) -> Option<&str> {
        self.selected_group.as_deref().or_else(|| {
            self.snapshot
                .proxies
                .groups
                .first()
                .map(|group| group.name.as_str())
        })
    }

    fn selected_group_snapshot(&self) -> Option<&ProxyGroupSnapshot> {
        self.selected_group_name()
            .and_then(|name| self.snapshot.proxies.find_group(name))
    }

    fn display_selected_node<'a>(&'a self, group: &'a ProxyGroupSnapshot) -> Option<&'a str> {
        self.selection_state
            .display_selected(group, &self.snapshot.proxies.core_generation)
    }

    pub(crate) fn on_theme_reloaded(&mut self, cx: &mut Context<Self>) {
        self.theme_preset = theme::current_preset();
        cx.notify();
    }

    fn select_theme_preset(&mut self, preset: theme::ThemePreset, cx: &mut Context<Self>) {
        self.theme_preset = preset;
        self.theme_menu_open = false;
        theme::apply_preset(preset, cx);
        let preset_path = self.theme_preset_path.clone();
        cx.spawn(async move |_this, cx| {
            let bg = cx.background_executor();
            let result = bg
                .spawn(async move { theme::save_preset(&preset_path, preset) })
                .await;
            if let Err(err) = result {
                tracing::warn!(error = %err, "failed to persist theme preset");
            }
        })
        .detach();
        self.apply_status(
            format!("已切换主题：{}", preset.label()),
            NotificationLevel::Info,
            cx,
        );
    }

    fn title_bar_icon_button(
        id: &'static str,
        icon: IconName,
        tooltip: impl Into<SharedString>,
        a11y_label: impl Into<SharedString>,
        active: bool,
        cx: &Context<Self>,
    ) -> Button {
        Button::new(id)
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(if active {
                        rgb(theme::colors().nav_active).into()
                    } else {
                        rgba(theme::colors().transparent).into()
                    })
                    .foreground(
                        rgb(if active {
                            theme::colors().cyan
                        } else {
                            theme::colors().muted_text
                        })
                        .into(),
                    )
                    .hover(rgb(theme::colors().hover).into())
                    .active(rgb(theme::colors().nav_active).into()),
            )
            .xsmall()
            .w(px(30.))
            .h(px(24.))
            .rounded_md()
            .icon(Icon::new(icon).size_3p5())
            .tooltip(tooltip.into())
            .accessibility_label(a11y_label.into())
    }

    fn render_title_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        let weak = self.self_weak.clone();
        let sidebar_icon = if self.sidebar_collapsed {
            IconName::PanelLeftOpen
        } else {
            IconName::PanelLeftClose
        };
        let sidebar_tooltip = if self.sidebar_collapsed {
            "展开侧边栏"
        } else {
            "折叠侧边栏"
        };
        TitleBar::new()
            .bg(rgb(theme::colors().sidebar_bg))
            .border_color(rgb(theme::colors().border))
            .text_color(rgb(theme::colors().text))
            .on_close_window(move |_, window, app| {
                let should_close = weak
                    .update(app, |view, cx| view.handle_window_close_request(window, cx))
                    .unwrap_or(false);
                if should_close {
                    app.quit();
                }
            })
            .child(
                h_flex()
                    .pl_2()
                    .items_center()
                    .gap_2()
                    .child(img(app_logo()).size_4().rounded_md())
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child("GProxy"),
                    ),
            )
            .child(
                h_flex()
                    .id("titlebar-actions")
                    .h_full()
                    .items_center()
                    .gap_1()
                    .occlude()
                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                        window.prevent_default();
                        cx.stop_propagation();
                    })
                    .child(
                        Self::title_bar_icon_button(
                            "titlebar-github",
                            IconName::Github,
                            "打开 GitHub 项目主页",
                            "打开 GitHub 项目主页",
                            false,
                            cx,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.theme_menu_open = false;
                            cx.open_url(GITHUB_REPO_URL);
                            cx.notify();
                        })),
                    )
                    .child(
                        Self::title_bar_icon_button(
                            "titlebar-theme",
                            IconName::Palette,
                            format!("切换主题（当前：{}）", self.theme_preset.label()),
                            "切换外观主题",
                            self.theme_menu_open,
                            cx,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.theme_menu_open = !this.theme_menu_open;
                            cx.notify();
                        })),
                    )
                    .child(
                        Self::title_bar_icon_button(
                            "titlebar-sidebar-toggle",
                            sidebar_icon,
                            sidebar_tooltip,
                            sidebar_tooltip,
                            self.sidebar_collapsed,
                            cx,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sidebar_collapsed = !this.sidebar_collapsed;
                            cx.notify();
                        })),
                    )
                    .child(
                        div()
                            .ml_1p5()
                            .mr_1()
                            .h(px(14.))
                            .w(px(1.))
                            .bg(rgb(theme::colors().border_strong)),
                    ),
            )
            .into_any_element()
    }

    fn render_theme_popover(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("theme-popover-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.theme_menu_open = false;
                    cx.notify();
                }),
            )
            .child(
                v_flex()
                    .id("theme-popover-panel")
                    .absolute()
                    .top(px(40.))
                    .right(px(114.))
                    .w(px(220.))
                    .gap_1()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().border_strong))
                    .bg(rgb(theme::colors().surface_elevated))
                    .p_2()
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .px_2()
                            .py_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("外观主题"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().dim_text))
                                    .child(self.theme_preset.label()),
                            ),
                    )
                    .children(theme::ThemePreset::ALL.into_iter().map(|preset| {
                        let active = self.theme_preset == preset;
                        let (swatch_bg, swatch_accent) = preset.swatch();
                        Button::new(("theme-preset", preset as usize))
                            .custom(
                                ButtonCustomVariant::new(cx)
                                    .color(if active {
                                        rgb(theme::colors().nav_active).into()
                                    } else {
                                        rgba(theme::colors().transparent).into()
                                    })
                                    .foreground(rgb(theme::colors().text).into())
                                    .hover(rgb(theme::colors().hover).into())
                                    .active(rgb(theme::colors().nav_active).into()),
                            )
                            .w_full()
                            .h(px(36.))
                            .px_2()
                            .rounded_lg()
                            .border_1()
                            .border_color(if active {
                                rgba(theme::colors().cyan_border)
                            } else {
                                rgba(theme::colors().transparent)
                            })
                            .accessibility_label(format!("切换到{}主题", preset.label()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.select_theme_preset(preset, cx);
                            }))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_2p5()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .size_5()
                                                    .rounded_md()
                                                    .border_1()
                                                    .border_color(
                                                        rgb(theme::colors().border_strong),
                                                    )
                                                    .bg(rgb(swatch_bg))
                                                    .child(
                                                        div()
                                                            .size_2()
                                                            .rounded_full()
                                                            .bg(rgb(swatch_accent)),
                                                    ),
                                            )
                                            .child(
                                                h_flex()
                                                    .items_baseline()
                                                    .gap_1p5()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_medium()
                                                            .text_color(rgb(theme::colors().text))
                                                            .child(preset.label()),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(rgb(
                                                                theme::colors().dim_text
                                                            ))
                                                            .child(preset.subtitle()),
                                                    ),
                                            ),
                                    )
                                    .when(active, |row| {
                                        row.child(
                                            Icon::new(IconName::Check)
                                                .size_3p5()
                                                .text_color(rgb(theme::colors().cyan)),
                                        )
                                    }),
                            )
                            .into_any_element()
                    })),
            )
            .into_any_element()
    }

    fn render_navigation(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self.snapshot.core.is_running();
        let stats = &self.traffic_stats_cache;
        let collapsed = self.sidebar_collapsed;

        let sidebar = v_flex()
            .w(px(if collapsed { 64. } else { 212. }))
            .h_full()
            .flex_shrink_0()
            .justify_between()
            .bg(linear_gradient(
                180.,
                linear_color_stop(rgb(theme::colors().sidebar_bg), 0.),
                linear_color_stop(rgb(theme::colors().sidebar_gradient_end), 1.),
            ))
            .border_r_1()
            .border_color(rgb(theme::colors().border))
            .p_3()
            .gap_3()
            .child(
                v_flex().w_full().gap_1().children(
                    Page::ALL
                        .into_iter()
                        .map(|page| self.navigation_item(page, cx).into_any_element()),
                ),
            );

        if collapsed {
            return sidebar
                .child(
                    div()
                        .flex()
                        .w_full()
                        .items_center()
                        .justify_center()
                        .h(px(40.))
                        .rounded_xl()
                        .border_1()
                        .border_color(rgb(theme::colors().border))
                        .bg(rgb(theme::colors().surface_subtle))
                        .child(
                            Icon::new(IconName::Radio)
                                .size_4()
                                .text_color(rgb(if running {
                                    theme::colors().accent_bright
                                } else {
                                    theme::colors().dim_text
                                })),
                        ),
                )
                .into_any_element();
        }

        sidebar
            .child(
                v_flex()
                    .w_full()
                    .gap_2p5()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .p_3()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(Icon::new(IconName::Radio).size_3p5().text_color(rgb(
                                        if running {
                                            theme::colors().accent_bright
                                        } else {
                                            theme::colors().dim_text
                                        },
                                    )))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(rgb(theme::colors().text))
                                            .child(format!(
                                                "{}模式",
                                                mode_label(self.snapshot.settings.mode)
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().dim_text))
                                    .child(format!("v{}", env!("CARGO_PKG_VERSION"))),
                            ),
                    )
                    .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        Icon::new(IconName::ArrowUp)
                                            .size_3()
                                            .text_color(rgb(theme::colors().accent_bright)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(rgb(theme::colors().accent_text))
                                            .child(format_rate(stats.current_up)),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        Icon::new(IconName::ArrowDown)
                                            .size_3()
                                            .text_color(rgb(theme::colors().cyan)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(rgb(theme::colors().cyan_text))
                                            .child(format_rate(stats.current_down)),
                                    ),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn navigation_item(&self, page: Page, cx: &mut Context<Self>) -> Button {
        let selected = self.page == page;
        let collapsed = self.sidebar_collapsed;
        let mut button = Button::new(("nav", page as usize))
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(if selected {
                        rgb(theme::colors().nav_active).into()
                    } else {
                        rgba(theme::colors().transparent).into()
                    })
                    .foreground(
                        rgb(if selected {
                            theme::colors().text
                        } else {
                            theme::colors().muted_text
                        })
                        .into(),
                    )
                    .hover(
                        rgb(if selected {
                            theme::colors().nav_active
                        } else {
                            theme::colors().nav_hover
                        })
                        .into(),
                    )
                    .active(rgb(theme::colors().nav_active).into()),
            )
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!("打开{}页面", page.title()))
            .rounded_xl()
            .border_1()
            .border_color(if selected {
                rgba(theme::colors().cyan_border)
            } else {
                rgba(theme::colors().transparent)
            })
            .h(px(40.))
            .w_full()
            .on_click(cx.listener(move |this, _, _, cx| this.navigate(page, cx)));

        if collapsed {
            button =
                button
                    .tooltip(page.title())
                    .child(Icon::new(page.icon()).size_4().text_color(rgb(if selected {
                        theme::colors().cyan
                    } else {
                        theme::colors().muted_text
                    })));
        } else {
            button = button.px_2p5().child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2p5()
                    .child(
                        div()
                            .w(px(3.))
                            .h(px(18.))
                            .rounded_full()
                            .bg(if selected {
                                rgb(theme::colors().cyan)
                            } else {
                                rgb(theme::colors().icon_shadow)
                            })
                            .opacity(if selected { 1.0 } else { 0.0 }),
                    )
                    .child(Icon::new(page.icon()).size_4().text_color(rgb(if selected {
                        theme::colors().cyan
                    } else {
                        theme::colors().muted_text
                    })))
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(if selected {
                                theme::colors().text
                            } else {
                                theme::colors().nav_text
                            }))
                            .child(page.title()),
                    ),
            );
        }
        if page == Page::Proxies {
            button.track_focus(&self.nav_focus)
        } else {
            button
        }
    }

    fn render_header(&self, cx: &mut Context<Self>) -> AnyElement {
        let sysproxy_busy = self.local_busy.contains(&BusyOp::Sysproxy)
            || self.snapshot.system_proxy.ownership == SystemProxyOwnership::WriteInProgress;
        let running = self.snapshot.core.is_running();
        h_flex()
            .h(px(58.))
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .px_6()
            .bg(rgba(theme::colors().overlay_banner))
            .border_b_1()
            .border_color(rgb(theme::colors().border))
            .child(
                h_flex()
                    .items_center()
                    .gap_2p5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size_8()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgba(theme::colors().cyan_border_soft))
                            .bg(rgb(theme::colors().cyan_soft))
                            .child(
                                Icon::new(self.page.icon())
                                    .size_4()
                                    .text_color(rgb(theme::colors().cyan)),
                            ),
                    )
                    .child(
                        Label::new(self.page.title())
                            .text_lg()
                            .font_bold()
                            .text_color(rgb(theme::colors().text)),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2p5()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(if running {
                                theme::colors().running_border_alt
                            } else {
                                theme::colors().border
                            }))
                            .bg(rgb(if running {
                                theme::colors().accent_soft
                            } else {
                                theme::colors().surface
                            }))
                            .px_3()
                            .py_1p5()
                            .child(dot(if running {
                                theme::colors().accent_bright
                            } else {
                                theme::colors().sidebar_muted
                            }))
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(if running {
                                        theme::colors().accent_text
                                    } else {
                                        theme::colors().muted_text
                                    }))
                                    .child(format!(
                                        "内核：{}",
                                        core_state_label(self.snapshot.core.state)
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(if self.snapshot.system_proxy.enabled {
                                theme::colors().hero_border
                            } else {
                                theme::colors().border
                            }))
                            .bg(rgb(if self.snapshot.system_proxy.enabled {
                                theme::colors().cyan_soft
                            } else {
                                theme::colors().surface
                            }))
                            .px_3()
                            .py_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(if self.snapshot.system_proxy.enabled {
                                        theme::colors().cyan_text
                                    } else {
                                        theme::colors().text
                                    }))
                                    .child("系统代理"),
                            )
                            .child(
                                Switch::new("system-proxy")
                                    .checked(self.snapshot.system_proxy.enabled)
                                    .small()
                                    .color(rgb(theme::colors().primary))
                                    .disabled(tun::sysproxy_switch_disabled(
                                        &self.snapshot,
                                        sysproxy_busy,
                                    ))
                                    .tooltip(
                                        tun::system_proxy_mutex_hint(&self.snapshot)
                                            .unwrap_or_else(|| "切换系统代理".to_owned()),
                                    )
                                    .accessibility_label(
                                        if tun::sysproxy_switch_disabled(
                                            &self.snapshot,
                                            sysproxy_busy,
                                        ) && tun::sysproxy_blocked_by_tun(&self.snapshot)
                                        {
                                            "系统代理开关已禁用：与 TUN 模式互斥或切换中"
                                        } else {
                                            "切换系统代理"
                                        },
                                    )
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.set_system_proxy(*checked, cx);
                                    })),
                            ),
                    )
                    .child(self.render_header_tun_switch(cx)),
            )
            .into_any_element()
    }

    fn render_content(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let page = match self.page {
            Page::Proxies => self.render_proxies(cx),
            Page::Connections => self.render_connections(window, cx),
            Page::Profiles => self.render_profiles(cx),
            Page::Rules => self.render_rules(cx),
            Page::Logs => self.render_logs(cx),
            Page::Settings => self.render_settings(cx),
        };

        v_flex()
            .id(("main-scroll", self.page as usize))
            .flex_1()
            .min_h_0()
            .w_full()
            .min_w_0()
            .overflow_y_scroll()
            .p_6()
            .gap_5()
            .when(
                self.action_error.is_some() && self.page != Page::Profiles,
                |this| this.child(self.render_action_error(cx)),
            )
            .child(page)
            .child(self.render_status_footer())
            .into_any_element()
    }

    fn render_action_error(&self, cx: &mut Context<Self>) -> AnyElement {
        let message = self.action_error.clone().unwrap_or_default();
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .rounded_lg()
            .border_1()
            .border_color(rgb(theme::colors().danger))
            .bg(rgb(theme::colors().danger_soft))
            .px_4()
            .py_3()
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().danger))
                    .child(message),
            )
            .child(
                Button::new("dismiss-action-error")
                    .ghost()
                    .small()
                    .label("关闭")
                    .accessibility_label("关闭错误提示")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.action_error = None;
                        cx.notify();
                    })),
            )
            .into_any_element()
    }

    fn render_exit_recovery(&self, cx: &mut Context<Self>) -> AnyElement {
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .rounded_lg()
            .border_1()
            .border_color(rgb(theme::colors().warning))
            .bg(rgb(theme::colors().warning_soft))
            .px_4()
            .py_3()
            .child(div().text_sm().text_color(rgb(theme::colors().text)).child(
                "安全退出清理未完成。可修复系统代理后重试，或强制退出（内核由 Job 兜底终止）。",
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("retry-clean-exit")
                            .primary()
                            .small()
                            .label("重试安全退出")
                            .accessibility_label("重试安全退出")
                            .disabled(self.shutdown_in_progress)
                            .loading(self.shutdown_in_progress)
                            .on_click(cx.listener(|this, _, _, cx| this.request_exit(false, cx))),
                    )
                    .child(
                        Button::new("force-exit")
                            .outline()
                            .small()
                            .label("仍然强制退出")
                            .accessibility_label("强制退出应用")
                            .disabled(self.shutdown_in_progress)
                            .on_click(cx.listener(|this, _, _, cx| this.request_exit(true, cx))),
                    ),
            )
            .into_any_element()
    }

    fn render_proxies(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(self.render_overview())
            .child(self.render_core_controls(cx))
            .child(self.render_tun_service_card(cx))
            .child(self.render_mode_bar(cx))
            .child(self.render_nodes(cx))
            .into_any_element()
    }

    fn render_overview(&self) -> AnyElement {
        let group = self.selected_group_snapshot();
        let selected_name = group.and_then(|g| self.display_selected_node(g));
        let node = selected_name
            .and_then(|name| group.and_then(|g| g.nodes.iter().find(|n| n.name == name)));
        let title = selected_name.unwrap_or(if group.is_some() {
            "未选择节点"
        } else {
            "暂无可用策略组"
        });
        let subtitle = match (group, node) {
            (Some(group), Some(node)) => {
                format!(
                    "{} · {} · 类型 {}",
                    group.name, group.group_type, node.proxy_type
                )
            }
            (Some(group), None) => format!("{} · {}", group.name, group.group_type),
            (None, _) => "内核运行后自动加载策略组与节点".to_owned(),
        };
        let delay_presentation = node.map_or_else(
            || overview_delay_presentation(None, false),
            |n| overview_delay_presentation(n.delay_ms, n.tested),
        );
        let delay_text = delay_presentation.value;
        let delay_color = delay_presentation.color;
        let group_count = self.snapshot.proxies.groups.len();
        let selected_group_nodes = group.map_or(0, |g| g.nodes.len());
        let profile_name = self
            .snapshot
            .profiles
            .active_profile()
            .map_or("内置直连模板", |profile| profile.name.as_str())
            .to_owned();
        let actual_port = self.snapshot.settings.actual_mixed_port.map_or_else(
            || format!("未监听（配置 {}）", self.snapshot.settings.mixed_port),
            |port| port.to_string(),
        );

        h_flex()
            .w_full()
            .gap_4()
            .items_stretch()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h(px(178.))
                    .overflow_hidden()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().hero_border))
                    .bg(linear_gradient(
                        135.,
                        linear_color_stop(rgb(theme::colors().hero), 0.),
                        linear_color_stop(rgb(theme::colors().hero_end), 1.),
                    ))
                    .shadow_lg()
                    .child(card_top_accent(linear_gradient(
                        90.,
                        linear_color_stop(rgb(theme::colors().cyan), 0.),
                        linear_color_stop(rgb(theme::colors().violet), 1.),
                    )))
                    .child(
                        v_flex()
                            .flex_1()
                            .justify_between()
                            .p_5()
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_1p5()
                                            .rounded_full()
                                            .border_1()
                                            .border_color(rgba(theme::colors().cyan_border_soft))
                                            .bg(rgb(theme::colors().cyan_soft))
                                            .px_2p5()
                                            .py_1()
                                            .child(
                                                Icon::new(IconName::Radio)
                                                    .size_3p5()
                                                    .text_color(rgb(theme::colors().cyan)),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_semibold()
                                                    .text_color(rgb(theme::colors().cyan_text))
                                                    .child("当前出站"),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_2()
                                            .rounded_full()
                                            .border_1()
                                            .border_color(rgba(theme::colors().white_border_soft))
                                            .bg(rgba(theme::colors().glass_dark))
                                            .px_2p5()
                                            .py_1()
                                            .child(dot(if self.snapshot.core.is_running() {
                                                theme::colors().accent_bright
                                            } else {
                                                theme::colors().sidebar_muted
                                            }))
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(theme::colors().text))
                                                    .child(format!(
                                                        "内核 {} · {} 模式",
                                                        core_state_label(self.snapshot.core.state),
                                                        mode_label(self.snapshot.settings.mode)
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .gap_1()
                                    .child(
                                        Label::new(title.to_owned())
                                            .text_2xl()
                                            .font_bold()
                                            .text_color(rgb(theme::colors().text)),
                                    )
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                Icon::new(IconName::Zap)
                                                    .size_3p5()
                                                    .text_color(rgb(theme::colors().violet_bright)),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(rgb(theme::colors().muted_text))
                                                    .child(subtitle),
                                            ),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_end()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_baseline()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_2xl()
                                                    .font_bold()
                                                    .text_color(rgb(delay_color))
                                                    .child(delay_text),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(theme::colors().muted_text))
                                                    .child(delay_presentation.caption),
                                            ),
                                    )
                                    .child(pill(
                                        format!("当前组 {selected_group_nodes} 个候选"),
                                        theme::colors().surface_subtle,
                                        theme::colors().muted_text,
                                    )),
                            ),
                    ),
            )
            .child(
                v_flex()
                    .w(px(336.))
                    .h(px(178.))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface))
                    .shadow_md()
                    .child(card_top_accent(rgb(theme::colors().border_strong)))
                    .child(
                        v_flex()
                            .flex_1()
                            .justify_between()
                            .p_5()
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                Icon::new(IconName::Cpu)
                                                    .size_4()
                                                    .text_color(rgb(theme::colors().cyan)),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_semibold()
                                                    .text_color(rgb(theme::colors().text))
                                                    .child("运行概览"),
                                            ),
                                    )
                                    .child(pill(
                                        format!("{group_count} 个策略组"),
                                        theme::colors().cyan_soft,
                                        theme::colors().cyan_text,
                                    )),
                            )
                            .child(
                                v_flex()
                                    .gap_2()
                                    .child(overview_line("混合端口", actual_port))
                                    .child(overview_line("活动配置", profile_name))
                                    .child(overview_line(
                                        "控制器",
                                        self.snapshot
                                            .settings
                                            .actual_controller_port
                                            .map_or("未连接".to_owned(), |port| {
                                                format!("127.0.0.1:{port}")
                                            }),
                                    )),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(theme::colors().dim_text))
                                            .child(if let Some(pid) = self.snapshot.core.pid {
                                                format!("内核进程 PID {pid}")
                                            } else {
                                                "内核未运行".to_owned()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(theme::colors().cyan_text))
                                            .child(
                                                self.snapshot
                                                    .core
                                                    .version
                                                    .clone()
                                                    .unwrap_or_default(),
                                            ),
                                    ),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_core_controls(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self.snapshot.core.is_running();
        card()
            .w_full()
            .h_flex()
            .items_center()
            .justify_between()
            .px_5()
            .py_3p5()
            .gap_4()
            .child(
                h_flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size_9()
                            .rounded_xl()
                            .border_1()
                            .border_color(rgb(if running {
                                theme::colors().running_border_alt
                            } else {
                                theme::colors().border
                            }))
                            .bg(rgb(if running {
                                theme::colors().accent_soft
                            } else {
                                theme::colors().surface_subtle
                            }))
                            .child(Icon::new(IconName::Server).size_4().text_color(rgb(
                                if running {
                                    theme::colors().accent_bright
                                } else {
                                    theme::colors().muted_text
                                },
                            ))),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().text))
                                    .child(format!(
                                        "Mihomo 内核：{}",
                                        core_state_label(self.snapshot.core.state)
                                    )),
                            )
                            .child(dot(if running {
                                theme::colors().accent_bright
                            } else {
                                theme::colors().muted_text
                            }))
                            .when_some(self.snapshot.core.version.clone(), |row, ver| {
                                row.child(pill(
                                    ver,
                                    theme::colors().surface_subtle,
                                    theme::colors().cyan_text,
                                ))
                            }),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .children(self.core_action_buttons(cx)),
            )
            .into_any_element()
    }

    fn core_action_buttons(&self, cx: &mut Context<Self>) -> Vec<Button> {
        let core_busy = self.local_busy.contains(&BusyOp::Core)
            || self.local_busy.contains(&BusyOp::RecoverStartup)
            || self.pending_core_action.is_some();
        let running = self.snapshot.core.is_running();
        let ready = self.snapshot.phase == ActorPhase::Ready
            && self.snapshot.host_switch.is_none()
            && !self.snapshot.tun.switching;
        [
            (
                CoreAction::Start,
                "启动内核",
                IconName::Play,
                true,
                !running,
            ),
            (
                CoreAction::Stop,
                "停止内核",
                IconName::Square,
                false,
                running,
            ),
            (
                CoreAction::Restart,
                "重启内核",
                IconName::RotateCw,
                false,
                true,
            ),
            (
                CoreAction::Recover,
                "恢复内核",
                IconName::Wrench,
                false,
                running || self.snapshot.core.state == CoreLifecycleState::Crashed,
            ),
        ]
        .into_iter()
        .map(|(action, label, icon, primary, allowed)| {
            let is_pending = self.pending_core_action == Some(action);
            let button = Button::new(("core-action", action as usize))
                .small()
                .h_9()
                .px_3()
                .label(if is_pending {
                    format!("{label}…")
                } else {
                    label.to_owned()
                })
                .icon(Icon::new(icon).size_3p5())
                .loading(is_pending)
                .accessibility_label(label)
                .disabled(!allowed || !ready || core_busy)
                .on_click(cx.listener(move |this, _, _, cx| this.run_core_action(action, cx)));
            if primary {
                button.primary()
            } else {
                button.secondary()
            }
        })
        .collect()
    }

    fn render_mode_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        card()
            .h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .px_5()
            .py_3p5()
            .child(
                h_flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size_8()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgba(theme::colors().violet_border_soft))
                            .bg(rgb(theme::colors().violet_soft))
                            .child(
                                Icon::new(IconName::Route)
                                    .size_4()
                                    .text_color(rgb(theme::colors().violet_bright)),
                            ),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child("出站模式"),
                    ),
            )
            .child(
                h_flex()
                    .gap_1()
                    .rounded_full()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .p_1()
                    .children(
                        ProxyMode::ALL
                            .into_iter()
                            .map(|mode| self.mode_button(mode, cx).into_any_element()),
                    ),
            )
            .into_any_element()
    }

    fn mode_button(&self, mode: ProxyMode, cx: &mut Context<Self>) -> Button {
        let selected = self.snapshot.settings.mode == mode;
        let mode_busy = self.local_busy.contains(&BusyOp::Mode);
        let button = Button::new(("mode", mode as usize))
            .small()
            .h_9()
            .w(px(96.))
            .label(mode_label(mode))
            .tooltip(mode_description(mode))
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!("切换为{}模式", mode_label(mode)))
            .loading(self.pending_mode == Some(mode))
            .disabled(mode_busy)
            .on_click(cx.listener(move |this, _, _, cx| this.set_proxy_mode(mode, cx)));
        if selected {
            button
                .custom(
                    ButtonCustomVariant::new(cx)
                        .color(rgb(theme::colors().primary).into())
                        .foreground(rgb(theme::colors().primary_text).into())
                        .hover(rgb(theme::colors().primary_hover).into())
                        .active(rgb(theme::colors().primary_active).into()),
                )
                .rounded_full()
                .icon(Icon::new(IconName::Check).size_3p5())
        } else {
            button.ghost().rounded_full()
        }
    }

    fn render_delay_probe_progress(&self) -> Option<AnyElement> {
        let progress = self.delay_probe_progress.as_ref()?;
        let badge = match progress {
            DelayProbeProgress::Batch {
                current_group,
                finished,
                total,
            } => {
                let ratio = if *total == 0 {
                    0.0
                } else {
                    (*finished as f32 / *total as f32).clamp(0.06, 1.0)
                };
                h_flex()
                    .min_w_0()
                    .max_w(px(340.))
                    .h_10()
                    .overflow_hidden()
                    .items_center()
                    .gap_2()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgba(theme::colors().cyan_border_soft))
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3()
                    .child(dot(theme::colors().cyan))
                    .child(
                        div()
                            .w(px(56.))
                            .h(px(5.))
                            .flex_shrink_0()
                            .rounded_full()
                            .bg(rgb(theme::colors().surface))
                            .border_1()
                            .border_color(rgb(theme::colors().border))
                            .overflow_hidden()
                            .child(div().h_full().w(relative(ratio)).rounded_full().bg(
                                linear_gradient(
                                    90.,
                                    linear_color_stop(rgb(theme::colors().cyan), 0.),
                                    linear_color_stop(rgb(theme::colors().violet), 1.),
                                ),
                            )),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_xs()
                            .font_semibold()
                            .text_color(rgb(theme::colors().cyan_text))
                            .child(format!("{finished} / {total} 组")),
                    )
                    .when(!current_group.is_empty(), |row| {
                        row.child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(format!("· {current_group}")),
                        )
                    })
                    .into_any_element()
            }
            DelayProbeProgress::SingleGroup { group, total_nodes } => h_flex()
                .min_w_0()
                .max_w(px(320.))
                .h_10()
                .overflow_hidden()
                .items_center()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(rgba(theme::colors().cyan_border_soft))
                .bg(rgb(theme::colors().surface_subtle))
                .px_3()
                .child(dot(theme::colors().cyan))
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_semibold()
                        .text_color(rgb(theme::colors().cyan_text))
                        .child("测速中"),
                )
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(format!("· {group} ({total_nodes})")),
                )
                .into_any_element(),
            DelayProbeProgress::Finished { summary, success } => h_flex()
                .min_w_0()
                .max_w(px(320.))
                .h_10()
                .overflow_hidden()
                .items_center()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(rgb(if *success {
                    theme::colors().running_border_alt
                } else {
                    theme::colors().warning
                }))
                .bg(rgb(if *success {
                    theme::colors().accent_soft
                } else {
                    theme::colors().warning_soft
                }))
                .px_3()
                .child(dot(if *success {
                    theme::colors().accent_bright
                } else {
                    theme::colors().warning
                }))
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_medium()
                        .text_color(rgb(if *success {
                            theme::colors().accent_text
                        } else {
                            theme::colors().warning
                        }))
                        .child(summary.clone()),
                )
                .into_any_element(),
        };
        Some(badge)
    }

    fn render_nodes(&self, cx: &mut Context<Self>) -> AnyElement {
        let groups = &self.snapshot.proxies.groups;
        let group_header = h_flex()
            .w_full()
            .min_w_0()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_x_3()
            .gap_y_2()
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_2p5()
                    .child(section_heading("代理节点", ""))
                    .child(pill(
                        format!("{} 组", groups.len()),
                        theme::colors().cyan_soft,
                        theme::colors().cyan_text,
                    )),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .flex_wrap()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .when_some(self.render_delay_probe_progress(), |row, badge| {
                        row.child(badge)
                    })
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("probe-selected-group")
                                    .secondary()
                                    .small()
                                    .h_10()
                                    .px_4()
                                    .label(
                                        if self
                                            .selected_group_name()
                                            .is_some_and(|name| self.group_delay_busy(name))
                                        {
                                            "当前组测速中…"
                                        } else {
                                            "当前组测速"
                                        },
                                    )
                                    .icon(Icon::new(IconName::RefreshCw).size_4())
                                    .loading(
                                        self.selected_group_name()
                                            .is_some_and(|name| self.group_delay_busy(name)),
                                    )
                                    .disabled(
                                        self.selected_group_name().is_none() || self.testing_all,
                                    )
                                    .accessibility_label("测试当前策略组节点延迟")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(group) = this.selected_group_name() {
                                            let group = group.to_owned();
                                            this.test_group_delay(group, cx);
                                        }
                                    })),
                            )
                            .child(
                                Button::new("probe-nodes")
                                    .primary()
                                    .small()
                                    .h_10()
                                    .px_4()
                                    .label(if self.testing_all {
                                        "全部测速中…"
                                    } else {
                                        "全部测速"
                                    })
                                    .icon(Icon::new(IconName::RefreshCw).size_4())
                                    .loading(self.testing_all)
                                    .disabled(self.snapshot.proxies.groups.is_empty())
                                    .accessibility_label("测试全部策略组节点延迟")
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.test_all_delays(cx)),
                                    ),
                            ),
                    ),
            );

        let group_tabs =
            h_flex()
                .w_full()
                .gap_2()
                .flex_wrap()
                .children(groups.iter().enumerate().map(|(index, group)| {
                    let selected = self.selected_group_name() == Some(group.name.as_str());
                    let group_name = group.name.clone();
                    let button = Button::new(format!("proxy-group-{index}"))
                        .small()
                        .h_9()
                        .px_3()
                        .label(format!("{} ({})", group.name, group.nodes.len()))
                        .selected(selected)
                        .aria_selected(selected)
                        .accessibility_label(format!(
                            "选择策略组 {}，类型 {}，共 {} 个节点",
                            group.name,
                            group.group_type,
                            group.nodes.len()
                        ))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.selected_group = Some(group_name.clone());
                            this.filter = NodeDelayFilter::All;
                            this.status = format!("已切换到策略组「{group_name}」");
                            this.status_level = NotificationLevel::Info;
                            cx.notify();
                        }));
                    if selected {
                        button.primary()
                    } else {
                        button.secondary()
                    }
                }));

        let mut body = v_flex().w_full().gap_4().child(group_header);
        if groups.is_empty() {
            body = body.child(
                card()
                    .v_flex()
                    .w_full()
                    .items_center()
                    .gap_3()
                    .py_12()
                    .child(
                        div()
                            .text_base()
                            .font_medium()
                            .text_color(rgb(theme::colors().text))
                            .child("暂无实时策略组数据"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("请先在「订阅」页导入配置并启动内核"),
                    ),
            );
            return body.into_any_element();
        }

        body = body
            .child(group_tabs)
            .child(self.render_group_filter_bar(cx))
            .child(self.render_node_grid(cx));
        body.into_any_element()
    }

    fn render_group_filter_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        let (total, visible) = self.selected_group_snapshot().map_or((0, 0), |group| {
            (group.nodes.len(), self.node_visible_indices.len())
        });

        card()
            .h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .px_4()
            .py_3()
            .gap_4()
            .child(
                div().w(px(340.)).child(
                    Input::new(&self.search_input)
                        .id("node-search-input")
                        .aria_label("搜索节点")
                        .accessibility_id("node-search-input")
                        .cleanable(true)
                        .h(px(36.)),
                ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(format!("显示 {visible} / {total} 个节点")),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .children(NodeDelayFilter::ALL.into_iter().map(|filter| {
                                let selected = self.filter == filter;
                                let button = Button::new(("node-filter", filter as usize))
                                    .small()
                                    .h_9()
                                    .px_3()
                                    .label(filter.label())
                                    .selected(selected)
                                    .aria_selected(selected)
                                    .accessibility_label(format!("筛选节点：{}", filter.label()))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.filter = filter;
                                        cx.notify();
                                    }));
                                if selected {
                                    button.primary()
                                } else {
                                    button.secondary()
                                }
                            })),
                    ),
            )
            .into_any_element()
    }

    fn refresh_node_filter_cache_if_needed(&mut self, cx: &App) {
        let query = self.search_input.read(cx).value().trim().to_lowercase();
        let group_name = self.selected_group_name().map(str::to_owned);
        if let Some(cached_proxies) = &self.node_cache_proxies
            && Arc::ptr_eq(cached_proxies, &self.snapshot.proxies)
            && self.node_cache_group == group_name
            && self.node_cache_filter == self.filter
            && self.node_cache_query == query
        {
            return;
        }
        let indices = self
            .selected_group_snapshot()
            .map(|group| {
                group
                    .nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, node)| self.node_matches_filter(group, node, &query))
                    .map(|(index, _)| index)
                    .collect()
            })
            .unwrap_or_default();
        self.node_visible_indices = Arc::new(indices);
        self.node_cache_proxies = Some(Arc::clone(&self.snapshot.proxies));
        self.node_cache_group = group_name;
        self.node_cache_filter = self.filter;
        self.node_cache_query = query;
    }

    fn node_matches_filter(
        &self,
        _group: &ProxyGroupSnapshot,
        node: &ProxyNodeSnapshot,
        search: &str,
    ) -> bool {
        if !search.is_empty()
            && !node.name.to_lowercase().contains(search)
            && !node.proxy_type.to_lowercase().contains(search)
        {
            return false;
        }
        match self.filter {
            NodeDelayFilter::All => true,
            NodeDelayFilter::Available => node.delay_ms.is_some(),
            NodeDelayFilter::Pending => node.delay_ms.is_none(),
        }
    }

    fn render_node_grid(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(group) = self.selected_group_snapshot() else {
            return div().into_any_element();
        };
        let visible = &self.node_visible_indices;

        if visible.is_empty() {
            return card()
                .v_flex()
                .w_full()
                .items_center()
                .gap_2()
                .py_10()
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(rgb(theme::colors().text))
                        .child("没有匹配当前筛选条件的节点"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child("可清空搜索关键字或切换延迟筛选条件"),
                )
                .into_any_element();
        }

        let group_name = group.name.clone();
        let selected_name = self.display_selected_node(group).map(str::to_owned);
        let selecting = self.snapshot.busy.selecting_groups.contains(&group_name);
        let mut rows = Vec::new();
        for row in visible.chunks(4) {
            let mut row_element = h_flex().w_full().gap_3();
            for node_index in row.iter().copied() {
                let Some(node) = group.nodes.get(node_index) else {
                    continue;
                };
                row_element = row_element.child(div().flex_1().min_w_0().child(self.node_card(
                    node_index,
                    group_name.clone(),
                    node,
                    selected_name.as_deref(),
                    selecting,
                    cx,
                )));
            }
            for _ in row.len()..4 {
                row_element = row_element.child(div().flex_1());
            }
            rows.push(row_element.into_any_element());
        }
        v_flex().w_full().gap_3().children(rows).into_any_element()
    }

    fn node_card(
        &self,
        index: usize,
        group_name: String,
        node: &ProxyNodeSnapshot,
        selected_name: Option<&str>,
        selecting_group: bool,
        cx: &mut Context<Self>,
    ) -> Button {
        let selected = selected_name == Some(node.name.as_str());
        let (latency_text, latency_background, latency_foreground) = match node.delay_ms {
            Some(ms) if ms < 150 => (
                format!("{ms} ms"),
                theme::colors().accent_soft,
                theme::colors().accent_text,
            ),
            Some(ms) if ms < 300 => (
                format!("{ms} ms"),
                theme::colors().cyan_soft,
                theme::colors().cyan_text,
            ),
            Some(ms) => (
                format!("{ms} ms"),
                theme::colors().warning_soft,
                theme::colors().warning,
            ),
            None if node.tested => (
                "超时".to_owned(),
                theme::colors().danger_soft,
                theme::colors().danger,
            ),
            None => (
                "未测速".to_owned(),
                theme::colors().surface_subtle,
                theme::colors().dim_text,
            ),
        };
        let delay_ms_label = accessible_delay_label(node.delay_ms, node.tested);
        let status_note = if selected && selecting_group {
            " · 正在应用切换".to_owned()
        } else {
            String::new()
        };
        let target_node = node.name.clone();

        Button::new(("proxy-node", index))
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(
                        rgb(if selected {
                            theme::colors().nav_active
                        } else {
                            theme::colors().surface
                        })
                        .into(),
                    )
                    .foreground(rgb(theme::colors().text).into())
                    .hover(
                        rgb(if selected {
                            theme::colors().node_active_hover
                        } else {
                            theme::colors().surface_elevated
                        })
                        .into(),
                    )
                    .active(rgb(theme::colors().primary_soft).into()),
            )
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!(
                "选择节点 {}，{}，延迟 {}{}",
                node.name, node.proxy_type, delay_ms_label, status_note
            ))
            .rounded_xl()
            .border_1()
            .border_color(rgb(if selected {
                theme::colors().cyan
            } else {
                theme::colors().border
            }))
            .h(px(118.))
            .w_full()
            .p_4()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_proxy_node(&group_name, &target_node, cx);
            }))
            .child(
                v_flex()
                    .size_full()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(if selected {
                                        theme::colors().cyan
                                    } else {
                                        theme::colors().dim_text
                                    }))
                                    .child(pill(
                                        node.proxy_type.clone(),
                                        if selected {
                                            theme::colors().cyan_soft
                                        } else {
                                            theme::colors().surface_subtle
                                        },
                                        if selected {
                                            theme::colors().cyan_text
                                        } else {
                                            theme::colors().muted_text
                                        },
                                    )),
                            )
                            .when(selected, |this| {
                                this.child(
                                    Icon::new(IconName::CircleCheck)
                                        .size_4()
                                        .text_color(rgb(theme::colors().cyan)),
                                )
                            }),
                    )
                    .child(
                        Label::new(node.name.clone())
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text)),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(if selecting_group && selected {
                                        "切换中…"
                                    } else if node.tested {
                                        "延迟已测"
                                    } else {
                                        "延迟未测"
                                    }),
                            )
                            .child(pill(latency_text, latency_background, latency_foreground)),
                    ),
            )
    }

    fn render_profiles(&self, cx: &mut Context<Self>) -> AnyElement {
        let adding = self.local_busy.contains(&BusyOp::AddSubscription);
        let profiles = &self.snapshot.profiles.profiles;
        let mut list = v_flex().w_full().gap_4().child(
            h_flex()
                .items_center()
                .justify_between()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2p5()
                        .child(section_heading("订阅管理", ""))
                        .child(pill(
                            format!("{} 个配置", profiles.len()),
                            theme::colors().cyan_soft,
                            theme::colors().cyan_text,
                        )),
                )
                .child(pill(
                    if self.snapshot.core.is_running() {
                        "内核运行中"
                    } else {
                        "内核已停止"
                    },
                    if self.snapshot.core.is_running() {
                        theme::colors().accent_soft
                    } else {
                        theme::colors().surface_subtle
                    },
                    if self.snapshot.core.is_running() {
                        theme::colors().accent_text
                    } else {
                        theme::colors().muted_text
                    },
                )),
        );

        list = list.child(self.render_subscription_form(cx, adding));
        list = list.child(self.render_share_link_import_card(cx));

        if profiles.is_empty() {
            list = list.child(
                card()
                    .v_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .py_10()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child("尚未添加订阅配置"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("添加远程订阅后，可在这里刷新、切换启用或删除配置。"),
                    ),
            );
        } else {
            let mut rows = Vec::new();
            for chunk in profiles.chunks(2) {
                let mut row = h_flex().w_full().gap_4().items_stretch();
                for profile in chunk {
                    row = row.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(self.profile_card(profile, cx)),
                    );
                }
                for _ in chunk.len()..2 {
                    row = row.child(div().flex_1());
                }
                rows.push(row.into_any_element());
            }
            list = list.child(v_flex().w_full().gap_4().children(rows));
        }
        list.into_any_element()
    }

    fn render_subscription_form(&self, cx: &mut Context<Self>, adding: bool) -> AnyElement {
        card()
            .v_flex()
            .w_full()
            .gap_3p5()
            .p_5()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(section_heading("导入远程订阅", ""))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("添加后立即启用"),
                            )
                            .child(
                                Switch::new("activate-on-add")
                                    .checked(self.activate_on_add)
                                    .small()
                                    .color(rgb(theme::colors().primary))
                                    .disabled(adding)
                                    .accessibility_label("添加后立即启用")
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.activate_on_add = *checked;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_3()
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.url_input)
                                .id("subscription-url-input")
                                .aria_label("订阅地址 URL")
                                .accessibility_id("subscription-url-input")
                                .disabled(adding)
                                .cleanable(true)
                                .h(px(40.)),
                        ),
                    )
                    .child(
                        div().w(px(230.)).flex_shrink_0().child(
                            Input::new(&self.name_input)
                                .id("subscription-name-input")
                                .aria_label("订阅名称（可选）")
                                .disabled(adding)
                                .h(px(40.)),
                        ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .flex_shrink_0()
                            .child(
                                Button::new("preview-url-confirm-import")
                                    .secondary()
                                    .h_10()
                                    .px_3()
                                    .label("经确认导入")
                                    .accessibility_label("通过确认对话框导入当前订阅地址")
                                    .disabled(adding || self.deep_link_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.request_url_confirmation(cx);
                                    })),
                            )
                            .child(
                                Button::new("add-subscription")
                                    .primary()
                                    .h_10()
                                    .px_5()
                                    .label(if adding {
                                        "正在添加…"
                                    } else {
                                        "添加订阅"
                                    })
                                    .icon(Icon::new(IconName::Plus).size_4())
                                    .loading(adding)
                                    .disabled(adding)
                                    .accessibility_label("添加订阅")
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.submit_subscription(cx)),
                                    ),
                            ),
                    ),
            )
            .when_some(self.subscription_error.clone(), |this, error| {
                this.child(
                    div()
                        .w_full()
                        .id("subscription-inline-error")
                        .rounded_lg()
                        .bg(rgb(theme::colors().danger_soft))
                        .px_3()
                        .py_2()
                        .text_sm()
                        .text_color(rgb(theme::colors().danger))
                        .child(error),
                )
            })
            .into_any_element()
    }

    fn profile_card(&self, profile: &ProfileSummary, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.profile_action_busy(&profile.id);
        let kind_label = match profile.kind {
            ProfileKind::Remote => "远程订阅",
            ProfileKind::Local => "本地导入",
        };
        let auto_update = if profile.auto_update {
            profile.interval_hours.map_or_else(
                || "自动更新开启".to_owned(),
                |hours| format!("每 {hours} 小时自动更新"),
            )
        } else {
            "自动更新已关闭".to_owned()
        };
        let updated = profile
            .last_updated_at
            .map_or_else(|| "尚未成功更新".to_owned(), format_relative_time);
        let profile_id = profile.id.clone();
        let profile_name = profile.name.clone();

        let mut card_el = card()
            .v_flex()
            .flex_1()
            .gap_3()
            .p_5()
            .when(profile.is_active, |c| {
                c.border_color(rgb(theme::colors().cyan))
                    .bg(linear_gradient(
                        135.,
                        linear_color_stop(rgb(theme::colors().node_gradient_start), 0.),
                        linear_color_stop(rgb(theme::colors().surface), 1.),
                    ))
            })
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Icon::new(if profile.is_active {
                                    IconName::CircleCheck
                                } else {
                                    IconName::Layers
                                })
                                .size_4()
                                .text_color(rgb(
                                    if profile.is_active {
                                        theme::colors().cyan
                                    } else {
                                        theme::colors().muted_text
                                    },
                                )),
                            )
                            .child(
                                div()
                                    .text_lg()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().text))
                                    .child(profile.name.clone()),
                            ),
                    )
                    .child(pill(
                        if profile.is_active {
                            "当前使用"
                        } else {
                            kind_label
                        },
                        if profile.is_active {
                            theme::colors().cyan_soft
                        } else {
                            theme::colors().surface_subtle
                        },
                        if profile.is_active {
                            theme::colors().cyan_text
                        } else {
                            theme::colors().muted_text
                        },
                    )),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(
                        profile
                            .url_display
                            .clone()
                            .unwrap_or_else(|| format!("来源：{kind_label}")),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(format!("{auto_update} · {updated}")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(match &profile.active_revision {
                                Some(rev) => {
                                    let short: String = rev.chars().take(8).collect();
                                    format!("版本 {short}")
                                }
                                None => "尚未提交有效版本".to_owned(),
                            }),
                    ),
            );

        if let Some(userinfo) = &profile.userinfo {
            let used = userinfo.upload.saturating_add(userinfo.download);
            let ratio = if userinfo.total > 0 {
                (used as f32 / userinfo.total as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let traffic_text = if userinfo.total > 0 {
                format!(
                    "已用 {} / {}",
                    format_bytes(used),
                    format_bytes(userinfo.total)
                )
            } else {
                format!("已用 {}（总量未知）", format_bytes(used))
            };
            let expire_text = userinfo
                .expire_unix_timestamp()
                .map(format_expire_time)
                .unwrap_or_else(|| "未提供到期时间".to_owned());
            card_el = card_el.child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(
                        div()
                            .h(px(7.))
                            .w_full()
                            .rounded_full()
                            .bg(rgb(theme::colors().surface_subtle))
                            .border_1()
                            .border_color(rgb(theme::colors().border))
                            .overflow_hidden()
                            .child(div().h_full().w(relative(ratio)).rounded_full().bg(
                                linear_gradient(
                                    90.,
                                    linear_color_stop(rgb(theme::colors().cyan), 0.),
                                    linear_color_stop(rgb(theme::colors().violet), 1.),
                                ),
                            )),
                    )
                    .child(
                        h_flex()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(traffic_text),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(expire_text),
                            ),
                    ),
            );
        }

        card_el = card_el.child(
            h_flex()
                .w_full()
                .gap_2()
                .pt_1()
                .flex_wrap()
                .child(
                    Button::new(format!("profile-activate-{}", profile.id))
                        .primary()
                        .small()
                        .h_9()
                        .label("设为当前")
                        .loading(
                            self.profile_specific_busy(&profile_id, ProfileActionKind::Activate),
                        )
                        .disabled(profile.is_active || busy)
                        .accessibility_label(format!("启用订阅 {profile_name}"))
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, _, _, cx| {
                                this.run_profile_action(id.clone(), ProfileActionKind::Activate, cx)
                            })
                        }),
                )
                .child(
                    Button::new(format!("profile-refresh-{}", profile.id))
                        .secondary()
                        .small()
                        .h_9()
                        .label("立即更新")
                        .icon(Icon::new(IconName::RefreshCw).size_4())
                        .loading(
                            self.profile_specific_busy(&profile_id, ProfileActionKind::Refresh),
                        )
                        .disabled(!profile.has_url || busy)
                        .accessibility_label(format!("刷新订阅 {profile_name}"))
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, _, _, cx| {
                                this.run_profile_action(id.clone(), ProfileActionKind::Refresh, cx)
                            })
                        }),
                )
                .when(
                    self.confirm_delete.as_deref() == Some(profile.id.as_str()),
                    |this| {
                        this.child(
                            Button::new(format!("profile-delete-confirm-{}", profile.id))
                                .outline()
                                .small()
                                .h_9()
                                .label("确认删除")
                                .loading(
                                    self.profile_specific_busy(
                                        &profile_id,
                                        ProfileActionKind::Delete,
                                    ),
                                )
                                .disabled(busy)
                                .accessibility_label(format!("确认删除订阅 {profile_name}"))
                                .on_click({
                                    let id = profile_id.clone();
                                    cx.listener(move |this, _, _, cx| {
                                        this.run_profile_action(
                                            id.clone(),
                                            ProfileActionKind::Delete,
                                            cx,
                                        )
                                    })
                                }),
                        )
                        .child(
                            Button::new(format!("profile-delete-cancel-{}", profile.id))
                                .ghost()
                                .small()
                                .h_9()
                                .label("取消")
                                .accessibility_label(format!("取消删除订阅 {profile_name}"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.confirm_delete = None;
                                    cx.notify();
                                })),
                        )
                    },
                )
                .when(
                    self.confirm_delete.as_deref() != Some(profile.id.as_str()),
                    |this| {
                        this.child(
                            Button::new(format!("profile-delete-{}", profile.id))
                                .ghost()
                                .small()
                                .h_9()
                                .label("删除")
                                .accessibility_label(format!("删除订阅 {profile_name}"))
                                .disabled(busy)
                                .on_click({
                                    let id = profile_id.clone();
                                    cx.listener(move |this, _, _, cx| {
                                        this.confirm_delete = Some(id.clone());
                                        cx.notify();
                                    })
                                }),
                        )
                    },
                ),
        );

        card_el = card_el.child(self.render_profile_schedule_controls(profile, cx));

        if let Some(error) = self.profile_errors.get(&profile.id) {
            card_el = card_el.child(
                div()
                    .w_full()
                    .rounded_lg()
                    .bg(rgb(theme::colors().danger_soft))
                    .px_3()
                    .py_2()
                    .text_xs()
                    .text_color(rgb(theme::colors().danger))
                    .child(error.clone()),
            );
        }

        card_el.into_any_element()
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let settings = &self.snapshot.settings;
        let settings_busy = self.settings_busy();

        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                "代理与系统",
                format!(
                    "配置端口 {} / {} · 实际监听 {} / {}",
                    settings.mixed_port,
                    settings.controller_port,
                    settings
                        .actual_mixed_port
                        .map_or("—".to_owned(), |p| p.to_string()),
                    settings
                        .actual_controller_port
                        .map_or("—".to_owned(), |p| p.to_string())
                ),
            ))
            .when(settings_busy || self.settings_dirty, |this| {
                this.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .rounded_lg()
                        .bg(rgb(theme::colors().surface_subtle))
                        .px_4()
                        .py_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(if settings_busy {
                                    "正在提交设置事务，请稍候…"
                                } else {
                                    "有未保存的端口或测速设置；保存失败时输入内容会保留。"
                                }),
                        )
                        .when(!settings_busy && self.settings_dirty, |row| {
                            row.child(
                                Button::new("reset-settings-form")
                                    .ghost()
                                    .small()
                                    .label("还原为已保存值")
                                    .accessibility_label("还原设置表单为已保存值")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let settings = this.snapshot.settings.clone();
                                        this.sync_settings_inputs_from(&settings, cx);
                                        this.settings_dirty = false;
                                        this.settings_edit_seq =
                                            this.settings_edit_seq.wrapping_add(1);
                                        this.settings_error = None;
                                        cx.notify();
                                    })),
                            )
                        }),
                )
            })
            .child(
                card()
                    .v_flex()
                    .w_full()
                    .child(setting_row(
                        "混合代理端口",
                        "HTTP / SOCKS 共用端口",
                        labeled_input(
                            &self.mixed_port_input,
                            "mixed-port-input",
                            "混合代理端口",
                            200.,
                        ),
                        true,
                    ))
                    .child(setting_row(
                        "外部控制器端口",
                        "仅绑定 127.0.0.1",
                        labeled_input(
                            &self.controller_port_input,
                            "controller-port-input",
                            "外部控制器端口",
                            200.,
                        ),
                        true,
                    ))
                    .child(setting_row(
                        "允许局域网连接",
                        if settings.allow_lan {
                            "已对局域网设备开放"
                        } else {
                            ""
                        },
                        Switch::new("settings-allow-lan")
                            .checked(settings.allow_lan)
                            .small()
                            .color(rgb(theme::colors().primary))
                            .disabled(settings_busy)
                            .accessibility_label("切换允许局域网连接")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.update_settings_patch(
                                    SettingsPatch {
                                        allow_lan: Some(*checked),
                                        ..Default::default()
                                    },
                                    SettingsPatchOrigin::Preference,
                                    cx,
                                );
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "延迟测试 URL",
                        "",
                        labeled_input(&self.test_url_input, "test-url-input", "延迟测试 URL", 340.),
                        true,
                    ))
                    .child(setting_row(
                        "系统代理绕过列表",
                        "",
                        labeled_input(
                            &self.bypass_input,
                            "system-bypass-input",
                            "系统代理绕过列表",
                            340.,
                        ),
                        false,
                    ))
                    .child(
                        v_flex()
                            .w_full()
                            .gap_3()
                            .p_5()
                            .pt_0()
                            .child(
                                h_flex().items_center().gap_3().child(
                                    Button::new("save-settings")
                                        .primary()
                                        .small()
                                        .h_10()
                                        .px_4()
                                        .label(if settings_busy {
                                            "保存中…"
                                        } else {
                                            "保存设置"
                                        })
                                        .loading(settings_busy)
                                        .disabled(settings_busy)
                                        .accessibility_label("保存网络与测速设置")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.submit_settings_form(cx);
                                        })),
                                ),
                            )
                            .when_some(self.settings_error.clone(), |col, error| {
                                col.child(
                                    div()
                                        .id("settings-inline-error")
                                        .text_sm()
                                        .text_color(rgb(theme::colors().danger))
                                        .child(error),
                                )
                            }),
                    ),
            )
            .child(section_heading("系统代理与偏好", ""))
            .child(
                card()
                    .v_flex()
                    .w_full()
                    .children(self.render_settings_tun_rows(cx))
                    .child(setting_row(
                        "自动更新订阅",
                        auto_update_scheduler_text(&self.snapshot),
                        Switch::new("auto-update")
                            .checked(settings.auto_update_subscriptions)
                            .small()
                            .color(rgb(theme::colors().primary))
                            .disabled(settings_busy)
                            .accessibility_label("切换自动更新订阅")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.update_settings_patch(
                                    SettingsPatch {
                                        auto_update_subscriptions: Some(*checked),
                                        ..Default::default()
                                    },
                                    SettingsPatchOrigin::Preference,
                                    cx,
                                );
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "内核异常时关闭系统代理",
                        "",
                        Switch::new("disable-proxy-on-failure")
                            .checked(settings.disable_system_proxy_on_core_failure)
                            .small()
                            .color(rgb(theme::colors().primary))
                            .disabled(settings_busy)
                            .accessibility_label("切换内核异常时关闭系统代理")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.update_settings_patch(
                                    SettingsPatch {
                                        disable_system_proxy_on_core_failure: Some(*checked),
                                        ..Default::default()
                                    },
                                    SettingsPatchOrigin::Preference,
                                    cx,
                                );
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "关闭窗口最小化到托盘",
                        "",
                        Switch::new("close-to-tray")
                            .checked(settings.close_to_tray)
                            .small()
                            .color(rgb(theme::colors().primary))
                            .disabled(settings_busy)
                            .accessibility_label("切换关闭窗口最小化到托盘")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.update_settings_patch(
                                    SettingsPatch {
                                        close_to_tray: Some(*checked),
                                        ..Default::default()
                                    },
                                    SettingsPatchOrigin::Preference,
                                    cx,
                                );
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "开机自启",
                        auto_launch_status_text(&self.snapshot.auto_launch),
                        Switch::new("settings-auto-launch")
                            .checked(effective_auto_launch_enabled(&self.snapshot.auto_launch))
                            .small()
                            .color(rgb(theme::colors().primary))
                            .disabled(self.local_busy.contains(&BusyOp::AutoLaunch))
                            .accessibility_label("切换开机自启")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.set_auto_launch_preference(*checked, cx);
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "clash:// 深链协议注册",
                        deep_link_status_text(&self.snapshot.deep_link),
                        Switch::new("settings-deep-link-reg")
                            .checked(self.snapshot.deep_link.registered)
                            .small()
                            .color(rgb(theme::colors().primary))
                            .disabled(self.local_busy.contains(&BusyOp::DeepLinkRegistration))
                            .accessibility_label("切换 clash:// 深链协议注册")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.set_deep_link_registration_preference(*checked, cx);
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "日志等级",
                        "",
                        h_flex()
                            .gap_1()
                            .children(
                                ["silent", "error", "warning", "info", "debug"]
                                    .into_iter()
                                    .map(|level| {
                                        let selected = settings.log_level == level;
                                        let button = Button::new(format!("log-level-{level}"))
                                            .small()
                                            .h_8()
                                            .px_3()
                                            .label(level)
                                            .selected(selected)
                                            .aria_selected(selected)
                                            .accessibility_label(format!("设置日志等级为 {level}"))
                                            .disabled(settings_busy)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.update_settings_patch(
                                                    SettingsPatch {
                                                        log_level: Some(level.to_owned()),
                                                        ..Default::default()
                                                    },
                                                    SettingsPatchOrigin::Preference,
                                                    cx,
                                                );
                                            }));
                                        if selected {
                                            button.primary()
                                        } else {
                                            button.secondary()
                                        }
                                    }),
                            )
                            .into_any_element(),
                        false,
                    )),
            )
            .child(section_heading("内核控制", ""))
            .child(
                card()
                    .v_flex()
                    .w_full()
                    .p_5()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::colors().text))
                            .child(format!(
                                "当前状态：{} · {}",
                                core_state_label(self.snapshot.core.state),
                                self.snapshot.core.version.as_deref().unwrap_or("版本未知")
                            )),
                    )
                    .child(h_flex().gap_2().children(self.core_action_buttons(cx)))
                    .into_any_element(),
            )
            .child(self.render_custom_core_card(cx))
            .child(self.render_resource_status_card(cx))
            .into_any_element()
    }

    fn render_status_footer(&self) -> AnyElement {
        let (badge_bg, badge_fg) = match self.status_level {
            NotificationLevel::Info => (theme::colors().cyan_soft, theme::colors().cyan_text),
            NotificationLevel::Success => {
                (theme::colors().accent_soft, theme::colors().accent_text)
            }
            NotificationLevel::Warning => (theme::colors().warning_soft, theme::colors().warning),
            NotificationLevel::Error => (theme::colors().danger_soft, theme::colors().danger),
        };
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_4()
            .rounded_xl()
            .border_1()
            .border_color(rgb(theme::colors().border))
            .bg(rgb(theme::colors().surface_subtle))
            .px_4()
            .py_2p5()
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap_2p5()
                    .child(pill(
                        status_badge_label(self.status_level),
                        badge_bg,
                        badge_fg,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(self.status.clone()),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().dim_text))
                    .child(format!("GProxy v{}", env!("CARGO_PKG_VERSION"))),
            )
            .into_any_element()
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.refresh_node_filter_cache_if_needed(cx);
        if !self.first_render_logged {
            self.first_render_logged = true;
            tracing::info!(
                elapsed_ms = self.started_at.elapsed().as_millis(),
                "ui first render"
            );
        }
        #[cfg(feature = "frame-probe")]
        if let Some(probe) = self.frame_probe.as_mut() {
            probe.push(Instant::now());
        }

        div()
            .id("app-root")
            .relative()
            .size_full()
            .overflow_hidden()
            .on_key_down({
                let weak = self.self_weak.clone();
                move |event: &KeyDownEvent, _, app| {
                    if event.keystroke.key.eq_ignore_ascii_case("escape") {
                        let handled = weak
                            .update(app, |this, cx| {
                                let had_overlay = this.theme_menu_open
                                    || this.snapshot.deep_link.pending_import.is_some()
                                    || this.has_dismissible_tun_overlay();
                                if this.theme_menu_open {
                                    this.theme_menu_open = false;
                                    cx.notify();
                                }
                                this.handle_tun_escape(cx);
                                had_overlay
                            })
                            .unwrap_or(false);
                        if handled {
                            app.stop_propagation();
                        }
                    }
                }
            })
            .child(
                v_flex()
                    .size_full()
                    .overflow_hidden()
                    .bg(rgb(theme::colors().canvas))
                    .text_color(rgb(theme::colors().text))
                    .child(self.render_title_bar(cx))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .items_stretch()
                            .overflow_hidden()
                            .child(self.render_navigation(cx))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .h_full()
                                    .min_w_0()
                                    .min_h_0()
                                    .overflow_hidden()
                                    .bg(linear_gradient(
                                        160.,
                                        linear_color_stop(rgb(theme::colors().canvas_top), 0.),
                                        linear_color_stop(rgb(theme::colors().canvas), 1.),
                                    ))
                                    .child(self.render_header(cx))
                                    .when(self.exit_failed, |col| {
                                        col.child(
                                            div()
                                                .w_full()
                                                .flex_shrink_0()
                                                .px_6()
                                                .pt_3()
                                                .child(self.render_exit_recovery(cx)),
                                        )
                                    })
                                    .when_some(self.render_tun_overlays(cx), |col, el| {
                                        col.child(el)
                                    })
                                    .child(self.render_content(window, cx)),
                            ),
                    ),
            )
            .when(self.theme_menu_open, |root| {
                root.child(self.render_theme_popover(cx))
            })
            .when_some(self.render_tun_modal(cx), |root, modal| root.child(modal))
            .when(self.snapshot.deep_link.pending_import.is_some(), |root| {
                root.child(self.render_deep_link_confirm_dialog(cx))
            })
    }
}

fn sync_input_value(input: &Entity<InputState>, target: &str, window: &mut Window, app: &mut App) {
    let current = input.read(app).value().to_string();
    if current != target {
        input.update(app, |state, cx| state.set_value(target, window, cx));
    }
}

pub(crate) fn validate_http_url(raw: &str) -> Result<(), &'static str> {
    let url = raw.trim();
    if url.is_empty() {
        return Err("地址不能为空");
    }
    if url.chars().any(char::is_whitespace) || url.chars().any(char::is_control) {
        return Err("地址不能包含空白或控制字符");
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or("地址必须以 https:// 或 http:// 开头")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with(':') || authority.starts_with('@') {
        return Err("地址缺少有效的主机名");
    }
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host_port.is_empty() || host_port.starts_with(':') {
        return Err("地址缺少有效的主机名");
    }
    if let Some((_, port)) = host_port.rsplit_once(':')
        && !host_port.starts_with('[')
        && !port.is_empty()
        && port.parse::<u16>().is_err()
    {
        return Err("地址端口号无效");
    }
    Ok(())
}

pub(crate) fn validate_subscription_url(raw: &str) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入订阅地址");
    }
    validate_http_url(trimmed).map_err(|err| match err {
        "地址不能为空" => "请输入订阅地址",
        "地址必须以 https:// 或 http:// 开头" => "订阅地址必须以 https:// 或 http:// 开头",
        _ => err,
    })
}

pub(crate) fn validate_port(raw: &str) -> Result<u16, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("端口不能为空");
    }
    match trimmed.parse::<u16>() {
        Ok(0) | Err(_) => Err("端口必须是 1-65535 之间的整数"),
        Ok(port) => Ok(port),
    }
}

fn log_level_tag(level: NotificationLevel) -> &'static str {
    match level {
        NotificationLevel::Warning => "WARN",
        NotificationLevel::Error => "ERROR",
        _ => "INFO",
    }
}

fn status_badge_label(level: NotificationLevel) -> &'static str {
    match level {
        NotificationLevel::Info => "提示",
        NotificationLevel::Success => "成功",
        NotificationLevel::Warning => "警告",
        NotificationLevel::Error => "错误",
    }
}

pub(crate) fn mode_label(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::Rule => "规则",
        ProxyMode::Global => "全局",
        ProxyMode::Direct => "直连",
    }
}

fn mode_description(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::Rule => "按分流规则自动选择出站线路",
        ProxyMode::Global => "所有流量统一使用当前代理节点",
        ProxyMode::Direct => "所有流量绕过代理直接连接",
    }
}

pub(crate) fn sysproxy_description(proxy: &gpui_proxy_app_service::SystemProxySnapshot) -> String {
    match proxy.ownership {
        SystemProxyOwnership::ExternalModification => {
            "系统代理已被其他程序修改，本应用不会强行覆盖外部设置".to_owned()
        }
        SystemProxyOwnership::RecoveryRequired => {
            "系统代理上次写入未完成恢复，请重试开启或关闭以完成恢复".to_owned()
        }
        SystemProxyOwnership::WriteInProgress => "正在写入系统代理设置…".to_owned(),
        _ => proxy.server.as_ref().map_or_else(
            || "当前未由本应用写入系统代理服务器".to_owned(),
            |server| format!("当前服务器：{server}"),
        ),
    }
}

fn core_state_label(state: CoreLifecycleState) -> &'static str {
    match state {
        CoreLifecycleState::Stopped => "已停止",
        CoreLifecycleState::Starting => "启动中",
        CoreLifecycleState::Running => "运行中",
        CoreLifecycleState::Restarting { .. } => "重启中",
        CoreLifecycleState::Stopping => "停止中",
        CoreLifecycleState::Crashed => "异常退出",
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64
}

fn utc_hms_now() -> String {
    let secs = unix_now().rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn format_relative_time(timestamp: i64) -> String {
    let diff = unix_now().saturating_sub(timestamp);
    if diff < 60 {
        "刚刚更新".to_owned()
    } else if diff < 3600 {
        format!("{} 分钟前更新", diff / 60)
    } else if diff < 86_400 {
        format!("{} 小时前更新", diff / 3600)
    } else {
        format!("{} 天前更新", diff / 86_400)
    }
}

fn format_expire_time(timestamp: i64) -> String {
    let now = unix_now();
    if timestamp <= now {
        return "已到期".to_owned();
    }
    let days = (timestamp - now) / 86_400;
    if days < 1 {
        "不足 1 天后到期".to_owned()
    } else {
        format!("{days} 天后到期")
    }
}

pub(crate) fn sanitize_user_message(message: String) -> String {
    if message.contains("host_switch")
        || message.contains("ShellExecuteExW")
        || message.contains("AppActor")
        || message.contains("Core")
        || message.contains("IPC")
        || message.contains("通知 actor")
        || message.contains("通过 actor")
    {
        message
            .replace("ShellExecuteExW runas", "Windows 管理员授权")
            .replace("host_switch", "宿主切换保护记录")
            .replace("ShellExecuteExW", "Windows 提权调用")
            .replace("AppActor", "后台状态服务")
            .replace("Core", "内核")
            .replace("IPC", "进程间通信")
            .replace("通知 actor", "通知后台服务")
            .replace("通过 actor", "通过后台服务")
    } else {
        message
    }
}

pub(crate) fn resolve_notification_message(
    note: &gpui_proxy_app_service::AppNotification,
    last_seq: u64,
) -> Option<(u64, NotificationLevel, String)> {
    if note.seq <= last_seq {
        return None;
    }
    Some((
        note.seq,
        note.level,
        sanitize_user_message(note.message.clone()),
    ))
}

pub(crate) fn apply_visibility_flags(visible: bool, poll_paused: &mut bool, hidden_to_tray: bool) {
    if visible {
        *poll_paused = false;
    } else if hidden_to_tray {
        *poll_paused = true;
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn app_logo() -> Arc<Image> {
    static LOGO: std::sync::OnceLock<Arc<Image>> = std::sync::OnceLock::new();
    LOGO.get_or_init(|| {
        Arc::new(Image::from_bytes(
            ImageFormat::Png,
            include_bytes!("../assets/gpui-proxy-logo.png").to_vec(),
        ))
    })
    .clone()
}

pub(crate) fn core_path_editable(state: CoreLifecycleState) -> bool {
    !matches!(
        state,
        CoreLifecycleState::Running
            | CoreLifecycleState::Starting
            | CoreLifecycleState::Restarting { .. }
            | CoreLifecycleState::Stopping
    )
}

pub(crate) fn should_clone_log_snapshot(
    log_paused: bool,
    window_visible: bool,
    page: Page,
    mode: LogsViewMode,
) -> bool {
    !log_paused && window_visible && page == Page::Logs && mode == LogsViewMode::Core
}

pub(crate) fn effective_auto_launch_enabled(
    snap: &gpui_proxy_app_service::AutoLaunchSnapshot,
) -> bool {
    snap.enabled && snap.matches_current_exe
}

pub(crate) fn stream_status_text(status: &StreamConnectionStatus) -> String {
    match status {
        StreamConnectionStatus::Disabled => "未启动".to_owned(),
        StreamConnectionStatus::WaitingForCore => "等待内核启动".to_owned(),
        StreamConnectionStatus::Connecting => "正在连接".to_owned(),
        StreamConnectionStatus::Connected => "已连接".to_owned(),
        StreamConnectionStatus::Reconnecting { attempt, .. } => {
            format!("重连中（第 {attempt} 次）")
        }
        StreamConnectionStatus::Closed { error } => error
            .as_ref()
            .map_or_else(|| "已断开".to_owned(), |err| format!("已断开：{err}")),
        StreamConnectionStatus::Cancelled => "已取消".to_owned(),
    }
}

fn auto_update_scheduler_text(snap: &AppSnapshot) -> String {
    let au = &snap.auto_update;
    let mut text = format!(
        "全局{} · 已完成 {} 次 · 失败 {} 次",
        if snap.settings.auto_update_subscriptions {
            "启用"
        } else {
            "停用"
        },
        au.completed_refreshes,
        au.failed_refreshes
    );
    if let Some(id) = &au.running_profile_id {
        text.push_str(&format!(" · 正在刷新 {id}"));
    }
    if let Some(err) = &au.last_error {
        text.push_str(&format!(" · 最近错误：{err}"));
    }
    text
}

fn auto_launch_status_text(status: &gpui_proxy_app_service::AutoLaunchSnapshot) -> String {
    if status.entry_present && !status.matches_current_exe {
        "自启注册表项指向其他路径，请重新开启以更新".to_owned()
    } else if status.enabled {
        "开机自启注册表项已通过回读验证（指向当前程序）".to_owned()
    } else {
        "关闭时不会写入开机自启项；开启后会自动写入并回读验证".to_owned()
    }
}

fn deep_link_status_text(status: &gpui_proxy_app_service::DeepLinkSnapshot) -> String {
    if status.registered && status.matches_current_exe {
        "clash:// 已指向当前程序；外部链接会进入确认对话框".to_owned()
    } else if status.registered {
        "clash:// 已注册但指向其他程序，可重新开启以修正".to_owned()
    } else {
        "开启后注册 clash://；外部请求一律需确认后才下载".to_owned()
    }
}

pub(crate) fn card() -> Div {
    div()
        .rounded_xl()
        .border_1()
        .border_color(rgb(theme::colors().border))
        .bg(rgb(theme::colors().surface))
        .shadow_md()
}

fn dot(color: u32) -> Div {
    div().size_2().flex_shrink_0().rounded_full().bg(rgb(color))
}

pub(crate) fn pill(text: impl Into<SharedString>, background: u32, foreground: u32) -> Div {
    let text = text.into();
    div()
        .h_flex()
        .flex_shrink_0()
        .items_center()
        .rounded_full()
        .border_1()
        .border_color(rgba(theme::colors().border_subtle))
        .bg(rgb(background))
        .px_2p5()
        .py_1()
        .text_xs()
        .font_medium()
        .text_color(rgb(foreground))
        .child(text)
}

pub(crate) fn label_caption(text: impl Into<SharedString>) -> Div {
    div()
        .text_xs()
        .font_medium()
        .text_color(rgb(theme::colors().muted_text))
        .child(text.into())
}

pub(crate) fn section_heading(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
) -> Div {
    let subtitle = subtitle.into();
    v_flex()
        .gap_1()
        .child(
            h_flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .w(px(3.))
                        .h(px(15.))
                        .rounded_full()
                        .bg(linear_gradient(
                            180.,
                            linear_color_stop(rgb(theme::colors().cyan), 0.),
                            linear_color_stop(rgb(theme::colors().violet), 1.),
                        )),
                )
                .child(
                    div()
                        .text_base()
                        .font_semibold()
                        .text_color(rgb(theme::colors().text))
                        .child(title.into()),
                ),
        )
        .when(!subtitle.is_empty(), |col| {
            col.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(subtitle),
            )
        })
}

fn card_top_accent(bg: impl Into<Fill>) -> Div {
    // GPUI's overflow_hidden() clips to a rectangular box rather than rounded_xl() (12px) corners,
    // so inset the top accent bar by px_3() (12px) to stay strictly within the flat top edge.
    div()
        .w_full()
        .px_3()
        .child(div().w_full().h(px(2.)).rounded_full().bg(bg))
}

pub(crate) fn stat_card_accent(
    title: impl Into<SharedString>,
    value: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    icon: IconName,
    accent: u32,
    accent_soft: u32,
) -> Div {
    card()
        .v_flex()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .child(card_top_accent(rgb(accent)))
        .child(
            v_flex()
                .flex_1()
                .gap_2p5()
                .p_4()
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(title.into()),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .size_7()
                                .rounded_lg()
                                .bg(rgb(accent_soft))
                                .child(Icon::new(icon).size_3p5().text_color(rgb(accent))),
                        ),
                )
                .child(
                    div()
                        .text_2xl()
                        .font_bold()
                        .text_color(rgb(theme::colors().text))
                        .child(value.into()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(detail.into()),
                ),
        )
}

fn overview_line(label: &'static str, value: String) -> AnyElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .text_xs()
                .flex_shrink_0()
                .text_color(rgb(theme::colors().muted_text))
                .child(label),
        )
        .child(
            div()
                .min_w_0()
                .text_xs()
                .font_medium()
                .text_ellipsis()
                .whitespace_nowrap()
                .text_color(rgb(theme::colors().text))
                .child(value),
        )
        .into_any_element()
}

pub(crate) fn labeled_input(
    input: &Entity<InputState>,
    id: &'static str,
    aria: &'static str,
    width: f32,
) -> AnyElement {
    v_flex()
        .w(px(width))
        .gap_1()
        .child(
            Input::new(input)
                .id(id)
                .aria_label(aria)
                .accessibility_id(id)
                .h(px(38.)),
        )
        .into_any_element()
}

pub(crate) fn setting_row(
    title: &'static str,
    description: impl Into<SharedString>,
    control: AnyElement,
    divider: bool,
) -> Div {
    let description = description.into();
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap_4()
        .px_5()
        .py_3p5()
        .when(divider, |this| {
            this.border_b_1().border_color(rgb(theme::colors().border))
        })
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_0p5()
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(rgb(theme::colors().text))
                        .child(title),
                )
                .when(!description.is_empty(), |col| {
                    col.child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(description),
                    )
                }),
        )
        .child(control)
}
