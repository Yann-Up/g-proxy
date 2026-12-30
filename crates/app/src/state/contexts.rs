use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

use core_manager::ShareLinkPreview;
use gpui_kit::component::input::{InputState, TextareaState};
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppSnapshot, ConnectionEntry, CoreLifecycleState, LogLine, LogSnapshot, MemorySnapshot,
    NotificationLevel, ProxiesSnapshot, ProxyMode, RuleEntry, TrafficSnapshot,
};

use crate::theme;

use crate::pages::connections::model::ConnectionNetworkFilter;
use crate::pages::connections::model::ConnectionSort;
use crate::pages::connections::traffic_chart::TrafficStats;
use crate::pages::connections::traffic_chart::traffic_stats;
use crate::pages::connections::traffic_chart::traffic_window_samples;
use crate::pages::logs::model::LogLevelFilter;
use crate::pages::logs::model::filter_log_indices;
use crate::pages::rules::model::RuleSort;
use crate::pages::settings::core_resources::CoreResourceStatus;
use crate::state::AppView;
use crate::state::CoreAction;
use crate::state::DelayProbeProgress;
use crate::state::LogEntry;
use crate::state::LogsViewMode;
use crate::state::MAX_UI_LOGS;
use crate::state::NodeDelayFilter;
use crate::state::Page;
use crate::state::PendingClose;
use crate::state::selection::NodeSelectionState;
use crate::tun;
use crate::tun::ElevationUiState;
use crate::tun::elevation::ElevatedServiceAction;
use crate::tun::elevation::ElevationLauncher;

pub(crate) struct ShellState {
    pub(crate) page: Page,
    pub(crate) status: String,
    pub(crate) status_level: NotificationLevel,
    pub(crate) action_error: Option<String>,
    pub(crate) theme_preset_path: std::path::PathBuf,
    pub(crate) nav_focus: FocusHandle,
    pub(crate) sidebar_collapsed: bool,
    pub(crate) theme_preset: theme::ThemePreset,
    pub(crate) theme_menu_open: bool,
    pub(crate) main_scroll_handle: ScrollHandle,
    pub(crate) copied_terminal_shell: Option<(crate::terminal_proxy::TerminalShell, u64)>,
    pub(crate) copied_terminal_seq: u64,
    pub(crate) copied_agent_status_seq: Option<u64>,
}

pub(crate) struct ProxiesState {
    pub(crate) filter: NodeDelayFilter,
    pub(crate) sort_order: crate::pages::proxies::model::ProxySortOrder,
    pub(crate) hide_timeout: bool,
    pub(crate) selected_group: Option<String>,
    pub(crate) testing_all: bool,
    pub(crate) delay_probe_progress: Option<DelayProbeProgress>,
    pub(crate) delay_probe_seq: u64,
    pub(crate) probe_target_override: Option<String>,
    pub(crate) probe_target_picker_open: bool,
    pub(crate) pending_mode: Option<ProxyMode>,
    pub(crate) pending_core_action: Option<CoreAction>,
    pub(crate) selection_state: NodeSelectionState,
    pub(crate) node_visible_indices: Arc<Vec<usize>>,
    pub(crate) node_cache_proxies: Option<Arc<ProxiesSnapshot>>,
    pub(crate) node_cache_group: Option<String>,
    pub(crate) node_cache_filter: NodeDelayFilter,
    pub(crate) node_cache_sort: crate::pages::proxies::model::ProxySortOrder,
    pub(crate) node_cache_hide_timeout: bool,
    pub(crate) node_cache_query: String,
    pub(crate) locate_anchor: Option<(String, String, ScrollAnchor)>,
    pub(crate) search_input: Entity<InputState>,
}

pub(crate) struct ConnectionsState {
    pub(crate) conn_search_input: Entity<InputState>,
    pub(crate) conn_process_input: Entity<InputState>,
    pub(crate) conn_query: String,
    pub(crate) conn_process_query: String,
    pub(crate) conn_ai_terminal_only: bool,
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
    pub(crate) traffic_paused: bool,
    pub(crate) traffic_display: TrafficSnapshot,
    pub(crate) traffic_stats_cache: TrafficStats,
    pub(crate) traffic_samples_cache: Arc<[(f64, f64)]>,
    pub(crate) traffic_focus: FocusHandle,
    pub(crate) memory_display: MemorySnapshot,
}

pub(crate) struct ProfilesState {
    pub(crate) subscription_error: Option<String>,
    pub(crate) profile_errors: HashMap<String, String>,
    pub(crate) activate_on_add: bool,
    pub(crate) confirm_delete: Option<String>,
    pub(crate) links_input: Entity<TextareaState>,
    pub(crate) links_name_input: Entity<InputState>,
    pub(crate) links_preview: Option<ShareLinkPreview>,
    pub(crate) links_error: Option<String>,
    pub(crate) links_import_summary: Option<String>,
    pub(crate) activate_links: bool,
    pub(crate) url_input: Entity<InputState>,
    pub(crate) name_input: Entity<InputState>,
    pub(crate) local_yaml_picker: Arc<dyn crate::pages::profiles::local_import::LocalYamlPicker>,
    pub(crate) activate_local_yaml: bool,
    pub(crate) local_yaml_error: Option<String>,
    pub(crate) edit_form: Option<crate::pages::profiles::edit_form::ProfileEditFormState>,
}

pub(crate) struct RulesState {
    pub(crate) rule_view_tab: crate::state::RuleViewTab,
    pub(crate) rule_search_input: Entity<InputState>,
    pub(crate) rule_query: String,
    pub(crate) rule_sort: RuleSort,
    pub(crate) rule_sort_asc: bool,
    pub(crate) rule_table_scroll: UniformListScrollHandle,
    pub(crate) rule_rows_cache: Arc<Vec<RuleEntry>>,
    pub(crate) rule_filtered_cache: Arc<Vec<usize>>,
}

pub(crate) struct LogsState {
    pub(crate) log_filter: Option<&'static str>,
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
    pub(crate) ui_logs: VecDeque<LogEntry>,
    pub(crate) diagnostic_export: crate::pages::logs::diagnostics::DiagnosticExportUiState,
    pub(crate) diagnostic_picker: Arc<dyn crate::pages::logs::diagnostics::DiagnosticSavePicker>,
}

pub(crate) struct SettingsState {
    pub(crate) active_tab: crate::state::SettingsTab,
    pub(crate) settings_error: Option<String>,
    pub(crate) settings_dirty: bool,
    pub(crate) settings_edit_seq: u64,
    pub(crate) custom_core_input: Entity<InputState>,
    pub(crate) custom_core_error: Option<String>,
    pub(crate) resource_status: CoreResourceStatus,
    pub(crate) resource_status_seq: u64,
    pub(crate) geo_panel: crate::pages::settings::core_resources::GeoUpdatePanelState,
    pub(crate) geo_proxy_policy: gpui_proxy_app_service::SubscriptionUpdatePolicy,
    pub(crate) app_update_checking: bool,
    pub(crate) app_update_result: Option<gpui_proxy_app_service::AppUpdateCheckResult>,
    pub(crate) app_update_error: Option<String>,
    pub(crate) auto_launch_read_seq: u64,
    pub(crate) mixed_port_input: Entity<InputState>,
    pub(crate) controller_port_input: Entity<InputState>,
    pub(crate) test_url_input: Entity<InputState>,
    pub(crate) test_timeout_input: Entity<InputState>,
    pub(crate) bypass_input: Entity<InputState>,
    pub(crate) fake_ip_filter_input: Entity<TextareaState>,
    pub(crate) upstream_dns_input: Entity<TextareaState>,
    pub(crate) fake_ip_flush_pending: bool,
    pub(crate) fake_ip_flush_message: Option<String>,
    pub(crate) lan: crate::pages::settings::lan::LanAddressState,
    pub(crate) lan_discovery: Arc<dyn gpui_proxy_platform::lan_ipv4::LanIpv4Discovery>,
    pub(crate) uwp_loopback: crate::state::uwp_loopback::UwpLoopbackUiState,
    pub(crate) uwp_search_input: Entity<InputState>,
    pub(crate) uwp_list_scroll: UniformListScrollHandle,
    pub(crate) backup_picker: Arc<dyn crate::pages::settings::backup::BackupFilePicker>,
    pub(crate) backup_op_seq: u64,
    pub(crate) backup_error: Option<String>,
    pub(crate) backup_last_result: Option<String>,
    pub(crate) toggle_hotkey_input: Entity<InputState>,
    pub(crate) cycle_hotkey_input: Entity<InputState>,
    pub(crate) hotkeys_dirty: bool,
    pub(crate) hotkeys_edit_seq: u64,
    pub(crate) hotkeys_op_seq: u64,
    pub(crate) hotkeys_error: Option<String>,
}

pub(crate) struct TunState {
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
}

pub(crate) struct DeepLinkModalState {
    pub(crate) deep_link_name_input: Entity<InputState>,
    pub(crate) deep_link_activate: bool,
    pub(crate) deep_link_busy: bool,
    pub(crate) deep_link_error: Option<String>,
}

pub(crate) struct LifecycleFlags {
    pub(crate) shutdown_in_progress: bool,
    pub(crate) exit_failed: bool,
    pub(crate) app_home_dir: std::path::PathBuf,
    pub(crate) core_dir: std::path::PathBuf,
    pub(crate) window_visible: bool,
    pub(crate) visibility_poll_paused: bool,
    pub(crate) visibility_poll_wake: async_channel::Sender<()>,
    pub(crate) last_notification_seq: u64,
    pub(crate) last_seen_core_state: CoreLifecycleState,
    pub(crate) close_to_tray_flag: Arc<AtomicBool>,
    pub(crate) exit_done_flag: Arc<AtomicBool>,
    pub(crate) started_at: Instant,
    pub(crate) first_render_logged: bool,
    #[cfg(feature = "frame-probe")]
    pub(crate) frame_probe: Option<Vec<Instant>>,
}

impl ShellState {
    pub(crate) fn new(theme_preset_path: std::path::PathBuf, cx: &mut Context<AppView>) -> Self {
        Self {
            page: Page::Proxies,
            status: "正在初始化界面状态，检查运行环境…".to_owned(),
            status_level: NotificationLevel::Info,
            action_error: None,
            theme_preset_path,
            nav_focus: cx.focus_handle(),
            sidebar_collapsed: false,
            theme_preset: theme::current_preset(),
            theme_menu_open: false,
            main_scroll_handle: ScrollHandle::new(),
            copied_terminal_shell: None,
            copied_terminal_seq: 0,
            copied_agent_status_seq: None,
        }
    }
}

impl ProxiesState {
    pub(crate) fn new(
        window: &mut Window,
        initial: &AppSnapshot,
        cx: &mut Context<AppView>,
    ) -> Self {
        let search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("输入节点名称或协议关键字"));
        let selected_group = initial
            .proxies
            .groups
            .first()
            .map(|group| group.name.clone());
        Self {
            filter: NodeDelayFilter::All,
            sort_order: crate::pages::proxies::model::ProxySortOrder::Default,
            hide_timeout: false,
            selected_group,
            testing_all: false,
            delay_probe_progress: None,
            delay_probe_seq: 0,
            probe_target_override: None,
            probe_target_picker_open: false,
            pending_mode: None,
            pending_core_action: None,
            selection_state: NodeSelectionState::default(),
            node_visible_indices: Arc::new(Vec::new()),
            node_cache_proxies: None,
            node_cache_group: None,
            node_cache_filter: NodeDelayFilter::All,
            node_cache_sort: crate::pages::proxies::model::ProxySortOrder::Default,
            node_cache_hide_timeout: false,
            node_cache_query: String::new(),
            locate_anchor: None,
            search_input,
        }
    }
}

impl ConnectionsState {
    pub(crate) fn new(
        window: &mut Window,
        initial: &AppSnapshot,
        initial_traffic: TrafficSnapshot,
        initial_memory: MemorySnapshot,
        cx: &mut Context<AppView>,
    ) -> Self {
        let conn_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("按域名、IP、进程、规则或出站链过滤")
        });
        let conn_process_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("按进程名过滤（如 chrome.exe）"));
        let initial_conn_rows = initial.connections.connections.clone();
        let initial_traffic_stats = traffic_stats(&initial_traffic.samples);
        let initial_traffic_samples = traffic_window_samples(&initial_traffic.samples);
        Self {
            conn_search_input,
            conn_process_input,
            conn_query: String::new(),
            conn_process_query: String::new(),
            conn_ai_terminal_only: false,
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
            traffic_paused: false,
            traffic_display: initial_traffic,
            traffic_stats_cache: initial_traffic_stats,
            traffic_samples_cache: initial_traffic_samples,
            traffic_focus: cx.focus_handle(),
            memory_display: initial_memory,
        }
    }
}

impl ProfilesState {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<AppView>) -> Self {
        let url_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("粘贴 http:// 或 https:// 订阅地址"));
        let name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("留空则使用订阅返回的名称"));
        let links_input = cx.new(|cx| {
            TextareaState::new(window, cx).placeholder(
                "每行粘贴一个分享链接（支持 ss://、vmess://、trojan://、vless://、hysteria2://、tuic://、socks5://、wireguard://）",
            )
        });
        let links_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("本地配置名称（默认：分享链接导入）")
        });
        Self {
            subscription_error: None,
            profile_errors: HashMap::new(),
            activate_on_add: true,
            confirm_delete: None,
            links_input,
            links_name_input,
            links_preview: None,
            links_error: None,
            links_import_summary: None,
            activate_links: true,
            url_input,
            name_input,
            local_yaml_picker: Arc::new(crate::pages::profiles::local_import::GpuiLocalYamlPicker),
            activate_local_yaml: true,
            local_yaml_error: None,
            edit_form: None,
        }
    }
}

impl RulesState {
    pub(crate) fn new(
        window: &mut Window,
        initial: &AppSnapshot,
        cx: &mut Context<AppView>,
    ) -> Self {
        let rule_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("按类型、匹配内容或目标策略过滤"));
        let initial_rule_rows = initial.rules.rules.clone();
        Self {
            rule_view_tab: crate::state::RuleViewTab::Rules,
            rule_search_input,
            rule_query: String::new(),
            rule_sort: RuleSort::Position,
            rule_sort_asc: true,
            rule_table_scroll: UniformListScrollHandle::new(),
            rule_rows_cache: Arc::new(initial_rule_rows),
            rule_filtered_cache: Arc::new(Vec::new()),
        }
    }
}

impl LogsState {
    pub(crate) fn new(
        initial_logs: LogSnapshot,
        window: &mut Window,
        cx: &mut Context<AppView>,
    ) -> Self {
        let log_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索内核日志正文"));
        let initial_log_entries = Arc::new(initial_logs.entries.clone());
        let initial_log_filtered =
            filter_log_indices(&initial_logs.entries, LogLevelFilter::All, "");
        Self {
            log_filter: None,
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
            ui_logs: VecDeque::with_capacity(MAX_UI_LOGS),
            diagnostic_export: Default::default(),
            diagnostic_picker: crate::pages::logs::diagnostics::default_diagnostic_picker(),
        }
    }
}

impl SettingsState {
    pub(crate) fn new(
        window: &mut Window,
        initial: &AppSnapshot,
        core_dir: &Path,
        cx: &mut Context<AppView>,
    ) -> Self {
        let mixed_port_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.settings.mixed_port.to_string())
        });
        let controller_port_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.settings.controller_port.to_string())
        });
        let test_url_input = cx
            .new(|cx| InputState::new(window, cx).default_value(initial.settings.test_url.clone()));
        let test_timeout_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.settings.test_timeout_ms.to_string())
        });
        let bypass_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.settings.system_proxy_bypass.clone())
        });
        let fake_ip_filter_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .default_value(initial.settings.custom_fake_ip_filter.join("\n"))
                .placeholder("每行一项，例如 nas.lan 或 +.stun.example.net")
        });
        let upstream_dns_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .default_value(initial.settings.upstream_dns.join("\n"))
                .placeholder(
                    "每行一项，例如 223.5.5.5 或 https://doh.pub/dns-query（留空用默认上游）",
                )
        });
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
        let toggle_hotkey_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(
                    initial
                        .settings
                        .global_hotkeys
                        .toggle_system_proxy
                        .clone()
                        .unwrap_or_default(),
                )
                .placeholder("留空禁用，例如 Ctrl+Shift+P")
        });
        let cycle_hotkey_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(
                    initial
                        .settings
                        .global_hotkeys
                        .cycle_proxy_mode
                        .clone()
                        .unwrap_or_default(),
                )
                .placeholder("留空禁用，例如 Ctrl+Shift+M")
        });
        let initial_env_core = std::env::var_os("GPUI_PROXY_CORE_PATH")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from);
        let resource_status = crate::pages::settings::core_resources::pending_core_resource_status(
            initial.settings.custom_core_path.as_deref(),
            initial_env_core.as_deref(),
            core_dir,
        );
        let uwp_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("搜索应用包名或显示名称，例如 Xbox、Store、XboxGamePass")
        });
        Self {
            active_tab: crate::state::SettingsTab::default(),
            settings_error: None,
            settings_dirty: false,
            settings_edit_seq: 0,
            custom_core_input,
            custom_core_error: None,
            resource_status,
            resource_status_seq: 0,
            geo_panel: Default::default(),
            geo_proxy_policy: gpui_proxy_app_service::SubscriptionUpdatePolicy::default(),
            app_update_checking: false,
            app_update_result: None,
            app_update_error: None,
            auto_launch_read_seq: 0,
            mixed_port_input,
            controller_port_input,
            test_url_input,
            test_timeout_input,
            bypass_input,
            fake_ip_filter_input,
            upstream_dns_input,
            fake_ip_flush_pending: false,
            fake_ip_flush_message: None,
            lan: crate::pages::settings::lan::LanAddressState::default(),
            lan_discovery: gpui_proxy_platform::lan_ipv4::default_lan_ipv4_discovery(),
            uwp_loopback: crate::state::uwp_loopback::UwpLoopbackUiState::new(),
            uwp_search_input,
            uwp_list_scroll: UniformListScrollHandle::new(),
            backup_picker: Arc::new(crate::pages::settings::backup::GpuiBackupFilePicker),
            backup_op_seq: 0,
            backup_error: None,
            backup_last_result: None,
            toggle_hotkey_input,
            cycle_hotkey_input,
            hotkeys_dirty: false,
            hotkeys_edit_seq: 0,
            hotkeys_op_seq: 0,
            hotkeys_error: None,
        }
    }
}

impl TunState {
    pub(crate) fn new(cx: &mut Context<AppView>) -> Self {
        Self {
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
        }
    }
}

impl DeepLinkModalState {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<AppView>) -> Self {
        let deep_link_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("订阅名称（可选，留空自动命名）"));
        Self {
            deep_link_name_input,
            deep_link_activate: true,
            deep_link_busy: false,
            deep_link_error: None,
        }
    }
}

impl LifecycleFlags {
    pub(crate) fn new(
        window: &mut Window,
        close_to_tray_flag: Arc<AtomicBool>,
        exit_done_flag: Arc<AtomicBool>,
        visibility_poll_wake: async_channel::Sender<()>,
        app_home_dir: std::path::PathBuf,
        started_at: Instant,
        initial: &AppSnapshot,
    ) -> Self {
        let core_dir = gpui_proxy_app_service::default_core_data_dir();
        let initial_window_visible = crate::platform_window::is_presentable(window);
        let initial_notification_seq = initial.last_notification.as_ref().map_or(0, |n| n.seq);
        let initial_core_state = initial.core.state;
        Self {
            shutdown_in_progress: false,
            exit_failed: false,
            app_home_dir,
            core_dir,
            window_visible: initial_window_visible,
            visibility_poll_paused: false,
            visibility_poll_wake,
            last_notification_seq: initial_notification_seq,
            last_seen_core_state: initial_core_state,
            close_to_tray_flag,
            exit_done_flag,
            started_at,
            first_render_logged: false,
            #[cfg(feature = "frame-probe")]
            frame_probe: if std::env::var("GPUI_PROXY_FRAME_PROBE").ok().as_deref() == Some("1") {
                Some(Vec::with_capacity(8192))
            } else {
                None
            },
        }
    }
}

pub(crate) fn resolve_app_home_dir() -> std::path::PathBuf {
    crate::app_data_root_for_mode(crate::sandbox_mode_enabled())
}
