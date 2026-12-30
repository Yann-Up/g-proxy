use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui_kit::component::input::InputState;
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppSnapshot, CoreLifecycleState, NotificationLevel, ProxyMode, StreamConnectionStatus,
    SystemProxyOwnership,
};

use crate::theme;

use crate::state::LogsViewMode;
use crate::state::Page;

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
    pub(crate) unit: &'static str,
    pub(crate) caption: &'static str,
    pub(crate) badge_label: &'static str,
    pub(crate) badge_bg: u32,
    pub(crate) summary: &'static str,
    pub(crate) quality_percent: u8,
    pub(crate) color: u32,
}

pub(crate) fn overview_delay_presentation(
    delay_ms: Option<u32>,
    tested: bool,
) -> OverviewDelayPresentation {
    let colors = theme::colors();
    match delay_ms {
        Some(ms) if ms < 150 => OverviewDelayPresentation {
            value: ms.to_string(),
            unit: "ms",
            caption: "ms 延迟",
            badge_label: "极速",
            badge_bg: colors.accent_soft,
            summary: "连接极速流畅",
            quality_percent: if ms < 80 { 94 } else { 80 },
            color: colors.accent_text,
        },
        Some(ms) if ms < 300 => OverviewDelayPresentation {
            value: ms.to_string(),
            unit: "ms",
            caption: "ms 延迟",
            badge_label: "良好",
            badge_bg: colors.cyan_soft,
            summary: "连接稳定良好",
            quality_percent: 62,
            color: colors.cyan_text,
        },
        Some(ms) if ms < 800 => OverviewDelayPresentation {
            value: ms.to_string(),
            unit: "ms",
            caption: "ms 延迟",
            badge_label: "一般",
            badge_bg: colors.warning_soft,
            summary: "延迟略高",
            quality_percent: 38,
            color: colors.warning,
        },
        Some(ms) => OverviewDelayPresentation {
            value: ms.to_string(),
            unit: "ms",
            caption: "ms 延迟",
            badge_label: "较慢",
            badge_bg: colors.warning_soft,
            summary: "延迟偏高 · 可切换",
            quality_percent: 18,
            color: colors.warning,
        },
        None if tested => OverviewDelayPresentation {
            value: "—".to_owned(),
            unit: "无响应",
            caption: "超时",
            badge_label: "超时",
            badge_bg: colors.danger_soft,
            summary: "测试超时 · 建议切换",
            quality_percent: 10,
            color: colors.danger,
        },
        None => OverviewDelayPresentation {
            value: "—".to_owned(),
            unit: "ms",
            caption: "尚未测速",
            badge_label: "未测",
            badge_bg: colors.surface_subtle,
            summary: "尚未测速",
            quality_percent: 0,
            color: colors.muted_text,
        },
    }
}

pub(crate) fn sync_input_value(
    input: &Entity<InputState>,
    target: &str,
    window: &mut Window,
    app: &mut App,
) {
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

pub(crate) fn validate_delay_timeout_ms(raw: &str) -> Result<u32, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("超时时间不能为空");
    }
    let ms = trimmed
        .parse::<u32>()
        .map_err(|_| "超时时间必须是 100-120000 之间的整数（毫秒）")?;
    if !(gpui_proxy_app_service::MIN_TEST_TIMEOUT_MS..=gpui_proxy_app_service::MAX_TEST_TIMEOUT_MS)
        .contains(&ms)
    {
        return Err("超时时间必须在 100-120000 毫秒之间");
    }
    Ok(ms)
}

pub(crate) fn log_level_tag(level: NotificationLevel) -> &'static str {
    match level {
        NotificationLevel::Warning => "WARN",
        NotificationLevel::Error => "ERROR",
        _ => "INFO",
    }
}

pub(crate) fn status_badge_label(level: NotificationLevel) -> &'static str {
    match level {
        NotificationLevel::Info => crate::i18n::tr("提示", "Info"),
        NotificationLevel::Success => crate::i18n::tr("成功", "Done"),
        NotificationLevel::Warning => crate::i18n::tr("警告", "Warn"),
        NotificationLevel::Error => crate::i18n::tr("错误", "Error"),
    }
}

pub(crate) fn mode_label(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::Rule => crate::i18n::tr("规则", "Rule"),
        ProxyMode::Global => crate::i18n::tr("全局", "Global"),
        ProxyMode::Direct => crate::i18n::tr("直连", "Direct"),
    }
}

pub(crate) fn mode_description(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::Rule => crate::i18n::tr(
            "按分流规则自动选择出站线路",
            "Route traffic automatically by rules",
        ),
        ProxyMode::Global => crate::i18n::tr(
            "所有流量统一使用当前代理节点",
            "Route all traffic through the selected proxy",
        ),
        ProxyMode::Direct => crate::i18n::tr(
            "所有流量绕过代理直接连接",
            "Bypass proxy and connect directly",
        ),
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

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64
}

pub(crate) fn utc_hms_now() -> String {
    let secs = unix_now().rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub(crate) fn format_relative_time(timestamp: i64) -> String {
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

pub(crate) fn format_delay_age(timestamp: i64) -> String {
    let diff = unix_now().saturating_sub(timestamp);
    if diff < 60 {
        "刚刚".to_owned()
    } else if diff < 3600 {
        format!("{} 分钟前", diff / 60)
    } else if diff < 86_400 {
        format!("{} 小时前", diff / 3600)
    } else {
        format!("{} 天前", diff / 86_400)
    }
}

pub(crate) fn format_expire_time(timestamp: i64) -> String {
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

pub(crate) fn auto_update_scheduler_text(snap: &AppSnapshot) -> String {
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

pub(crate) fn auto_launch_status_text(
    status: &gpui_proxy_app_service::AutoLaunchSnapshot,
) -> String {
    if status.entry_present && !status.matches_current_exe {
        "自启注册表项指向其他路径，请重新开启以更新".to_owned()
    } else if status.enabled {
        "开机自启注册表项已通过回读验证（指向当前程序）".to_owned()
    } else {
        "关闭时不会写入开机自启项；开启后会自动写入并回读验证".to_owned()
    }
}

pub(crate) fn deep_link_status_text(status: &gpui_proxy_app_service::DeepLinkSnapshot) -> String {
    if status.registered && status.matches_current_exe {
        "clash:// 已指向当前程序；外部链接会进入确认对话框".to_owned()
    } else if status.registered {
        "clash:// 已注册但指向其他程序，可重新开启以修正".to_owned()
    } else {
        "开启后注册 clash://；外部请求一律需确认后才下载".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::validate_delay_timeout_ms;

    #[test]
    fn delay_timeout_validation_enforces_bounds() {
        assert_eq!(validate_delay_timeout_ms("100"), Ok(100));
        assert_eq!(validate_delay_timeout_ms("5000"), Ok(5000));
        assert_eq!(validate_delay_timeout_ms(" 120000 "), Ok(120_000));
        assert!(validate_delay_timeout_ms("").is_err());
        assert!(validate_delay_timeout_ms("99").is_err());
        assert!(validate_delay_timeout_ms("120001").is_err());
        assert!(validate_delay_timeout_ms("abc").is_err());
    }
}
