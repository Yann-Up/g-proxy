use gpui_kit::Context;
use gpui_proxy_app_service::{
    AppError, AppErrorKind, NotificationLevel, ProviderActionReport, ProviderUsageSnapshot,
};

use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::state::formatting::{format_bytes, format_expire_time, format_relative_time};

pub(crate) const PROVIDER_UI_ROW_CAP: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProviderUiAction {
    RefreshProxy(String),
    RefreshAllProxy,
    HealthcheckProxy(String),
    HealthcheckAllProxy,
    RefreshRule(String),
    RefreshAllRule,
}

impl ProviderUiAction {
    pub(crate) fn busy_op(&self) -> BusyOp {
        match self {
            Self::RefreshProxy(name) => BusyOp::ProviderRefresh(format!("proxy:{name}")),
            Self::HealthcheckProxy(name) => BusyOp::ProviderHealthcheck(name.clone()),
            Self::RefreshAllProxy => BusyOp::RefreshAllProxyProviders,
            Self::HealthcheckAllProxy => BusyOp::HealthcheckAllProxyProviders,
            Self::RefreshRule(name) => BusyOp::ProviderRefresh(format!("rule:{name}")),
            Self::RefreshAllRule => BusyOp::RefreshAllRuleProviders,
        }
    }

    pub(crate) fn verb(&self) -> &'static str {
        match self {
            Self::RefreshProxy(_) | Self::RefreshAllProxy => "代理集合刷新",
            Self::HealthcheckProxy(_) | Self::HealthcheckAllProxy => "代理集合健康检查",
            Self::RefreshRule(_) | Self::RefreshAllRule => "规则集合刷新",
        }
    }

    pub(crate) fn pending_text(&self) -> String {
        match self {
            Self::RefreshProxy(name) => format!("正在刷新代理集合「{name}」…"),
            Self::RefreshAllProxy => "正在刷新全部代理集合…".to_string(),
            Self::HealthcheckProxy(name) => format!("正在对代理集合「{name}」执行健康检查…"),
            Self::HealthcheckAllProxy => "正在对全部代理集合执行健康检查…".to_string(),
            Self::RefreshRule(name) => format!("正在刷新规则集合「{name}」…"),
            Self::RefreshAllRule => "正在刷新全部规则集合…".to_string(),
        }
    }

    pub(crate) async fn run(
        self,
        actor: &gpui_proxy_app_service::AppActorHandle,
    ) -> Result<ProviderActionReport, AppError> {
        match self {
            Self::RefreshProxy(name) => actor.refresh_proxy_provider(&name).await,
            Self::RefreshAllProxy => actor.refresh_all_proxy_providers().await,
            Self::HealthcheckProxy(name) => actor.healthcheck_proxy_provider(&name).await,
            Self::HealthcheckAllProxy => actor.healthcheck_all_proxy_providers().await,
            Self::RefreshRule(name) => actor.refresh_rule_provider(&name).await,
            Self::RefreshAllRule => actor.refresh_all_rule_providers().await,
        }
    }
}

pub(crate) fn format_provider_usage(usage: Option<&ProviderUsageSnapshot>) -> String {
    let Some(u) = usage else {
        return "流量用量未知".to_string();
    };
    let positive_total = u.total.filter(|t| *t > 0);
    match (u.used_bytes(), positive_total) {
        (Some(used), Some(total)) => {
            format!("已用 {} / {}", format_bytes(used), format_bytes(total))
        }
        (Some(used), None) => format!("已用 {}（总量未知）", format_bytes(used)),
        (None, Some(total)) => format!("已用未知（总量 {}）", format_bytes(total)),
        (None, None) => "流量用量未知".to_string(),
    }
}

pub(crate) fn format_provider_expire(usage: Option<&ProviderUsageSnapshot>) -> String {
    usage
        .and_then(|u| u.expire_unix)
        .map(format_expire_time)
        .unwrap_or_else(|| "到期时间未知".to_string())
}

pub(crate) fn format_provider_updated(updated_unix: Option<i64>) -> String {
    updated_unix
        .map(format_relative_time)
        .unwrap_or_else(|| "更新时间未知".to_string())
}

pub(crate) fn rule_behavior_label(behavior: &str) -> String {
    if behavior.eq_ignore_ascii_case("domain") {
        "域名行为".to_string()
    } else if behavior.eq_ignore_ascii_case("ipcidr") {
        "IP 段行为".to_string()
    } else if behavior.eq_ignore_ascii_case("classical") {
        "混合行为".to_string()
    } else if behavior.is_empty() {
        "未知行为".to_string()
    } else {
        format!("行为 {behavior}")
    }
}

pub(crate) fn provider_report_notice(
    report: &ProviderActionReport,
    current_gen: Option<&str>,
    verb: &str,
) -> (String, NotificationLevel) {
    if current_gen != Some(report.core_generation.as_str()) {
        return (
            format!("内核实例已变更，已忽略过期的{verb}结果"),
            NotificationLevel::Warning,
        );
    }
    if report.items.is_empty() {
        return (
            format!("{verb}：当前没有可处理的集合"),
            NotificationLevel::Info,
        );
    }
    if report.all_succeeded() {
        return (
            format!("{verb}完成：成功 {} 个", report.succeeded_count),
            NotificationLevel::Success,
        );
    }
    let first_issue = report
        .items
        .iter()
        .find(|i| i.status != gpui_proxy_app_service::ProviderActionStatus::Succeeded);
    let detail = first_issue
        .map(|item| {
            let reason = item.message.as_deref().unwrap_or("未知原因");
            format!("；{}：{}", item.name, reason)
        })
        .unwrap_or_default();
    (
        format!(
            "{verb}部分完成：成功 {} 个，失败 {} 个，不支持 {} 个{detail}",
            report.succeeded_count, report.failed_count, report.unsupported_count
        ),
        NotificationLevel::Warning,
    )
}

pub(crate) fn provider_action_error_notice(
    prefix: &str,
    err: &AppError,
) -> (String, NotificationLevel) {
    match err.kind {
        AppErrorKind::ProviderStaleGeneration => (
            format!("内核实例或宿主已变更，已忽略过期的{prefix}结果"),
            NotificationLevel::Warning,
        ),
        AppErrorKind::ProviderCapabilityUnsupported | AppErrorKind::QueueFull => (
            format!("{prefix}未完成：{}", err.message),
            NotificationLevel::Warning,
        ),
        AppErrorKind::CoreNotRunning => (
            format!("{prefix}未完成：{}", err.message),
            NotificationLevel::Warning,
        ),
        _ => (
            format!("{prefix}失败：{}", err.message),
            NotificationLevel::Error,
        ),
    }
}

impl AppView {
    pub(crate) fn proxy_row_refresh_busy(&self, name: &str) -> bool {
        let key = format!("proxy:{name}");
        self.busy
            .ops
            .contains(&BusyOp::ProviderRefresh(key.clone()))
            || self.busy.ops.contains(&BusyOp::RefreshAllProxyProviders)
            || self
                .snapshot
                .busy
                .refreshing_proxy_providers
                .iter()
                .any(|n| n == name || n == &key)
            || self.snapshot.busy.refresh_all_proxy_providers
    }

    pub(crate) fn proxy_row_hc_busy(&self, name: &str) -> bool {
        self.busy
            .ops
            .contains(&BusyOp::ProviderHealthcheck(name.to_string()))
            || self
                .busy
                .ops
                .contains(&BusyOp::HealthcheckAllProxyProviders)
            || self
                .snapshot
                .busy
                .healthcheck_proxy_providers
                .contains(name)
            || self.snapshot.busy.healthcheck_all_proxy_providers
    }

    pub(crate) fn proxy_batch_refresh_busy(&self) -> bool {
        self.busy.ops.contains(&BusyOp::RefreshAllProxyProviders)
            || self.snapshot.busy.refresh_all_proxy_providers
    }

    pub(crate) fn proxy_batch_hc_busy(&self) -> bool {
        self.busy
            .ops
            .contains(&BusyOp::HealthcheckAllProxyProviders)
            || self.snapshot.busy.healthcheck_all_proxy_providers
    }

    pub(crate) fn rule_row_refresh_busy(&self, name: &str) -> bool {
        let key = format!("rule:{name}");
        self.busy
            .ops
            .contains(&BusyOp::ProviderRefresh(key.clone()))
            || self.busy.ops.contains(&BusyOp::RefreshAllRuleProviders)
            || self.snapshot.busy.refreshing_rule_providers.contains(name)
            || self.snapshot.busy.refresh_all_rule_providers
    }

    pub(crate) fn rule_batch_refresh_busy(&self) -> bool {
        self.busy.ops.contains(&BusyOp::RefreshAllRuleProviders)
            || self.snapshot.busy.refresh_all_rule_providers
    }

    pub(crate) fn providers_fetch_busy(&self) -> bool {
        self.busy.ops.contains(&BusyOp::FetchProviders) || self.snapshot.busy.fetching_providers
    }

    pub(crate) fn run_provider_ui_action(
        &mut self,
        action: ProviderUiAction,
        cx: &mut Context<Self>,
    ) {
        if !self.snapshot.core.is_running() {
            self.apply_status(
                "内核未运行，无法执行集合操作".to_string(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let busy_op = action.busy_op();
        if self.busy.ops.contains(&busy_op) {
            return;
        }
        let verb = action.verb();
        self.busy.ops.insert(busy_op.clone());
        self.shell.status = action.pending_text();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = action.run(&actor).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&busy_op);
                match result {
                    Ok(report) => {
                        let (msg, level) = provider_report_notice(
                            &report,
                            this.snapshot.core.core_generation.as_deref(),
                            verb,
                        );
                        this.apply_status(msg, level, cx);
                    }
                    Err(err) => {
                        let (msg, level) = provider_action_error_notice(verb, &err);
                        this.apply_status(msg, level, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn fetch_providers_snapshot(&mut self, cx: &mut Context<Self>) {
        if !self.snapshot.core.is_running() || self.providers_fetch_busy() {
            return;
        }
        self.busy.ops.insert(BusyOp::FetchProviders);
        self.shell.status = "正在读取代理与规则集合列表…".to_string();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.fetch_providers().await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::FetchProviders);
                match result {
                    Ok(snap) => {
                        let current_gen = this.snapshot.core.core_generation.clone();
                        if snap.core_generation.is_none() || snap.core_generation != current_gen {
                            this.apply_status(
                                "内核实例已变更，已忽略过期的集合列表结果".to_string(),
                                NotificationLevel::Warning,
                                cx,
                            );
                        } else {
                            let partial_error =
                                snap.proxy_last_error.is_some() || snap.rule_last_error.is_some();
                            let rule_note = snap
                                .rule_last_error
                                .as_deref()
                                .map(|e| format!("；规则集合提示：{e}"))
                                .unwrap_or_default();
                            this.apply_status(
                                format!(
                                    "已读取集合列表：代理集合 {} 个，规则集合 {} 个{rule_note}",
                                    snap.proxy_total_count, snap.rule_total_count
                                ),
                                if partial_error {
                                    NotificationLevel::Warning
                                } else {
                                    NotificationLevel::Success
                                },
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        let (msg, level) = provider_action_error_notice("读取集合列表", &err);
                        this.apply_status(msg, level, cx);
                    }
                }
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ProviderUiAction, format_provider_expire, format_provider_updated, format_provider_usage,
        provider_action_error_notice, provider_report_notice, rule_behavior_label,
    };
    use gpui_proxy_app_service::{
        AppError, AppErrorKind, NotificationLevel, ProviderActionItemResult, ProviderActionReport,
        ProviderActionStatus, ProviderKind, ProviderOperation, ProviderUsageSnapshot,
    };
    use std::collections::BTreeSet;

    fn report(core_gen: &str, items: Vec<ProviderActionItemResult>) -> ProviderActionReport {
        let succeeded_count = items
            .iter()
            .filter(|i| i.status == ProviderActionStatus::Succeeded)
            .count();
        let failed_count = items
            .iter()
            .filter(|i| i.status == ProviderActionStatus::Failed)
            .count();
        let unsupported_count = items
            .iter()
            .filter(|i| i.status == ProviderActionStatus::Unsupported)
            .count();
        ProviderActionReport {
            operation: ProviderOperation::Refresh,
            core_generation: core_gen.to_string(),
            op_seq: 1,
            items,
            succeeded_count,
            failed_count,
            unsupported_count,
        }
    }

    fn item(name: &str, status: ProviderActionStatus) -> ProviderActionItemResult {
        ProviderActionItemResult {
            kind: ProviderKind::Proxy,
            name: name.to_string(),
            status,
            error_kind: None,
            message: (status != ProviderActionStatus::Succeeded)
                .then(|| "模拟失败原因".to_string()),
        }
    }

    #[test]
    fn missing_usage_and_expiry_are_unknown_not_zero() {
        assert_eq!(format_provider_usage(None), "流量用量未知");
        assert_eq!(format_provider_expire(None), "到期时间未知");
        let only_upload = ProviderUsageSnapshot {
            upload: Some(0),
            download: None,
            total: None,
            expire_unix: None,
        };
        assert_eq!(
            format_provider_usage(Some(&only_upload)),
            "已用 0 B（总量未知）"
        );
        assert_eq!(format_provider_expire(Some(&only_upload)), "到期时间未知");

        let full = ProviderUsageSnapshot {
            upload: Some(1024),
            download: Some(1024),
            total: Some(10 * 1024 * 1024),
            expire_unix: Some(4_000_000_000),
        };
        assert_eq!(format_provider_usage(Some(&full)), "已用 2.0 KB / 10.0 MB");
        assert_ne!(format_provider_expire(Some(&full)), "到期时间未知");

        assert_eq!(format_provider_updated(None), "更新时间未知");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_800_000_000);
        assert_eq!(format_provider_updated(Some(now)), "刚刚更新");
    }

    #[test]
    fn labels_and_busy_keys_are_distinct_and_chinese() {
        assert_eq!(rule_behavior_label("Domain"), "域名行为");
        assert_eq!(rule_behavior_label("IPCIDR"), "IP 段行为");
        assert_eq!(rule_behavior_label("Classical"), "混合行为");
        assert_eq!(rule_behavior_label(""), "未知行为");

        let p = ProviderUiAction::RefreshProxy("x".to_string());
        let r = ProviderUiAction::RefreshRule("x".to_string());
        assert_ne!(p.busy_op(), r.busy_op());
        assert!(p.pending_text().contains("代理集合"));
        assert!(r.pending_text().contains("规则集合"));
        assert!(!BTreeSet::from([p.busy_op(), r.busy_op()]).is_empty());
    }

    #[test]
    fn report_notice_rejects_stale_and_reports_partial_truthfully() {
        let stale = provider_report_notice(
            &report("gen-old", vec![item("a", ProviderActionStatus::Succeeded)]),
            Some("gen-new"),
            "代理集合刷新",
        );
        assert_eq!(stale.1, NotificationLevel::Warning);
        assert!(stale.0.contains("已忽略过期"));

        let partial = provider_report_notice(
            &report(
                "gen-1",
                vec![
                    item("ok-prov", ProviderActionStatus::Succeeded),
                    item("bad-prov", ProviderActionStatus::Failed),
                    item("no-prov", ProviderActionStatus::Unsupported),
                ],
            ),
            Some("gen-1"),
            "代理集合刷新",
        );
        assert_eq!(partial.1, NotificationLevel::Warning);
        for part in [
            "成功 1 个",
            "失败 1 个",
            "不支持 1 个",
            "bad-prov",
            "模拟失败原因",
        ] {
            assert!(partial.0.contains(part), "missing {part} in {}", partial.0);
        }

        let ok = provider_report_notice(
            &report("gen-1", vec![item("a", ProviderActionStatus::Succeeded)]),
            Some("gen-1"),
            "代理集合刷新",
        );
        assert_eq!(ok.1, NotificationLevel::Success);

        let empty =
            provider_report_notice(&report("gen-1", Vec::new()), Some("gen-1"), "代理集合刷新");
        assert_eq!(empty.1, NotificationLevel::Info);

        let (unsupported_msg, unsupported_level) = provider_action_error_notice(
            "规则集合健康检查",
            &AppError::new(
                AppErrorKind::ProviderCapabilityUnsupported,
                "规则集合不支持健康检查",
            ),
        );
        assert_eq!(unsupported_level, NotificationLevel::Warning);
        assert!(unsupported_msg.contains("不支持健康检查"));
    }
}
