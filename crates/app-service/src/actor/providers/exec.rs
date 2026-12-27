use std::collections::BTreeMap;
use std::sync::Arc;

use core_api::{
    ProxyProviderInfo, ProxyProvidersResponse, RuleProviderInfo, RuleProvidersResponse,
};
use tokio::task::JoinSet;

use crate::backend::CoreBackend;
use crate::snapshot::bounded_field;

use super::*;

pub(super) const PROVIDER_BATCH_CONCURRENCY: usize = 4;
const MAX_PROVIDER_NAME_CHARS: usize = 512;

pub(crate) fn is_provider_command(command: &AppCommand) -> bool {
    matches!(
        command,
        AppCommand::FetchProviders
            | AppCommand::RefreshProxyProvider { .. }
            | AppCommand::RefreshAllProxyProviders
            | AppCommand::RefreshRuleProvider { .. }
            | AppCommand::RefreshAllRuleProviders
            | AppCommand::HealthCheckProxyProvider { .. }
            | AppCommand::HealthCheckAllProxyProviders
            | AppCommand::HealthCheckRuleProvider { .. }
    )
}

pub(crate) fn provider_duplicate_key(command: &AppCommand) -> Option<String> {
    if is_provider_command(command) {
        command.coalesce_key()
    } else {
        None
    }
}

pub(crate) fn apply_provider_busy(command: &AppCommand, busy: &mut BusySnapshot, active: bool) {
    match command {
        AppCommand::FetchProviders => busy.fetching_providers = active,
        AppCommand::RefreshProxyProvider { name } => {
            if active {
                busy.refreshing_proxy_providers.insert(name.clone());
            } else {
                busy.refreshing_proxy_providers.remove(name);
            }
        }
        AppCommand::RefreshRuleProvider { name } => {
            if active {
                busy.refreshing_rule_providers.insert(name.clone());
            } else {
                busy.refreshing_rule_providers.remove(name);
            }
        }
        AppCommand::HealthCheckProxyProvider { name } => {
            if active {
                busy.healthcheck_proxy_providers.insert(name.clone());
            } else {
                busy.healthcheck_proxy_providers.remove(name);
            }
        }
        AppCommand::RefreshAllProxyProviders => busy.refresh_all_proxy_providers = active,
        AppCommand::RefreshAllRuleProviders => busy.refresh_all_rule_providers = active,
        AppCommand::HealthCheckAllProxyProviders => busy.healthcheck_all_proxy_providers = active,
        _ => {}
    }
}

pub(super) fn validate_provider_name(name: &str) -> Result<(), AppError> {
    if name.trim().is_empty()
        || name == "."
        || name == ".."
        || name.chars().count() > MAX_PROVIDER_NAME_CHARS
    {
        return Err(AppError::new(
            AppErrorKind::SettingsInvalid,
            "集合名称不能为空、不能为 . 或 ..，且长度不能超过 512 字符",
        ));
    }
    Ok(())
}

pub(super) fn provider_name_label(name: &str) -> String {
    bounded_field(name, 256)
}

pub(super) fn stale_provider_error() -> AppError {
    AppError::new(
        AppErrorKind::ProviderStaleGeneration,
        "内核实例或宿主已变更，已丢弃过期的集合操作结果",
    )
}

pub(super) fn rfc3339_unix_seconds(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || !matches!(b.get(10), Some(b'T' | b't' | b' '))
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return None;
    }
    let digits = |slice: &[u8]| -> Option<i64> {
        if slice.is_empty() || !slice.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        slice.iter().try_fold(0i64, |acc, c| {
            acc.checked_mul(10)?.checked_add(i64::from(c - b'0'))
        })
    };
    let year = digits(&b[0..4])?;
    let month = digits(&b[5..7])?;
    let day = digits(&b[8..10])?;
    let hour = digits(&b[11..13])?;
    let minute = digits(&b[14..16])?;
    let second = digits(&b[17..19])?;
    if !(1..=12).contains(&month) || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > days_in_month {
        return None;
    }
    let rest = &s[19..];
    let tz = if let Some(tz_part) = rest.strip_prefix('.') {
        let split = tz_part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(tz_part.len());
        if split == 0 {
            return None;
        }
        &tz_part[split..]
    } else {
        rest
    };
    let offset_secs = if tz == "Z" || tz == "z" {
        0i64
    } else if tz.len() == 6 && matches!(tz.as_bytes()[0], b'+' | b'-') && tz.as_bytes()[3] == b':' {
        let oh = digits(&tz.as_bytes()[1..3])?;
        let om = digits(&tz.as_bytes()[4..6])?;
        if oh > 23 || om > 59 {
            return None;
        }
        let sign = if tz.as_bytes()[0] == b'+' { 1 } else { -1 };
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let m_prime = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    if secs > 0 { Some(secs) } else { None }
}

fn subscription_usage(info: &ProxyProviderInfo) -> Option<ProviderUsageSnapshot> {
    let si = info.subscription_info.as_ref()?;
    let upload = si.upload.and_then(|v| u64::try_from(v).ok());
    let download = si.download.and_then(|v| u64::try_from(v).ok());
    let total = si.total.and_then(|v| u64::try_from(v).ok());
    let expire_unix = si
        .expire
        .and_then(|v| u64::try_from(v).ok())
        .filter(|v| *v > 0 && *v <= i64::MAX as u64)
        .map(|v| v as i64);
    if upload.is_none() && download.is_none() && total.is_none() && expire_unix.is_none() {
        None
    } else {
        Some(ProviderUsageSnapshot {
            upload,
            download,
            total,
            expire_unix,
        })
    }
}

fn proxy_entry(key: &str, info: &ProxyProviderInfo) -> ProxyProviderEntry {
    ProxyProviderEntry {
        name: bounded_field(key, MAX_PROVIDER_NAME_CHARS),
        vehicle_type: bounded_field(&info.vehicle_type, 32),
        node_count: info.proxies.len(),
        usage: subscription_usage(info),
        updated_unix: rfc3339_unix_seconds(&info.updated_at),
        healthcheck_supported: true,
    }
}

fn rule_entry(key: &str, info: &RuleProviderInfo) -> RuleProviderEntry {
    RuleProviderEntry {
        name: bounded_field(key, MAX_PROVIDER_NAME_CHARS),
        vehicle_type: bounded_field(&info.vehicle_type, 32),
        behavior: bounded_field(&info.behavior, 32),
        format: bounded_field(&info.format, 32),
        rule_count: info.rule_count,
        updated_unix: rfc3339_unix_seconds(&info.updated_at),
        refresh_supported: true,
        healthcheck_supported: false,
    }
}

pub(super) fn apply_proxy_ok(
    snap: &mut ProvidersSnapshot,
    response: ProxyProvidersResponse,
    limit: usize,
) {
    snap.proxy_total_count = response.providers.len();
    snap.proxy_truncated = snap.proxy_total_count > limit;
    snap.proxy_providers = response
        .providers
        .iter()
        .take(limit)
        .map(|(k, v)| proxy_entry(k, v))
        .collect();
    snap.proxy_last_error = None;
}

pub(super) fn apply_rule_ok(
    snap: &mut ProvidersSnapshot,
    response: RuleProvidersResponse,
    limit: usize,
) {
    snap.rule_total_count = response.providers.len();
    snap.rule_truncated = snap.rule_total_count > limit;
    snap.rule_providers = response
        .providers
        .iter()
        .take(limit)
        .map(|(k, v)| rule_entry(k, v))
        .collect();
    snap.rule_last_error = None;
}

pub(super) fn apply_post_proxy(
    snap: &mut ProvidersSnapshot,
    pre: Option<ProxyProvidersResponse>,
    post: Option<Result<ProxyProvidersResponse, AppError>>,
    limit: usize,
) {
    match post {
        Some(Ok(resp)) => apply_proxy_ok(snap, resp, limit),
        Some(Err(err)) => {
            if let Some(pre_resp) = pre {
                apply_proxy_ok(snap, pre_resp, limit);
            }
            snap.proxy_last_error = Some(err.message);
        }
        None => {
            if let Some(pre_resp) = pre {
                apply_proxy_ok(snap, pre_resp, limit);
            }
        }
    }
}

pub(super) fn apply_post_rule(
    snap: &mut ProvidersSnapshot,
    pre: Option<RuleProvidersResponse>,
    post: Option<Result<RuleProvidersResponse, AppError>>,
    limit: usize,
) {
    match post {
        Some(Ok(resp)) => apply_rule_ok(snap, resp, limit),
        Some(Err(err)) => {
            if let Some(pre_resp) = pre {
                apply_rule_ok(snap, pre_resp, limit);
            }
            snap.rule_last_error = Some(err.message);
        }
        None => {
            if let Some(pre_resp) = pre {
                apply_rule_ok(snap, pre_resp, limit);
            }
        }
    }
}

fn item_from_result(
    kind: ProviderKind,
    name: &str,
    res: Result<(), AppError>,
) -> ProviderActionItemResult {
    match res {
        Ok(()) => ProviderActionItemResult {
            kind,
            name: name.to_string(),
            status: ProviderActionStatus::Succeeded,
            error_kind: None,
            message: None,
        },
        Err(err) => {
            let unsupported = err.kind == AppErrorKind::ProviderCapabilityUnsupported;
            ProviderActionItemResult {
                kind,
                name: name.to_string(),
                status: if unsupported {
                    ProviderActionStatus::Unsupported
                } else {
                    ProviderActionStatus::Failed
                },
                error_kind: Some(err.kind),
                message: Some(err.message),
            }
        }
    }
}

async fn run_one_provider_op(
    core: Arc<dyn CoreBackend>,
    kind: ProviderKind,
    operation: ProviderOperation,
    name: String,
) -> ProviderActionItemResult {
    let res = match (kind, operation) {
        (ProviderKind::Proxy, ProviderOperation::Refresh) => {
            core.update_proxy_provider(&name).await
        }
        (ProviderKind::Rule, ProviderOperation::Refresh) => core.update_rule_provider(&name).await,
        (ProviderKind::Proxy, ProviderOperation::HealthCheck) => {
            core.proxy_provider_healthcheck(&name).await
        }
        (ProviderKind::Rule, ProviderOperation::HealthCheck) => Err(AppError::new(
            AppErrorKind::ProviderCapabilityUnsupported,
            "规则集合不支持健康检查（mihomo 未提供该接口）",
        )),
    };
    item_from_result(kind, &name, res)
}

async fn run_batch_ops(
    core: Arc<dyn CoreBackend>,
    kind: ProviderKind,
    operation: ProviderOperation,
    names: Vec<String>,
) -> Vec<ProviderActionItemResult> {
    let mut iter = names.iter().cloned();
    let mut join_set: JoinSet<ProviderActionItemResult> = JoinSet::new();
    for name in iter.by_ref().take(PROVIDER_BATCH_CONCURRENCY) {
        let c = core.clone();
        join_set.spawn(async move { run_one_provider_op(c, kind, operation, name).await });
    }
    let mut by_name: BTreeMap<String, ProviderActionItemResult> = BTreeMap::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok(item) = joined {
            by_name.insert(item.name.clone(), item);
        }
        if let Some(name) = iter.next() {
            let c = core.clone();
            join_set.spawn(async move { run_one_provider_op(c, kind, operation, name).await });
        }
    }
    names
        .into_iter()
        .map(|name| {
            by_name
                .remove(&name)
                .unwrap_or_else(|| ProviderActionItemResult {
                    kind,
                    name,
                    status: ProviderActionStatus::Failed,
                    error_kind: Some(AppErrorKind::ProviderOperationFailed),
                    message: Some("集合操作任务异常终止".to_string()),
                })
        })
        .collect()
}

fn build_report(
    operation: ProviderOperation,
    core_generation: String,
    items: Vec<ProviderActionItemResult>,
) -> ProviderActionReport {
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
        operation,
        core_generation,
        op_seq: 0,
        items,
        succeeded_count,
        failed_count,
        unsupported_count,
    }
}

pub(super) async fn run_provider_payload(
    core: Arc<dyn CoreBackend>,
    command: AppCommand,
    gen_at_start: String,
) -> ProviderBgPayload {
    match command {
        AppCommand::FetchProviders => {
            let (proxy, rule) = tokio::join!(core.proxy_providers(), core.rule_providers());
            ProviderBgPayload::Fetch { proxy, rule }
        }
        AppCommand::RefreshProxyProvider { name } => {
            let item = run_one_provider_op(
                core.clone(),
                ProviderKind::Proxy,
                ProviderOperation::Refresh,
                name,
            )
            .await;
            let ok = item.status == ProviderActionStatus::Succeeded;
            let post_proxy = if ok {
                Some(core.proxy_providers().await)
            } else {
                None
            };
            ProviderBgPayload::Action {
                report: build_report(ProviderOperation::Refresh, gen_at_start, vec![item]),
                pre_proxy: None,
                pre_rule: None,
                post_proxy,
                post_rule: None,
                preflight_error: None,
            }
        }
        AppCommand::RefreshRuleProvider { name } => {
            let item = run_one_provider_op(
                core.clone(),
                ProviderKind::Rule,
                ProviderOperation::Refresh,
                name,
            )
            .await;
            let ok = item.status == ProviderActionStatus::Succeeded;
            let post_rule = if ok {
                Some(core.rule_providers().await)
            } else {
                None
            };
            ProviderBgPayload::Action {
                report: build_report(ProviderOperation::Refresh, gen_at_start, vec![item]),
                pre_proxy: None,
                pre_rule: None,
                post_proxy: None,
                post_rule,
                preflight_error: None,
            }
        }
        AppCommand::HealthCheckProxyProvider { name } => {
            let item = run_one_provider_op(
                core,
                ProviderKind::Proxy,
                ProviderOperation::HealthCheck,
                name,
            )
            .await;
            ProviderBgPayload::Action {
                report: build_report(ProviderOperation::HealthCheck, gen_at_start, vec![item]),
                pre_proxy: None,
                pre_rule: None,
                post_proxy: None,
                post_rule: None,
                preflight_error: None,
            }
        }
        AppCommand::HealthCheckRuleProvider { name } => {
            let item = run_one_provider_op(
                core,
                ProviderKind::Rule,
                ProviderOperation::HealthCheck,
                name,
            )
            .await;
            ProviderBgPayload::Action {
                report: build_report(ProviderOperation::HealthCheck, gen_at_start, vec![item]),
                pre_proxy: None,
                pre_rule: None,
                post_proxy: None,
                post_rule: None,
                preflight_error: None,
            }
        }
        AppCommand::RefreshAllProxyProviders | AppCommand::HealthCheckAllProxyProviders => {
            let is_health = matches!(command, AppCommand::HealthCheckAllProxyProviders);
            let op = if is_health {
                ProviderOperation::HealthCheck
            } else {
                ProviderOperation::Refresh
            };
            match core.proxy_providers().await {
                Err(err) => ProviderBgPayload::Action {
                    report: build_report(op, gen_at_start, Vec::new()),
                    pre_proxy: None,
                    pre_rule: None,
                    post_proxy: None,
                    post_rule: None,
                    preflight_error: Some(err),
                },
                Ok(pre) => {
                    let names: Vec<String> = pre.providers.keys().cloned().collect();
                    let items = run_batch_ops(core.clone(), ProviderKind::Proxy, op, names).await;
                    let post_proxy = if is_health {
                        None
                    } else {
                        Some(core.proxy_providers().await)
                    };
                    ProviderBgPayload::Action {
                        report: build_report(op, gen_at_start, items),
                        pre_proxy: Some(pre),
                        pre_rule: None,
                        post_proxy,
                        post_rule: None,
                        preflight_error: None,
                    }
                }
            }
        }
        AppCommand::RefreshAllRuleProviders => match core.rule_providers().await {
            Err(err) => ProviderBgPayload::Action {
                report: build_report(ProviderOperation::Refresh, gen_at_start, Vec::new()),
                pre_proxy: None,
                pre_rule: None,
                post_proxy: None,
                post_rule: None,
                preflight_error: Some(err),
            },
            Ok(pre) => {
                let names: Vec<String> = pre.providers.keys().cloned().collect();
                let items = run_batch_ops(
                    core.clone(),
                    ProviderKind::Rule,
                    ProviderOperation::Refresh,
                    names,
                )
                .await;
                let post_rule = Some(core.rule_providers().await);
                ProviderBgPayload::Action {
                    report: build_report(ProviderOperation::Refresh, gen_at_start, items),
                    pre_proxy: None,
                    pre_rule: Some(pre),
                    post_proxy: None,
                    post_rule,
                    preflight_error: None,
                }
            }
        },
        _ => ProviderBgPayload::Action {
            report: build_report(ProviderOperation::Refresh, gen_at_start, Vec::new()),
            pre_proxy: None,
            pre_rule: None,
            post_proxy: None,
            post_rule: None,
            preflight_error: Some(AppError::new(
                AppErrorKind::ProviderOperationFailed,
                "unsupported provider command payload",
            )),
        },
    }
}
