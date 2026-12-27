use std::sync::Arc;

use gpui_proxy_app_service::{AppError, AppErrorKind, UwpLoopbackCapability, UwpLoopbackSnapshot};
use gpui_proxy_platform::uwp_loopback::{
    CAP_FLAG_INTERNET_CLIENT, CAP_FLAG_INTERNET_CLIENT_SERVER,
    CAP_FLAG_PRIVATE_NETWORK_CLIENT_SERVER,
};

use crate::state::formatting::sanitize_user_message;

pub(crate) const UWP_MAX_QUERY_CHARS: usize = 128;
pub(crate) const UWP_MAX_SCAN_CONTAINERS: usize = 4096;
pub(crate) const UWP_MAX_DISPLAY_ROWS: usize = 256;
pub(crate) const UWP_MAX_ERROR_CHARS: usize = 240;
pub(crate) const UWP_MAX_SID_CHARS: usize = 128;
pub(crate) const UWP_MAX_NAME_CHARS: usize = 256;

fn bounded_clean(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

pub(crate) fn redact_uwp_message(raw: &str) -> String {
    let cleaned = bounded_clean(raw, 2048);
    bounded_clean(&sanitize_user_message(cleaned), UWP_MAX_ERROR_CHARS)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UwpContainerRow {
    pub(crate) sid: String,
    pub(crate) name: String,
    pub(crate) display_name: Option<String>,
    pub(crate) exempt: bool,
    pub(crate) capability_flags: u32,
}

impl UwpContainerRow {
    pub(crate) fn new(
        sid: &str,
        name: &str,
        display_name: Option<&str>,
        exempt: bool,
        capability_flags: u32,
    ) -> Self {
        Self {
            sid: bounded_clean(sid, UWP_MAX_SID_CHARS),
            name: bounded_clean(name, UWP_MAX_NAME_CHARS),
            display_name: display_name
                .map(|d| bounded_clean(d, UWP_MAX_NAME_CHARS))
                .filter(|d| !d.is_empty()),
            exempt,
            capability_flags,
        }
    }

    pub(crate) fn title(&self) -> &str {
        match self.display_name.as_deref() {
            Some(display) if display != self.name => display,
            _ => &self.name,
        }
    }

    pub(crate) fn package_subtitle(&self) -> Option<&str> {
        if self.title() != self.name {
            Some(&self.name)
        } else {
            None
        }
    }

    pub(crate) fn short_sid(&self) -> String {
        if self.sid.chars().count() <= 28 {
            return self.sid.clone();
        }
        let tail = self.sid.rsplit('-').next().unwrap_or_default();
        format!("S-1-15-2-…-{tail}")
    }

    pub(crate) fn network_capability_label(&self) -> String {
        let mut parts = Vec::new();
        if self.capability_flags & CAP_FLAG_INTERNET_CLIENT != 0 {
            parts.push("客户端联网");
        }
        if self.capability_flags & CAP_FLAG_INTERNET_CLIENT_SERVER != 0 {
            parts.push("服务端联网");
        }
        if self.capability_flags & CAP_FLAG_PRIVATE_NETWORK_CLIENT_SERVER != 0 {
            parts.push("专用网络");
        }
        if parts.is_empty() {
            "未声明网络能力".to_owned()
        } else {
            parts.join(" / ")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UwpBackendView {
    pub(crate) capability: UwpLoopbackCapability,
    pub(crate) containers: Vec<UwpContainerRow>,
    pub(crate) configured_exempt_sid_count: u32,
    pub(crate) in_flight: bool,
    pub(crate) last_request_id: Option<String>,
    pub(crate) request_seq: u64,
    pub(crate) revision: u64,
    pub(crate) last_error: Option<String>,
}

impl UwpBackendView {
    pub(crate) fn from_snapshot(snapshot: &UwpLoopbackSnapshot) -> Self {
        Self {
            capability: snapshot.capability,
            containers: snapshot
                .containers
                .iter()
                .take(UWP_MAX_SCAN_CONTAINERS)
                .map(|c| {
                    UwpContainerRow::new(
                        &c.sid,
                        &c.name,
                        c.display_name.as_deref(),
                        c.exempt,
                        c.capability_flags,
                    )
                })
                .collect(),
            configured_exempt_sid_count: snapshot.configured_exempt_sid_count,
            in_flight: snapshot.in_flight,
            last_request_id: snapshot.last_request_id.as_ref().map(|id| id.to_string()),
            request_seq: snapshot.request_seq,
            revision: snapshot.revision,
            last_error: snapshot.last_error.as_deref().map(redact_uwp_message),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UwpFeedbackKind {
    QueryOk,
    Success,
    Stale,
    Failure,
    ServiceRequired,
    ElevationRequired,
    AccessDenied,
    Unavailable,
    Busy,
    DuplicateIgnored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UwpFeedback {
    pub(crate) kind: UwpFeedbackKind,
    pub(crate) message: String,
    pub(crate) sid: Option<String>,
    pub(crate) revision: u64,
    pub(crate) request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UwpActiveOp {
    Query {
        local_seq: u64,
        manual: bool,
    },
    Set {
        local_seq: u64,
        sid: String,
        target_enabled: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToggleAdmission {
    Started(u64),
    DuplicatePending,
    BusyOtherRequest,
    AlreadyInRequestedState,
    UnknownSid,
    NotAvailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UwpBannerTone {
    Info,
    Ok,
    Warning,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UwpBanner {
    pub(crate) tone: UwpBannerTone,
    pub(crate) text: String,
    pub(crate) show_service_guide: bool,
}

pub(crate) fn filter_uwp_rows(
    rows: &[UwpContainerRow],
    raw_query: &str,
    display_limit: usize,
) -> (Vec<UwpContainerRow>, usize) {
    let query = bounded_clean(raw_query, UWP_MAX_QUERY_CHARS).to_lowercase();
    let mut matched = Vec::new();
    let mut total_matches = 0usize;
    for row in rows.iter().take(UWP_MAX_SCAN_CONTAINERS) {
        let hit = query.is_empty()
            || row.name.to_lowercase().contains(&query)
            || row
                .display_name
                .as_deref()
                .is_some_and(|d| d.to_lowercase().contains(&query));
        if hit {
            total_matches += 1;
            if matched.len() < display_limit {
                matched.push(row.clone());
            }
        }
    }
    (matched, total_matches)
}

pub(crate) fn classify_uwp_error(
    err: &AppError,
    capability: UwpLoopbackCapability,
    row_label: Option<&str>,
) -> (UwpFeedbackKind, String) {
    let detail = redact_uwp_message(&err.message);
    let subject = row_label.map_or_else(|| "目标应用".to_owned(), |label| format!("「{label}」"));
    if err.kind == AppErrorKind::ServiceNotInstalled
        || capability == UwpLoopbackCapability::ServiceRequired
    {
        return (
            UwpFeedbackKind::ServiceRequired,
            "需要特权服务：UWP 回环豁免未修改，请先安装并连接特权服务后重试（本地模式绝不直接写入或自动提权）".to_owned(),
        );
    }
    if capability == UwpLoopbackCapability::ElevationRequired {
        return (
            UwpFeedbackKind::ElevationRequired,
            format!(
                "{subject}的回环豁免未变更：服务报告需要更高权限（提权必需），请查看服务与权限引导"
            ),
        );
    }
    if capability == UwpLoopbackCapability::AccessDenied {
        return (
            UwpFeedbackKind::AccessDenied,
            format!(
                "{subject}的回环豁免未变更：访问被拒绝（权限不足），请确认特权服务已获管理员授权"
            ),
        );
    }
    if err.kind == AppErrorKind::QueueFull {
        return (
            UwpFeedbackKind::Busy,
            "回环请求队列繁忙（已达并发上限），本次操作未执行，请稍后重试".to_owned(),
        );
    }
    if err.message.contains("superseded") {
        return (
            UwpFeedbackKind::Stale,
            "该回环请求已被更新的请求取代，未采用其结果".to_owned(),
        );
    }
    if err.kind == AppErrorKind::ServiceUnavailable
        || capability == UwpLoopbackCapability::Unavailable
    {
        return (
            UwpFeedbackKind::Unavailable,
            format!(
                "特权服务暂不可用，{subject}的回环豁免未确认变更。请点击「刷新」重试。详情：{detail}"
            ),
        );
    }
    (
        UwpFeedbackKind::Failure,
        format!("设置{subject}的回环豁免失败（未确认生效）：{detail}"),
    )
}

#[derive(Debug)]
pub(crate) struct UwpLoopbackUiState {
    pub(crate) query: String,
    pub(crate) containers: Vec<UwpContainerRow>,
    pub(crate) filtered: Arc<Vec<UwpContainerRow>>,
    pub(crate) total_matches: usize,
    pub(crate) capability: UwpLoopbackCapability,
    pub(crate) configured_exempt_sid_count: u32,
    pub(crate) backend_in_flight: bool,
    pub(crate) backend_revision: u64,
    pub(crate) backend_request_seq: u64,
    pub(crate) last_request_id: Option<String>,
    pub(crate) backend_last_error: Option<String>,
    pub(crate) active_op: Option<UwpActiveOp>,
    pub(crate) next_local_seq: u64,
    pub(crate) queried_on_open: bool,
    pub(crate) last_feedback: Option<UwpFeedback>,
    pub(crate) last_completed_revision: Option<u64>,
    pub(crate) last_completed_request_id: Option<String>,
}

impl Default for UwpLoopbackUiState {
    fn default() -> Self {
        Self::new()
    }
}

impl UwpLoopbackUiState {
    pub(crate) fn new() -> Self {
        Self {
            query: String::new(),
            containers: Vec::new(),
            filtered: Arc::new(Vec::new()),
            total_matches: 0,
            capability: UwpLoopbackCapability::NotQueried,
            configured_exempt_sid_count: 0,
            backend_in_flight: false,
            backend_revision: 0,
            backend_request_seq: 0,
            last_request_id: None,
            backend_last_error: None,
            active_op: None,
            next_local_seq: 0,
            queried_on_open: false,
            last_feedback: None,
            last_completed_revision: None,
            last_completed_request_id: None,
        }
    }

    pub(crate) fn set_query(&mut self, raw: &str) {
        self.query = bounded_clean(raw, UWP_MAX_QUERY_CHARS);
        self.rebuild_filtered();
    }

    fn rebuild_filtered(&mut self) {
        let (matched, total) = filter_uwp_rows(&self.containers, &self.query, UWP_MAX_DISPLAY_ROWS);
        self.filtered = Arc::new(matched);
        self.total_matches = total;
    }

    fn apply_view(&mut self, view: &UwpBackendView) {
        self.capability = view.capability;
        self.containers = view.containers.clone();
        self.configured_exempt_sid_count = view.configured_exempt_sid_count;
        self.backend_in_flight = view.in_flight;
        self.backend_request_seq = view.request_seq;
        self.backend_revision = view.revision;
        self.last_request_id = view.last_request_id.clone();
        self.backend_last_error = view.last_error.as_deref().map(redact_uwp_message);
        self.rebuild_filtered();
    }

    pub(crate) fn observe_view(&mut self, view: &UwpBackendView) -> bool {
        if view.revision < self.backend_revision {
            return false;
        }
        self.apply_view(view);
        true
    }

    pub(crate) fn observe_backend(&mut self, snapshot: &UwpLoopbackSnapshot) -> bool {
        self.observe_view(&UwpBackendView::from_snapshot(snapshot))
    }

    fn sync_newer_current(&mut self, current: &UwpBackendView) {
        if current.revision > self.backend_revision {
            self.apply_view(current);
        }
    }

    fn is_stale_completion(&self, view: &UwpBackendView) -> bool {
        if view.revision < self.backend_revision {
            return true;
        }
        view.revision == self.backend_revision
            && match (&view.last_request_id, &self.last_request_id) {
                (Some(view_id), Some(current_id)) => view_id != current_id,
                _ => false,
            }
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.active_op.is_some()
    }

    pub(crate) fn is_querying(&self) -> bool {
        matches!(self.active_op, Some(UwpActiveOp::Query { .. }))
    }

    pub(crate) fn pending_sid(&self) -> Option<&str> {
        match &self.active_op {
            Some(UwpActiveOp::Set { sid, .. }) => Some(sid.as_str()),
            _ => None,
        }
    }

    pub(crate) fn pending_status_text(&self) -> Option<String> {
        match &self.active_op {
            Some(UwpActiveOp::Query { .. }) => {
                Some("正在查询应用容器列表，尚未完成读回…".to_owned())
            }
            Some(UwpActiveOp::Set {
                sid,
                target_enabled,
                ..
            }) => {
                let title = self
                    .containers
                    .iter()
                    .find(|r| &r.sid == sid)
                    .map_or_else(|| sid.clone(), |r| r.title().to_owned());
                Some(format!(
                    "正在为「{title}」{}回环豁免：等待服务提交并读回确认，确认前列表仍显示原读回状态…",
                    if *target_enabled { "启用" } else { "关闭" }
                ))
            }
            None => None,
        }
    }

    pub(crate) fn capability_banner(&self) -> UwpBanner {
        let exempt_count = self.containers.iter().filter(|r| r.exempt).count();
        match self.capability {
            UwpLoopbackCapability::NotQueried => UwpBanner {
                tone: UwpBannerTone::Info,
                text: "尚未查询 UWP 回环豁免状态。进入设置页时会自动查询一次，也可点击「刷新」手动获取。".to_owned(),
                show_service_guide: false,
            },
            UwpLoopbackCapability::Available => {
                if self.containers.is_empty() {
                    UwpBanner {
                        tone: UwpBannerTone::Info,
                        text: "特权服务已返回，但当前未枚举到应用容器；可点击「刷新」重新读取。".to_owned(),
                        show_service_guide: false,
                    }
                } else {
                    UwpBanner {
                        tone: UwpBannerTone::Ok,
                        text: format!(
                            "状态来自特权服务实际读回：共 {} 个应用容器，{} 个已豁免（系统配置豁免 SID 总数 {}）。",
                            self.containers.len(),
                            exempt_count,
                            self.configured_exempt_sid_count
                        ),
                        show_service_guide: false,
                    }
                }
            }
            UwpLoopbackCapability::ServiceRequired => UwpBanner {
                tone: UwpBannerTone::Warning,
                text: "当前为本地模式或未连接特权服务，无法读取或修改 UWP 回环豁免（绝不本地直接写入，也不会自动弹出提权）。请安装/启用特权服务后点击「刷新」。".to_owned(),
                show_service_guide: true,
            },
            UwpLoopbackCapability::ElevationRequired => UwpBanner {
                tone: UwpBannerTone::Warning,
                text: "服务报告当前操作需要提升权限（提权必需），回环豁免未因此变更。请检查特权服务运行状态并查看权限引导。".to_owned(),
                show_service_guide: true,
            },
            UwpLoopbackCapability::AccessDenied => UwpBanner {
                tone: UwpBannerTone::Danger,
                text: "访问被拒绝：当前账户或服务权限不足以配置 UWP 回环豁免。请通过管理员授权的特权服务重试。".to_owned(),
                show_service_guide: true,
            },
            UwpLoopbackCapability::Unavailable => UwpBanner {
                tone: UwpBannerTone::Danger,
                text: "特权服务暂不可达或不支持 UWP 回环接口，状态未经本次读回确认。请点击「刷新」重试，或检查服务运行状态。".to_owned(),
                show_service_guide: true,
            },
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.next_local_seq = self.next_local_seq.wrapping_add(1).max(1);
        self.next_local_seq
    }

    pub(crate) fn begin_query(&mut self, manual: bool) -> Option<u64> {
        if self.active_op.is_some() {
            if manual {
                self.last_feedback = Some(UwpFeedback {
                    kind: UwpFeedbackKind::DuplicateIgnored,
                    message: "已有回环查询或豁免请求正在处理中，已忽略重复刷新".to_owned(),
                    sid: None,
                    revision: self.backend_revision,
                    request_id: None,
                });
            }
            return None;
        }
        let seq = self.next_seq();
        self.active_op = Some(UwpActiveOp::Query {
            local_seq: seq,
            manual,
        });
        self.last_feedback = None;
        Some(seq)
    }

    pub(crate) fn begin_toggle(&mut self, sid: &str, target_enabled: bool) -> ToggleAdmission {
        if let Some(active) = &self.active_op {
            let duplicate = matches!(
                active,
                UwpActiveOp::Set {
                    sid: active_sid,
                    target_enabled: active_target,
                    ..
                } if active_sid == sid && *active_target == target_enabled
            );
            if duplicate {
                self.last_feedback = Some(UwpFeedback {
                    kind: UwpFeedbackKind::DuplicateIgnored,
                    message:
                        "该应用的豁免变更请求正在处理中，已忽略重复提交（当前显示仍为读回状态）"
                            .to_owned(),
                    sid: Some(sid.to_owned()),
                    revision: self.backend_revision,
                    request_id: None,
                });
                return ToggleAdmission::DuplicatePending;
            }
            self.last_feedback = Some(UwpFeedback {
                kind: UwpFeedbackKind::Busy,
                message: "已有回环请求正在执行并读回确认，请等待完成后再操作其他应用".to_owned(),
                sid: None,
                revision: self.backend_revision,
                request_id: None,
            });
            return ToggleAdmission::BusyOtherRequest;
        }

        if self.capability != UwpLoopbackCapability::Available {
            self.last_feedback = Some(UwpFeedback {
                kind: match self.capability {
                    UwpLoopbackCapability::ServiceRequired => UwpFeedbackKind::ServiceRequired,
                    UwpLoopbackCapability::ElevationRequired => UwpFeedbackKind::ElevationRequired,
                    UwpLoopbackCapability::AccessDenied => UwpFeedbackKind::AccessDenied,
                    UwpLoopbackCapability::Unavailable => UwpFeedbackKind::Unavailable,
                    _ => UwpFeedbackKind::Failure,
                },
                message: if self.capability == UwpLoopbackCapability::NotQueried {
                    "尚未取得服务读回状态，请先点击「刷新」成功查询后再设置豁免".to_owned()
                } else {
                    "当前能力状态不可用，未发送豁免修改请求；请根据上方提示处理服务或权限后再试"
                        .to_owned()
                },
                sid: Some(sid.to_owned()),
                revision: self.backend_revision,
                request_id: None,
            });
            return ToggleAdmission::NotAvailable;
        }

        let Some(row) = self.containers.iter().find(|r| r.sid == sid) else {
            self.last_feedback = Some(UwpFeedback {
                kind: UwpFeedbackKind::Failure,
                message: "目标应用不在当前读回列表中，已拒绝提交未知 SID；请先「刷新」列表"
                    .to_owned(),
                sid: None,
                revision: self.backend_revision,
                request_id: None,
            });
            return ToggleAdmission::UnknownSid;
        };

        if row.exempt == target_enabled {
            self.last_feedback = Some(UwpFeedback {
                kind: UwpFeedbackKind::DuplicateIgnored,
                message: format!(
                    "「{}」当前读回状态已是{}，无需重复提交",
                    row.title(),
                    if target_enabled {
                        "已豁免"
                    } else {
                        "未豁免"
                    }
                ),
                sid: Some(sid.to_owned()),
                revision: self.backend_revision,
                request_id: None,
            });
            return ToggleAdmission::AlreadyInRequestedState;
        }

        let seq = self.next_seq();
        self.active_op = Some(UwpActiveOp::Set {
            local_seq: seq,
            sid: sid.to_owned(),
            target_enabled,
        });
        self.last_feedback = None;
        ToggleAdmission::Started(seq)
    }

    pub(crate) fn complete_query(
        &mut self,
        local_seq: u64,
        result: Result<UwpBackendView, AppError>,
        current: &UwpBackendView,
    ) -> bool {
        let Some(UwpActiveOp::Query {
            local_seq: active_seq,
            ..
        }) = &self.active_op
        else {
            return false;
        };
        if *active_seq != local_seq {
            return false;
        }
        self.active_op = None;
        self.sync_newer_current(current);
        match result {
            Ok(view) if self.is_stale_completion(&view) => {
                self.last_completed_revision = Some(self.backend_revision);
                self.last_completed_request_id = self.last_request_id.clone();
                self.last_feedback = Some(UwpFeedback {
                    kind: UwpFeedbackKind::Stale,
                    message: format!(
                        "查询完成时已存在更新的系统读回状态（最新 revision {}，本次返回 revision {}），已忽略过期查询结果并保留最新状态；未将本次查询标记为已刷新",
                        self.backend_revision, view.revision
                    ),
                    sid: None,
                    revision: self.backend_revision,
                    request_id: self.last_request_id.clone(),
                });
            }
            Ok(view) => {
                self.apply_view(&view);
                self.last_completed_revision = Some(view.revision);
                self.last_completed_request_id = view.last_request_id.clone();
                let (kind, message) = match view.capability {
                    UwpLoopbackCapability::Available => {
                        let exempt = view.containers.iter().filter(|r| r.exempt).count();
                        (
                            UwpFeedbackKind::QueryOk,
                            format!(
                                "已刷新回环豁免列表：{} 个应用容器，{} 个已豁免（读回确认）",
                                view.containers.len(),
                                exempt
                            ),
                        )
                    }
                    UwpLoopbackCapability::ServiceRequired => (
                        UwpFeedbackKind::ServiceRequired,
                        "需要特权服务才能读取 UWP 回环豁免；当前未做任何本地修改".to_owned(),
                    ),
                    _ => (
                        UwpFeedbackKind::Unavailable,
                        "查询返回但服务状态未就绪，请查看上方能力提示".to_owned(),
                    ),
                };
                self.last_feedback = Some(UwpFeedback {
                    kind,
                    message,
                    sid: None,
                    revision: view.revision,
                    request_id: view.last_request_id,
                });
            }
            Err(err) => {
                if current.revision >= self.backend_revision {
                    self.apply_view(current);
                }
                self.last_completed_revision = Some(self.backend_revision);
                let (kind, message) = classify_uwp_error(&err, self.capability, None);
                self.last_feedback = Some(UwpFeedback {
                    kind,
                    message,
                    sid: None,
                    revision: self.backend_revision,
                    request_id: self.last_request_id.clone(),
                });
            }
        }
        true
    }

    pub(crate) fn complete_set(
        &mut self,
        local_seq: u64,
        result: Result<UwpBackendView, AppError>,
        current: &UwpBackendView,
    ) -> bool {
        let Some(UwpActiveOp::Set {
            local_seq: active_seq,
            sid,
            target_enabled,
        }) = &self.active_op
        else {
            return false;
        };
        if *active_seq != local_seq {
            return false;
        }
        let sid = sid.clone();
        let target_enabled = *target_enabled;
        self.active_op = None;
        self.sync_newer_current(current);

        match result {
            Ok(view) if self.is_stale_completion(&view) => {
                self.last_completed_revision = Some(self.backend_revision);
                self.last_completed_request_id = self.last_request_id.clone();
                let label = self
                    .containers
                    .iter()
                    .find(|r| r.sid == sid)
                    .map_or_else(|| sid.clone(), |r| r.title().to_owned());
                self.last_feedback = Some(UwpFeedback {
                    kind: UwpFeedbackKind::Stale,
                    message: format!(
                        "「{label}」的回环豁免结果完成时已过期：存在更新的系统读回状态（最新 revision {}，本次完成 revision {}），已保留最新读回且未确认本次操作成功",
                        self.backend_revision, view.revision
                    ),
                    sid: Some(sid),
                    revision: self.backend_revision,
                    request_id: self.last_request_id.clone(),
                });
            }
            Ok(view) => {
                self.apply_view(&view);
                self.last_completed_revision = Some(view.revision);
                self.last_completed_request_id = view.last_request_id.clone();
                let row = self.containers.iter().find(|r| r.sid == sid);
                let readback_confirmed = view.capability == UwpLoopbackCapability::Available
                    && row.is_some_and(|r| r.exempt == target_enabled);
                if readback_confirmed {
                    let label = row.map_or_else(|| sid.clone(), |r| r.title().to_owned());
                    self.last_feedback = Some(UwpFeedback {
                        kind: UwpFeedbackKind::Success,
                        message: format!(
                            "已为「{label}」{}回环豁免（已通过服务实际读回确认）",
                            if target_enabled { "启用" } else { "关闭" }
                        ),
                        sid: Some(sid),
                        revision: view.revision,
                        request_id: view.last_request_id,
                    });
                } else {
                    let label = row.map_or_else(|| sid.clone(), |r| r.title().to_owned());
                    self.last_feedback = Some(UwpFeedback {
                        kind: UwpFeedbackKind::Failure,
                        message: format!(
                            "「{label}」的回环豁免读回结果与目标不一致，未标记为成功；请点击「刷新」核对最新状态"
                        ),
                        sid: Some(sid),
                        revision: view.revision,
                        request_id: view.last_request_id,
                    });
                }
            }
            Err(err) => {
                if current.revision >= self.backend_revision {
                    self.apply_view(current);
                }
                self.last_completed_revision = Some(self.backend_revision);
                let label = self
                    .containers
                    .iter()
                    .find(|r| r.sid == sid)
                    .map(|r| r.title().to_owned());
                let (kind, message) = classify_uwp_error(&err, self.capability, label.as_deref());
                self.last_feedback = Some(UwpFeedback {
                    kind,
                    message,
                    sid: Some(sid),
                    revision: self.backend_revision,
                    request_id: self.last_request_id.clone(),
                });
            }
        }
        true
    }
}
