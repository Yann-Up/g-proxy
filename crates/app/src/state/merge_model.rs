use gpui_kit::component::input::TextareaState;
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppError, ConfigNotice, MAX_MERGE_YAML_BYTES, MergeTarget, MergeValidationReport,
    ProfileSummary,
};

use crate::state::formatting::sanitize_user_message;
use crate::state::merge::MergeEditorSession;

pub(crate) const MAX_MERGE_PREVIEW_BYTES: usize = 2 * MAX_MERGE_YAML_BYTES;
pub(crate) const MAX_MERGE_NOTICES_SHOWN: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergeViewerSession {
    pub(crate) target: MergeTarget,
    pub(crate) title: String,
    pub(crate) loading: bool,
    pub(crate) op_seq: u64,
    pub(crate) report: Option<MergeValidationReport>,
    pub(crate) error: Option<String>,
}

impl MergeViewerSession {
    pub(crate) fn new(target: MergeTarget, title: String) -> Self {
        Self {
            target,
            title,
            loading: true,
            op_seq: 1,
            report: None,
            error: None,
        }
    }

    pub(crate) fn begin_refresh(&mut self) -> u64 {
        self.op_seq = self.op_seq.wrapping_add(1);
        self.loading = true;
        self.error = None;
        self.op_seq
    }

    pub(crate) fn apply_report(&mut self, report: MergeValidationReport, op_seq: u64) -> bool {
        if self.target != report.target || self.op_seq != op_seq {
            return false;
        }
        self.loading = false;
        self.error = None;
        self.report = Some(report);
        true
    }

    pub(crate) fn apply_error(
        &mut self,
        target: &MergeTarget,
        err: &AppError,
        op_seq: u64,
    ) -> bool {
        if &self.target != target || self.op_seq != op_seq {
            return false;
        }
        self.loading = false;
        self.error = Some(format!(
            "生成预览失败：{}",
            sanitize_user_message(err.message.clone())
        ));
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MergeActiveDialog {
    Editor(MergeEditorSession),
    Viewer(MergeViewerSession),
}

pub(crate) struct MergeUiState {
    pub(crate) active: Option<MergeActiveDialog>,
    pub(crate) shell_busy: bool,
    pub(crate) editor_input: Entity<TextareaState>,
    pub(crate) preview_input: Entity<TextareaState>,
}

impl MergeUiState {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<crate::state::AppView>) -> Self {
        let editor_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("输入 Merge YAML（例如 append-rules、prepend-proxies 或 dns 段）")
        });
        let preview_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("完成校验或保存后，这里显示已脱敏的生效配置预览")
        });
        Self {
            active: None,
            shell_busy: false,
            editor_input,
            preview_input,
        }
    }

    pub(crate) fn target(&self) -> Option<MergeTarget> {
        match self.active.as_ref()? {
            MergeActiveDialog::Editor(session) => Some(session.target.clone()),
            MergeActiveDialog::Viewer(session) => Some(session.target.clone()),
        }
    }
}

pub(crate) fn merge_target_exists(target: &MergeTarget, profiles: &[ProfileSummary]) -> bool {
    match target.profile() {
        Some(pid) => profiles.iter().any(|p| p.id == pid),
        None => true,
    }
}

pub(crate) fn merge_target_title(target: &MergeTarget, profiles: &[ProfileSummary]) -> String {
    match target.profile() {
        Some(pid) => profiles
            .iter()
            .find(|p| p.id == pid)
            .map(|p| format!("订阅「{}」Merge 覆写", p.name))
            .unwrap_or_else(|| "指定订阅 Merge 覆写".to_owned()),
        None => "全局 Merge 覆写（作用于所有订阅）".to_owned(),
    }
}

pub(crate) fn config_notice_label(notice: &ConfigNotice) -> String {
    match notice {
        ConfigNotice::IgnoredMergeOwnedField { field } => {
            format!("字段 `{field}` 由应用托管，合并时已忽略")
        }
        ConfigNotice::ForcedOrdinaryLoopbackController => {
            "已强制使用本地回环控制面地址（安全策略）".to_owned()
        }
        ConfigNotice::ForcedOrdinaryNonTun => "普通模式下已强制关闭 TUN".to_owned(),
        ConfigNotice::DisabledNonMixedPorts => "非 mixed 端口已按应用托管设置禁用".to_owned(),
    }
}

pub(crate) fn bounded_effective_preview(yaml: Option<&str>) -> (Option<String>, bool) {
    let Some(text) = yaml else {
        return (None, false);
    };
    if text.len() <= MAX_MERGE_PREVIEW_BYTES {
        return (Some(text.to_owned()), false);
    }
    let mut end = MAX_MERGE_PREVIEW_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    out.push_str("\n# …（预览超过显示上限，已截断显示）\n");
    (Some(out), true)
}
