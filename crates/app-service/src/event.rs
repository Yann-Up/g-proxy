use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::sync::oneshot;

use crate::backup::{BackupExportReport, BackupImportReport};
use crate::command::ProxyMode;
use crate::error::{AppError, AppErrorKind};
use crate::merge::{MergeApplyResult, MergeDocument, MergeOpenResult, MergeValidationReport};
use crate::snapshot::{
    AutoLaunchSnapshot, ConnectionsSnapshot, CoreStatusSnapshot, DeepLinkImportPrompt,
    DeepLinkRegistrationStatus, FakeIpFlushResult, HotkeysSnapshot, ProfileSummary,
    ProviderActionReport, ProvidersSnapshot, RulesSnapshot, ServiceSnapshot, StreamKind,
    StreamStateSummary, VisibilitySnapshot,
};
use subscription::UserInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppNotification {
    pub seq: u64,
    pub operation_id: Option<String>,
    pub op_seq: Option<u64>,
    pub level: NotificationLevel,
    pub message: String,
    pub error_kind: Option<AppErrorKind>,
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedNodeSummary {
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionResult {
    pub profile_id: String,
    pub name: String,
    pub source_revision: String,
    pub active_revision: Option<String>,
    pub is_active_profile: bool,
    pub applied: bool,
    pub imported_count: usize,
    pub skipped_count: usize,
    pub skipped: Vec<SkippedNodeSummary>,
    pub userinfo: Option<UserInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SysproxyRecoveryStatus {
    Clean,
    SkippedHostSwitchUnresolved,
    IntentRolledBack,
    IntentCompleted,
    BackupRestored,
    ExternalModification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreRecoveryStatus {
    NotNeeded,
    SkippedHostSwitchUnresolved,
    Recovered { core_generation: Option<String> },
    Failed(AppError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub sysproxy: SysproxyRecoveryStatus,
    pub core: CoreRecoveryStatus,
    pub core_running: bool,
    pub unclean_exit_detected: bool,
}

impl RecoveryReport {
    pub fn is_clean(&self) -> bool {
        !matches!(
            self.sysproxy,
            SysproxyRecoveryStatus::ExternalModification
                | SysproxyRecoveryStatus::SkippedHostSwitchUnresolved
        ) && matches!(
            self.core,
            CoreRecoveryStatus::NotNeeded | CoreRecoveryStatus::Recovered { .. }
        ) && !self.unclean_exit_detected
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    /// True when the active core is stopped; false when a service core is intentionally kept
    /// running after a clean UI disconnect (`clean_exit` can still be true in that case).
    pub core_stopped: bool,
    pub sysproxy_restored: bool,
    pub clean_exit: bool,
    pub errors: Vec<AppError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionResult {
    pub group: String,
    pub node: String,
    pub selection_seq: u64,
    pub core_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDelayResult {
    pub name: String,
    pub delay_ms: Option<u32>,
    pub usable: bool,
    pub core_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDelayResult {
    pub group: String,
    pub delays: BTreeMap<String, u32>,
    pub core_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodesDelayResult {
    pub label: String,
    pub total: usize,
    pub tested: usize,
    pub available: usize,
    pub timed_out: usize,
    pub failed: usize,
    pub cancelled: bool,
    pub core_generation: String,
    pub test_url: String,
}

/// Result payload for a completed command.
///
/// Raw `AppActorHandle::submit` / `try_submit` / `execute` return `Coalesced` when a queued request
/// was superseded before starting. Typed helpers (`set_mode`, `select_node`) instead resolve with
/// the winning operation's outcome (`ModeChanged` / `NodeSelected` or the winner's `Err`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCloseResult {
    pub id: Option<String>,
    pub core_generation: String,
    pub applied_to_current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutcome {
    StartupRecovered(RecoveryReport),
    SubscriptionAdded(SubscriptionResult),
    LocalLinksImported(SubscriptionResult),
    LocalYamlFileImported(SubscriptionResult),
    SubscriptionRefreshed(SubscriptionResult),
    SubscriptionActivated(SubscriptionResult),
    SubscriptionDeleted {
        profile_id: String,
        was_active: bool,
    },
    CoreStatus(CoreStatusSnapshot),
    NodeSelected(SelectionResult),
    NodeDelayTested(NodeDelayResult),
    GroupDelayTested(GroupDelayResult),
    NodesDelayTested(NodesDelayResult),
    DelayTestsCancelled {
        cancelled_active: bool,
        dropped_queued: usize,
    },
    ModeChanged {
        mode: ProxyMode,
    },
    SettingsUpdated,
    FakeIpCacheFlushed(FakeIpFlushResult),
    SystemProxyChanged {
        enabled: bool,
    },
    ConnectionsSnapshot(ConnectionsSnapshot),
    RulesSnapshot(RulesSnapshot),
    ProvidersSnapshot(ProvidersSnapshot),
    ProviderActionCompleted(ProviderActionReport),
    ConnectionsClosed(ConnectionCloseResult),
    VisibilityChanged(VisibilitySnapshot),
    StreamStateChanged {
        kind: StreamKind,
        summary: StreamStateSummary,
    },
    LogsCleared,
    ProfileUpdated(ProfileSummary),
    AutoLaunchChanged(AutoLaunchSnapshot),
    DeepLinkRegistrationChanged(DeepLinkRegistrationStatus),
    DeepLinkImportRequested(DeepLinkImportPrompt),
    DeepLinkImportDismissed {
        request_id: String,
    },
    CustomCorePathChanged,
    TunChanged {
        enabled: bool,
    },
    ServiceStatusChanged(ServiceSnapshot),
    HostSwitchChanged {
        active: bool,
    },
    RecoverableErrorCleared,
    MergeRead(MergeDocument),
    MergeValidated(MergeValidationReport),
    MergeSaved(Box<MergeApplyResult>),
    MergeReloaded(Box<MergeApplyResult>),
    MergeLocationOpened(MergeOpenResult),
    DiagnosticsExported(crate::diagnostics::DiagnosticExportResult),
    BackupExported(BackupExportReport),
    BackupImported(BackupImportReport),
    HotkeysChanged(HotkeysSnapshot),
    Coalesced {
        superseded_by_operation_id: String,
    },
    Shutdown(ShutdownReport),
}

/// Lossless per-command completion delivered over the `oneshot` channel in [`Submission`].
///
/// `op_seq` is the actor-assigned monotonic sequence (persisted high-water in `ui-state.json`).
/// `op_seq == 0` means the command was rejected before entering actor sequencing (for example
/// `ShuttingDown` or `QueueFull` from `AppActorHandle::try_submit`) and performed no mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCompletion {
    pub operation_id: String,
    pub op_seq: u64,
    pub result: Result<CommandOutcome, AppError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    Notification(AppNotification),
    CoreStatus(CoreStatusSnapshot),
    DeepLinkImportRequested(DeepLinkImportPrompt),
}

/// Handle returned by [`crate::AppActorHandle::submit`] / [`crate::AppActorHandle::try_submit`].
///
/// `operation_id` is available immediately; `selection_seq` is `Some` for `SelectNode` submissions
/// so UI can apply an optimistic click right away. Awaiting this value yields the single lossless
/// [`CommandCompletion`] (or an explicit `ActorClosed` error completion if the actor stopped).
/// Raw `submit`/`try_submit`/`submit_select_node` return `CommandOutcome::Coalesced` when merged;
/// typed helpers use internal follow-winner submissions and never surface `Coalesced` as success.
pub struct Submission {
    pub operation_id: String,
    pub selection_seq: Option<u64>,
    pub(crate) receiver: oneshot::Receiver<CommandCompletion>,
}

impl std::fmt::Debug for Submission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Submission")
            .field("operation_id", &self.operation_id)
            .field("selection_seq", &self.selection_seq)
            .finish()
    }
}

impl Submission {
    pub async fn completion(self) -> CommandCompletion {
        self.await
    }

    pub(crate) fn completed(
        operation_id: String,
        result: Result<CommandOutcome, AppError>,
    ) -> Self {
        let (tx, receiver) = oneshot::channel();
        let _ = tx.send(CommandCompletion {
            operation_id: operation_id.clone(),
            op_seq: 0,
            result,
        });
        Self {
            operation_id,
            selection_seq: None,
            receiver,
        }
    }
}

impl Future for Submission {
    type Output = CommandCompletion;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<CommandCompletion> {
        let this = self.get_mut();
        match Pin::new(&mut this.receiver).poll(cx) {
            Poll::Ready(Ok(completion)) => Poll::Ready(completion),
            Poll::Ready(Err(_)) => Poll::Ready(CommandCompletion {
                operation_id: this.operation_id.clone(),
                op_seq: 0,
                result: Err(AppError::new(
                    AppErrorKind::ActorClosed,
                    "actor stopped before delivering command completion",
                )),
            }),
            Poll::Pending => Poll::Pending,
        }
    }
}
