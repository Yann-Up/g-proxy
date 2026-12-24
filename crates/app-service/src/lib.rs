//! UI-framework-agnostic business bridge for GPUI (design.md D7, §§5, 6, 8, 9.2-9.4, 10.1).
//!
//! [`AppActor`] serializes every shared-state mutation through one bounded command channel on a
//! tokio runtime owned by [`AppRuntime`]. It orchestrates `core-manager` (`CoreSupervisor`,
//! `ProfileService`, stores, candidate transactions) and `platform` (`SysproxyManager`).
//!
//! # GPUI integration contract (for the UI crate)
//!
//! 1. Keep the existing [`AppRuntime`] (`AppRuntime::new(2)?`) and window [`UiEvent`] channel for
//!    tray/window control. Create the business actor on its handle:
//!    ```no_run
//!    use gpui_proxy_app_service::{AppActor, AppActorOptions, AppPaths, AppRuntime, ProxyMode};
//!    # fn main() -> Result<(), Box<dyn std::error::Error>> {
//!    let runtime = AppRuntime::new(2)?;
//!    let mut opts = AppActorOptions::default();
//!    if let Ok(home) = std::env::var("GPUI_PROXY_HOME") {
//!        opts.paths = Some(AppPaths::new(home));
//!    }
//!    let handle = AppActor::spawn(&runtime.handle(), opts)?;
//!    let startup_handle = handle.clone();
//!    runtime.handle().spawn(async move {
//!        let _ = startup_handle.recover_startup().await;
//!        let _ = startup_handle.set_mode(ProxyMode::Rule).await;
//!    });
//!    // On tray/window exit, run `runtime.handle().tokio_handle().block_on(handle.shutdown())`
//!    // on a non-async thread; retry on `report.clean_exit == false` unless user chooses force-quit.
//!    // GPUI's application loop runs here; `runtime` is dropped on the main thread after it exits.
//!    # Ok(())
//!    # }
//!    ```
//!    Production paths default to `GPUI_PROXY_HOME` when set (otherwise `%APPDATA%\gpui-proxy` via
//!    explicit env / local app data resolution) and discover `mihomo.exe` from custom settings, an
//!    injected `core_path`, `<AppHome>/core`, or `resources/core`. Pass `AppPaths::new(temp_dir)`
//!    and `AppActorOptions::core_path` for isolated tests.
//! 2. Consume snapshots in GPUI `cx.spawn` via [`AppActorHandle::subscribe_snapshots`] (a tokio
//!    `watch` channel that naturally coalesces to the latest [`AppSnapshot`] — always use
//!    `borrow_and_update()` inside the loop, then update GPUI entities on the foreground thread).
//!    [`AppActorHandle::snapshot`] returns a synchronous clone for initial render. Optional discrete
//!    notifications/core status events arrive on the bounded channel from
//!    [`AppActorHandle::events`]; its capacity never blocks the actor and never carries the only
//!    copy of a command completion.
//! 3. Submit mutations with [`AppActorHandle::submit`] (bounded async backpressure) or
//!    [`AppActorHandle::try_submit`] (non-blocking). Each returns a [`Submission`] with an
//!    `operation_id` immediately and a per-command `oneshot` completion. Awaiting `Submission`
//!    yields a [`CommandCompletion`] (`{ operation_id, op_seq, result }`) — command completions are
//!    never dropped or faked. Typed convenience methods (`add_subscription`, `set_mode`, etc.)
//!    return `Result<T, AppError>` directly. [`AppCommand::Shutdown`] / [`AppActorHandle::shutdown`]
//!    runs graceful cleanup and returns [`ShutdownReport`]; `clean_exit == false` keeps the error
//!    list and keeps the actor alive so UI can fix the issue and retry `shutdown()`, or call
//!    [`AppActorHandle::force_shutdown`] to exit explicitly.
//! 4. Optimistic node selection: read `group.selection_seq` from `AppSnapshot.proxies.groups`.
//!    [`AppActorHandle::submit_select_node`] returns `selection_seq` synchronously inside
//!    `Submission`; results and snapshots bind `{ selection_seq, core_generation }`. Stale
//!    completions/snapshots (`selection_seq` older than local click, or mismatched
//!    `core_generation`) must be ignored by UI.
//!
//! Failed subscription input: on `add_subscription` failure (bad URL, HTTP error, or candidate
//! commit rejection), the returned `AppError` is redacted and the URL is not written to `profiles`
//! or snapshots (an already-downloaded source revision may exist with `active_revision == None`).
//! Keep the user's text field value in UI state on `Err` and clear it only on `Ok`.
//!
//! Security: subscription URLs, share-link text, node passwords, and `controller_secret` are
//! redacted from `Debug`, `AppError`, notifications, and snapshots. `SettingsSnapshot` never
//! contains `controller_secret`; `ProfileSummary` exposes only `has_url` and a redacted
//! scheme/host display URL. Live HKCU registry writes only happen through `platform`'s
//! `WindowsSystemProxy` and are never touched by automated tests without explicit opt-in.

use std::future::Future;
use std::io;

use tokio::runtime::{Builder, Handle, Runtime};

mod actor;
mod backend;
mod command;
mod error;
mod event;
mod redact;
mod snapshot;

#[cfg(test)]
mod tests;

pub use actor::{AppActor, AppActorHandle, AppActorOptions};
pub use command::{AppCommand, CommandKind, ProxyMode, SettingsPatch};
pub use core_manager::AppPaths;
pub use core_manager::metadata::UserInfo;
pub use core_manager::paths::GPUI_PROXY_HOME_ENV;
pub use core_manager::profile::ProfileKind;
pub use error::{AppError, AppErrorKind};
pub use event::{
    AppEvent, AppNotification, CommandCompletion, CommandOutcome, CoreRecoveryStatus,
    GroupDelayResult, NodeDelayResult, NotificationLevel, RecoveryReport, SelectionResult,
    ShutdownReport, SkippedNodeSummary, Submission, SubscriptionResult, SysproxyRecoveryStatus,
};
pub use snapshot::{
    ActorPhase, AppSnapshot, BusyOperation, BusySnapshot, CoreLifecycleState, CoreStatusSnapshot,
    ProfileSummary, ProfilesSnapshot, ProxiesSnapshot, ProxyGroupSnapshot, ProxyNodeSnapshot,
    SettingsSnapshot, SystemProxyOwnership, SystemProxySnapshot,
};

#[derive(Debug)]
pub enum UiEvent {
    BackgroundCompleted(String),
    HideWindow,
    ShowWindow,
    ToggleWindow,
    ExitRequested,
}

pub fn bounded_events() -> (
    async_channel::Sender<UiEvent>,
    async_channel::Receiver<UiEvent>,
) {
    async_channel::bounded(64)
}

pub struct AppRuntime {
    runtime: Runtime,
}

#[derive(Clone)]
pub struct RuntimeHandle {
    handle: Handle,
}

impl AppRuntime {
    pub fn new(worker_threads: usize) -> io::Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .build()?;
        Ok(Self { runtime })
    }

    pub fn handle(&self) -> RuntimeHandle {
        RuntimeHandle {
            handle: self.runtime.handle().clone(),
        }
    }
}

impl RuntimeHandle {
    pub fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(future)
    }

    pub fn tokio_handle(&self) -> &Handle {
        &self.handle
    }
}
