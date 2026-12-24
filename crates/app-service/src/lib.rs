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
//! # Additive P2 integration contract (for M12 / UI pages)
//!
//! - Connections & rules: [`AppSnapshot::connections`] (`ConnectionsSnapshot`) and
//!   [`AppSnapshot::rules`] (`RulesSnapshot`) carry `core_generation` and `op_seq` (or `0` for
//!   background polls), bounded `connections`/`rules` vectors (`max_connections_snapshot`,
//!   `max_rules_snapshot` in `AppActorOptions`), `total_count`, `truncated`, and `last_error`.
//!   Explicit commands `fetch_connections` / `fetch_rules` (or `AppCommand::FetchConnections` /
//!   `FetchRules`) only write into the shared snapshot when the core generation is unchanged, and
//!   their typed return values always carry the generation they were read from so UI must ignore
//!   mismatched generations. `close_connection(id)` / `close_all_connections()` return
//!   `ConnectionCloseResult` (`applied_to_current` false when the core restarted mid-close) and
//!   surface transport failures as `Err` (`AppErrorKind::ConnectionCloseFailed`).
//! - Connection polling visibility: call `set_connections_page_visible` and `set_window_visible`
//!   (or combined `set_connections_visibility`) from page mount/unmount and window show/hide or
//!   minimize/restore events. Polling runs on the actor's single loop timer ONLY while BOTH flags
//!   are true AND the core is `Running`; at most one background GET /connections request runs at a
//!   time in a cancellable task, so hiding either flag or stopping/restarting the core cancels the
//!   in-flight request immediately without blocking the actor and discards late results (no
//!   hidden-page polls publish). Check `visibility.polls_completed` or snapshot `revision` to
//!   observe completed polls.
//! - Streams: enable/disable with `start_stream(StreamKind::{Traffic, Memory, Logs}, log_level)`
//!   and `stop_stream(kind)`; `clear_logs()` empties the log view without restarting the socket.
//!   Streams bind to a running `core_generation`, reconnect via `core-api` (`StreamOptions` in
//!   `AppActorOptions`), cancel immediately on generation change (per-start `epoch` tags every
//!   stream notice and watch snapshot and stale-session notices/publications are rejected), and
//!   auto-restart on a new running
//!   generation while still enabled (once per generation; explicit `start_stream` retries after a
//!   `Closed` status). Consume latest-only `watch` streams via `subscribe_traffic` /
//!   `subscribe_memory` / `subscribe_logs` (or synchronous `traffic_snapshot` / `memory_snapshot` /
//!   `logs_snapshot`). `TrafficSnapshot.samples` holds at most `TRAFFIC_SAMPLE_CAPACITY` (60)
//!   `(up, down)` samples; `LogSnapshot.entries` holds at most `MAX_LOG_ENTRIES` (2000) items and
//!   batches on `log_flush_interval` (default 150ms). `LogSnapshot.evicted_oldest`,
//!   `LogSnapshot.dropped_frames`, `invalid_frames` and `total_dropped()` expose drop accounting.
//!   Statuses (`StreamConnectionStatus::{Connecting, Connected, Reconnecting, Closed, WaitingForCore}`)
//!   are never faked: initial connect failure returns `Err(AppErrorKind::StreamFailed)` and records
//!   `Closed { error }`. `AppSnapshot.streams` mirrors lightweight per-kind summaries.
//! - Subscription scheduling: `SetSubscriptionAutoUpdate` / `set_subscription_auto_update` and
//!   `SetSubscriptionInterval` / `set_subscription_interval` (persisted user override via
//!   `ProfileStore::set_user_interval`, 1..=8760 hours) update per-profile fields. The scheduler
//!   runs inside the actor loop and submits at most one due remote profile refresh per tick
//!   (`auto_refresh_tick_interval`), never concurrently with any other refresh on the actor, with
//!   in-memory failure backoff and respecting global `auto_update_subscriptions` and per-profile
//!   `auto_update`. Active profile `active_revision` advances only after candidate commit.
//! - Auto-launch & deep link: `set_auto_launch(bool)` writes via `platform` `AutoLaunchManager`
//!   (with readback verification) and persists `settings.auto_launch` only after success (on any
//!   post-mutation failure the exact prior `RunValueEntry` — absence/type/data — is restored and
//!   verified via readback; custom exact backends can be injected with
//!   `with_exact_auto_launch_backend` / `AutoLaunchRestoreBackend`);
//!   `SettingsPatch` intentionally does not carry `auto_launch` or `custom_core_path` so generic
//!   settings saves cannot fake registry effects. `set_custom_core_path(Option<PathBuf>)` persists
//!   an existing executable file path (or clears it) and rebuilds the core backend while stopped
//!   (rejected with `CoreLifecycle` while running). For `clash://install-config?url=...` or IPC
//!   `InstanceCommand::ImportUrl`, submit `request_deep_link_import` / `request_import_url`:
//!   both validate strictly and ONLY stage a redacted `DeepLinkImportPrompt` in
//!   `AppSnapshot::deep_link.pending_import` (plus a best-effort
//!   `AppEvent::DeepLinkImportRequested`) — they never download by themselves. Show the prompt in
//!   a confirmation dialog, then call `confirm_deep_link_import(request_id, name, activate)` to
//!   perform `add_subscription`, or `dismiss_deep_link_import(request_id)` to discard it. Stale or
//!   replayed `request_id`s fail with `AppErrorKind::DeepLinkConfirmationMismatch`. URL strings and
//!   deep links never appear in `Debug`, snapshots, or notifications (only redacted host display).
//!   `set_deep_link_registration(bool)` optionally registers/unregisters `clash://` via
//!   `DeepLinkRegistrar`. Inject `with_auto_launch_backend` / `with_deep_link_backend` (and
//!   `with_platform_exe_path`) with mock backends in tests so HKCU is never touched.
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
mod streams;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_p2;

pub use actor::{AppActor, AppActorHandle, AppActorOptions};
pub use backend::AutoLaunchRestoreBackend;
pub use command::{AppCommand, CommandKind, ProxyMode, SettingsPatch};
pub use core_api::LogLevel;
pub use core_manager::AppPaths;
pub use core_manager::metadata::UserInfo;
pub use core_manager::paths::GPUI_PROXY_HOME_ENV;
pub use core_manager::profile::ProfileKind;
pub use error::{AppError, AppErrorKind};
pub use event::{
    AppEvent, AppNotification, CommandCompletion, CommandOutcome, ConnectionCloseResult,
    CoreRecoveryStatus, GroupDelayResult, NodeDelayResult, NotificationLevel, RecoveryReport,
    SelectionResult, ShutdownReport, SkippedNodeSummary, Submission, SubscriptionResult,
    SysproxyRecoveryStatus,
};
pub use gpui_proxy_platform::autolaunch::RunValueEntry;
pub use snapshot::{
    ActorPhase, AppSnapshot, AutoLaunchSnapshot, AutoUpdateSnapshot, BusyOperation, BusySnapshot,
    ConnectionEntry, ConnectionsSnapshot, CoreLifecycleState, CoreStatusSnapshot,
    DEFAULT_AUTO_INTERVAL_HOURS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_RULES, DeepLinkImportPrompt,
    DeepLinkRegistrationStatus, DeepLinkSnapshot, LogLine, LogSnapshot, MAX_LOG_ENTRIES,
    MemorySnapshot, ProfileSummary, ProfilesSnapshot, ProxiesSnapshot, ProxyGroupSnapshot,
    ProxyNodeSnapshot, RuleEntry, RulesSnapshot, SettingsSnapshot, StreamConnectionStatus,
    StreamKind, StreamStateSummary, StreamsSnapshot, SystemProxyOwnership, SystemProxySnapshot,
    TRAFFIC_SAMPLE_CAPACITY, TrafficSnapshot, VisibilitySnapshot,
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
