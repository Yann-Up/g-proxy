//! UI-framework-agnostic business bridge for GPUI.
//!
//! [`AppActor`] serializes every shared-state mutation through one bounded command channel on a
//! tokio runtime owned by [`AppRuntime`]. It orchestrates `core-manager` (`CoreSupervisor`,
//! stores, candidate transactions), `subscription` (`ProfileService`), and `platform`
//! (`SysproxyManager`).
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
//!    opts.auto_start_core_after_recovery = true;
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
//!    Production user data and core data both live under the install/program directory (`<exe_dir>`,
//!    with core data at `<exe_dir>/core`) unless `GPUI_PROXY_HOME` overrides the root (then `<root>`
//!    and `<root>/core`). Kernel discovery checks custom settings, an injected `core_path`, that core
//!    data directory, or `resources/core`. Pass `AppPaths::new(temp_dir)` and
//!    `AppActorOptions::core_path` for isolated tests.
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
//! - Local YAML import & profile edit (M68 UI contract):
//!   `AppCommand::ImportLocalYamlFile { path, name, activate }` /
//!   `AppActorHandle::import_local_yaml_file(path, name, activate)` imports a user-selected local
//!   `.yaml`/`.yml` regular file (no URL fetching, symlinks/directories rejected, bounded read +
//!   depth/node/proxy-count/UTF-8 limits) and resolves to `CommandOutcome::LocalYamlFileImported`
//!   (`SubscriptionResult`; `ProfileKind::Local`, `url` stays `None`). `name: None` uses the file
//!   stem. `activate: true` applies the stored revision through the normal candidate transaction.
//!   `AppCommand::EditSubscription { profile_id, patch }` / `edit_subscription(profile_id, patch)`
//!   atomically persists `ProfileEditPatch { name, url, user_agent, update_policy }` (`None` leaves a
//!   field unchanged) and resolves to `CommandOutcome::ProfileUpdated(ProfileSummary)`. URL must be
//!   http/https without embedded credentials (`file://` rejected, URL only editable on `Remote`
//!   profiles); `user_agent: Some("")` clears the custom UA back to default `mihomo`. Editing never
//!   performs an implicit network download or core apply — call `refresh_subscription` afterwards
//!   to pull the new URL. Metadata edits bump a persisted `metadata_revision` token so any manual
//!   or auto refresh (and direct `ProfileService::refresh_profile`) started before the edit is
//!   discarded as stale at store commit — explicit stale error for manual/direct refresh, quiet
//!   drop for auto refresh without persisting/applying or counting success/failure.
//!   `SubscriptionUpdatePolicy` is `Auto` (default: direct then proxy fallback),
//!   `Direct` (direct only) or `Proxy` (local core proxy only, fails `ProfileDownload` if unavailable).
//! - Subscription scheduling: `SetSubscriptionAutoUpdate` / `set_subscription_auto_update` and
//!   `SetSubscriptionInterval` / `set_subscription_interval` (persisted user override via
//!   `ProfileStore::set_user_interval`, 1..=8760 hours) update per-profile fields. The scheduler
//!   runs on a scheduler timer inside the actor loop and starts at most one due remote profile
//!   refresh per tick (`auto_refresh_tick_interval`). Network downloads run on a spawned background
//!   task with a cancellation token (off the actor loop, so UI commands and shutdown never block on
//!   download timeouts) and are cancelled on shutdown or host switch. Both starting and applying a
//!   background refresh are skipped while `host_switch` or `host_ownership_unconfirmed` is pending,
//!   with in-memory failure backoff and respecting global `auto_update_subscriptions` and
//!   per-profile `auto_update`. Active profile `active_revision` advances only after candidate commit.
//! - Auto-launch & deep link: `set_auto_launch(bool)` writes via `platform` `AutoLaunchManager`
//!   (with readback verification) and persists `settings.auto_launch` only after success (on any
//!   post-mutation failure the exact prior `RunValueEntry` — absence/type/data — is restored and
//!   verified via readback; custom exact backends can be injected with
//!   `with_exact_auto_launch_backend` / `AutoLaunchRestoreBackend`);
//!   `SettingsPatch` intentionally does not carry `auto_launch` or `custom_core_path` so generic
//!   settings saves cannot fake registry effects. `set_silent_start_to_tray(bool)` persists
//!   `settings.silent_start_to_tray` and, when auto-launch is enabled, rewrites the Run command with
//!   or without `gpui_proxy_platform::autolaunch::SILENT_START_ARG` (with rollback on failure).
//!   `set_custom_core_path(Option<PathBuf>)` persists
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
//! # Additive P3 host-switching contract (TUN / privileged service)
//!
//! - Enable/disable TUN with [`AppActorHandle::set_tun_enabled`] (`true` = ordinary local host to
//!   service TUN host; `false` = explicit service stop to ordinary host). [`AppActorHandle::set_tun_stack`]
//!   validates and saves `tun_stack` (`system`/`gvisor`/`mixed`). Repeated `set_tun_enabled` for an
//!   already-active mode is idempotent and does not issue duplicate `start_core` calls or port changes.
//! - `AppSnapshot.active_host` is the currently attached host. `SettingsSnapshot::tun_enabled` (and
//!   `AppSnapshot::tun.enabled`) is the last committed/rolled-back user mode flag; it is never used as
//!   switch progress. `AppSnapshot::tun.active` becomes `true` only after target commit and host switch.
//!   `AppSnapshot::host_switch` exposes `{ operation_id, from_host, to_host, phase, prev_system_proxy_enabled }`
//!   with phases `Prepared`, `OldStopped`, `TargetStarted`, `Committed`, persisted atomically in
//!   `ui-state.json` in that order.
//! - Startup reconciles persisted `host_switch` in `finalize_startup` before the handle is returned and
//!   before any local core or system-proxy start. Target `operation_status` Committed completes the
//!   switch; InProgress is bounded-polled; Failed/Interrupted/NotFound or unverified targets run bounded
//!   compensation back to the original committed host (or safe stopped state) before clearing
//!   `host_switch`. Service status is queried at startup whenever the service is installed, regardless
//!   of `tun_enabled`. Unreachable service endpoints during an unresolved switch leave `host_switch`
//!   intact, block local core starts and system-proxy enable, and set `recoverable_error`. A failed
//!   in-process switch whose compensation cannot reach the service clears `host_switch` (releasing
//!   the command mutex and retrying any stale disk clear for that operation id) while keeping
//!   `host_ownership_unconfirmed` until live service status or trusted SCM state confirms safety, so
//!   local core starts and manual/auto refresh apply stay blocked meanwhile. Background
//!   service adoption only switches transport after confirmed local PID exit and confirmed proxy-off;
//!   local stop, proxy coordination or safe-stop verification failures stay unresolved/recoverable and
//!   never persist unverified false mode flags or clear `host_switch`. Internal core-change proxy sync
//!   also performs a live fail-closed service/`host_switch` check immediately before writing.
//! - Service/TUN/progress/repair state lives in `AppSnapshot::service` (`installed`, `install_required`,
//!   `install_requirement`, `connection`, `connected`, `reconnecting`, `state`, `desired_running`,
//!   `tun_active`, ports/generations, `recoverable_error`) and `AppSnapshot::recoverable_error`.
//!   Recoverable errors stay in snapshots after compensation until a successful switch or
//!   [`AppActorHandle::clear_recoverable_error`]. Repair entry points: [`AppActorHandle::retry_host_switch`],
//!   [`AppActorHandle::reconnect_service`], [`AppActorHandle::refresh_service_status`], and safe return to
//!   ordinary via `set_tun_enabled(false)`. TUN mode shutdown honors `service_keep_running_on_ui_exit`
//!   (default `true`: IPC disconnect only; `false`: explicit service stop with confirmed TUN release).
//! - TUN and user system proxy are mutually exclusive in both explicit set/toggle commands and internal
//!   core-change sysproxy sync: enabling system proxy is rejected (`TunSystemProxyConflict` or
//!   `HostSwitchInProgress`) while service TUN is active, `desired_running=true`, or `host_switch` is
//!   pending. The privileged service never writes user HKCU; the UI only closes/restores app-owned proxy.
//! - Production service access uses `core-api::ServiceTransport` (`service_transport_options` /
//!   `with_service_pipe_name`). Tests can inject any [`ServiceClient`] with `with_service_client` and set
//!   installation state via `with_service_installed` so no SCM service installation, UAC, TUN adapter, or
//!   route changes occur.
//!
//! # Product P-2 UWP loopback exemption contract (for M73 UI)
//!
//! - Read state via `handle.query_uwp_loopback_exemptions().await` or passively via
//!   `subscribe_snapshots()` -> `AppSnapshot::uwp_loopback` (`UwpLoopbackSnapshot`). Entries in
//!   `containers` (`service_ipc::UwpLoopbackContainer`) carry `sid` (`S-1-15-2-...`), package
//!   `name`, optional sanitized `display_name`, readback `exempt` and `capability_flags`
//!   (`platform::uwp_loopback::CAP_FLAG_*`). Enumeration returns all bounded valid AppContainers
//!   (`<= 4096`); UI filters by package/display name for Microsoft Store / Xbox / UWP apps.
//! - Toggle selectively with `handle.set_uwp_loopback_exemption(sid, enabled).await` (never an
//!   "enable all" call). The privileged service validates `sid` against fresh enumeration and runs
//!   read-modify-write preserving all unrelated exemptions plus post-set readback; the actor then
//!   refreshes the list so returned `containers` reflect actual readback. Never coalesce or treat
//!   `in_flight` / `Ok` before commit as applied state; TUN/system-proxy locks and `core_generation`
//!   do not gate UWP operations.
//! - Truthful capability (`UwpLoopbackSnapshot::capability`): `NotQueried` initially before any query;
//!   `ServiceRequired` in local/no-service mode (query returns `Ok` with `ServiceRequired`, toggle
//!   returns `Err(AppErrorKind::ServiceNotInstalled)` — no local mutation or UAC); `ElevationRequired` /
//!   `AccessDenied` on service permission failures (`Err` kind `SystemProxyFailed`, exact status on
//!   capability); `Unavailable` on service unreachable/unsupported (`ServiceUnavailable`); `Available`
//!   on verified service responses (`last_error` redacted on failure). `elevation_required()` and
//!   `requires_service()` helpers mirror the enum.
//! - Off-actor execution and stale isolation: all pipe I/O runs on spawned tokio tasks bounded by
//!   `UWP_ACTOR_TASK_TIMEOUT` (40s) with max 8 concurrent in-flight UWP requests (excess rejected
//!   with `AppErrorKind::QueueFull`); the actor loop never blocks on pipe I/O. Commit is monotonic by
//!   internal `request_seq`: an older result finishing after a newer one never overwrites shared
//!   snapshot state and its caller gets an `Err` (`SystemProxyFailed`) message stating supersession;
//!   invalid SIDs or unknown container SIDs fail with `AppErrorKind::SettingsInvalid`. Match `last_request_id`
//!   (`Uuid`, unique per request) and `revision` when correlating UI responses. `Debug` on UWP types
//!   redacts raw container names/display strings.
//! - Service IPC (`service_ipc`): `ServiceCommand::ListUwpLoopback { operation_id }` is a non-journaled
//!   read-only query returning `ServiceResult::ListUwpLoopback(ListUwpLoopbackResult { containers,
//!   configured_exempt_sid_count, elevated })` (never touches journal 1 MiB stored-result cap).
//!   `ServiceCommand::SetUwpLoopback(SetUwpLoopbackCommand { operation_id, op_seq (>0),
//!   app_container_sid, enabled })` is journaled/idempotent (`OperationState::Completed` on success,
//!   `Rejected` on `InvalidRequest`, `Failed` otherwise; replays return stored result without
//!   re-writing) returning `ServiceResult::SetUwpLoopback(SetUwpLoopbackResult { container,
//!   configured_exempt_sid_count })`. Service-side commands execute only after pipe client SID
//!   authorization (authorized SID / Administrators / SYSTEM), never write HKCU and never expose
//!   core secrets. Service handler timeouts (`UWP_LIST_TIMEOUT`/`UWP_SET_TIMEOUT` = 8s) include
//!   UWP mutex wait; timed-out blocking workers retain the UWP mutex until completion. Cross-process
//!   writers using `CheckNetIsolation` do not share this mutex (documented in `platform::uwp_loopback`).
//!
//! # Product P-2 backup & global hotkeys contract (M75)
//!
//! - Backup: `export_backup(path)` writes a versioned (`BACKUP_SCHEMA_VERSION`, `format =
//!   "gpui-proxy-backup"`) JSON file of at most `MAX_BACKUP_BYTES` (2 MiB) via atomic no-clobber
//!   creation (`AlreadyExists` / `AppErrorKind::StorageFailed` without overwriting). It contains
//!   only allowlisted user preferences (never `controller_secret`, `system_proxy_enabled`,
//!   `tun_enabled`, `auto_launch` or `custom_core_path`) and existing global/profile Merge YAML
//!   associated by opaque local `profile_id`. Merge templates containing credential/secret keys or
//!   provider subscription URLs are refused. `Debug` and errors never include destination/source
//!   paths or raw OS error strings.
//! - `import_backup(path)` / `import_backup_with_options` read a regular non-symlink local file with
//!   no network access, validate strict JSON (unknown fields rejected), preferences, canonical
//!   global hotkeys, YAML size/depth/node bounds and the effective candidate config for every local
//!   profile BEFORE touching files. Default `MissingProfilePolicy::Reject` fails without recreating
//!   subscriptions; explicit `SkipMissing` skips missing profile layers and reports the count.
//!   Commits use conditional sha256/expected-absent merge writes plus conditional settings save with
//!   prior `.bak` rotation and rollback. Core candidate rejection (`Rejected`) restores prior
//!   settings/merge files; post-commit (`Committed`/`Uncertain`) errors KEEP committed files and
//!   return `Err` explicitly stating they were not rolled back. Non-core hotkey conflicts/skips on a
//!   committed import return `Ok` with non-empty `warnings` and UI shows warning state, never plain
//!   success. UI uses GPUI async native file dialogs and `backup_op_seq` + settings edit-seq checks
//!   to avoid stale completions or overwriting dirty inputs.
//! - Hotkeys: `AppSettings::global_hotkeys` (`GlobalHotkeys`, absent = both disabled in legacy
//!   settings) persists canonical strings validated for modifiers, VKs, reserved combos and
//!   duplicates. `set_global_hotkeys` saves settings then applies via the platform
//!   `GlobalHotkeyRuntime` (`with_hotkey_runtime` injects mocks in tests; never real RegisterHotKey).
//!   `AppSnapshot::hotkeys` exposes truthful `Disabled`/`Registered`/`Conflict`/`Failed` per-action
//!   state; healthy unchanged configs are not re-registered. Runtime events carry registration
//!   `generation` and are routed into normal `AppCommand::ToggleSystemProxy` / `CycleProxyMode`
//!   envelopes (stale generation, duplicate pending or disabled-action triggers dropped). Hotkeys
//!   are unregistered and the worker loop shut down cleanly before actor exit. `cycle_proxy_mode`
//!   cycles rule → global → direct → rule through the candidate commit path.
//!
//! Failed subscription input: on `add_subscription` failure (bad URL, HTTP error, or candidate
//! commit rejection), the returned `AppError` is redacted and the URL is not written to `profiles`
//! or snapshots (an already-downloaded source revision may exist with `active_revision == None`).
//! Keep the user's text field value in UI state on `Err` and clear it only on `Ok`.
//!
//! # Product P-1 Merge integration contract (for M66 UI)
//!
//! - [`MergeTarget::Global`] addresses `<AppHome>/global-merge.yaml`; [`MergeTarget::Profile`]
//!   addresses `<AppHome>/profiles/<profile_id>/merge.yaml` and requires an existing profile.
//!   Merge layers compose as `source → global merge → profile merge → app-owned forced fields` and
//!   are statically checked with `apply_merge_layer` + `validate_static_config`.
//! - All Merge operations run through the serialized, bounded `AppActor` command channel (never
//!   call them with `block_on` on the UI thread). File I/O and directory/editor shell calls execute
//!   in `spawn_blocking`. Merge commands are never coalesced.
//! - `read_merge(target)` returns `MergeDocument` (raw user YAML for the editor plus `content_sha256`
//!   and `content_sha256 == None` when absent; raw content may contain user secrets — do not log it;
//!   its `Debug` is redacted). `validate_merge(target, text)` returns `Ok(report)` with `report.valid`
//!   (`false` also covers inputs over `MAX_MERGE_YAML_BYTES` = 1 MiB); when valid,
//!   `report.effective_config_yaml` holds a size-bounded semantic candidate with passwords, UUIDs,
//!   secrets, authorization/token headers and URL credential paths/queries masked. It never applies.
//! - `save_merge_expected(target, text, apply, Some(sha256))` performs a backend conditional save:
//!   the target's current bounded sha256 is re-checked inside the persistence write path after the
//!   temp file is flushed and immediately before the atomic rename, in one synchronous blocking
//!   closure. On mismatch (or when the file vanished) it fails with `AppErrorKind::MergeExternalModified`
//!   without writing and without hot-applying. `expected_sha256 == None` (also exposed as
//!   `create_merge_if_absent`) means expected-absent create-only using OS-atomic no-clobber
//!   creation (`MoveFileExW` rename without replacement on Windows): an existing file is never
//!   overwritten and also returns `MergeExternalModified`.
//!   Explicit user force-overwrite remains `save_merge_with_apply` (`MergeWriteCondition::Unconditional`).
//!   Cross-process note: non-cooperating external editors share no cross-process lock with AppActor,
//!   so hash-checked replace cannot eliminate the tiny final read-to-rename syscall window against an
//!   arbitrary external process; expected-absent create and AppActor-serialized saves are fully
//!   clobber-free. This replaces any UI-only precheck and never claims a separate UI `read_merge` check
//!   is an atomic CAS.
//! - `save_merge(target, text)` (or `save_merge_with_apply(target, text, false)` to skip hot reload)
//!   performs an explicit unconditional write (intentional overwrite), validates first, atomically
//!   writes `merge.yaml` via same-directory flush+rename, and hot-applies
//!   to the running core only when `target` affects it (`Global` always; `Profile` only when active).
//!   Static validation failure returns `Err(AppErrorKind::CoreConfigRejected)` with no file write.
//!   Definite pre-commit rejection (`Rejected`, including candidate input construction failure or
//!   explicit service/kernel rejection before commit) preserves active LKG and rolls `merge.yaml`
//!   back to its previous bytes. `Committed` (backend confirmed `apply_config`/`start_core` or local
//!   commit, then status/reconciliation failed) and `Uncertain` (timeout/transport/5xx outcome
//!   unknown) BOTH keep the new `merge.yaml` and return the error honestly. On service failures the
//!   actor also performs a bounded status re-read so `snapshot.core` reflects verified service
//!   state (or keeps the last known verified generation when status is unreachable — never a
//!   fabricated one). Saving a non-active profile merge or saving while stopped returns
//!   `applied_to_core == false` after a successful atomic write.
//! - After external editing, `reload_merge(target)` re-reads the on-disk file from `spawn_blocking`,
//!   revalidates and hot-applies when relevant and running. On invalid disk content it fails with
//!   `CoreConfigRejected` and leaves BOTH the active runtime config and the user's file untouched.
//! - `open_merge_directory(target)` invokes `platform::shell::open_directory` off the UI thread and
//!   returns `launched: true` on success. `open_merge_in_editor(target)` currently has no
//!   `platform::shell` file-open primitive, so with the default backend it returns `Ok` with
//!   `launched: false`, `editor_deferred: true` and a verified safe absolute `file_path` (plus
//!   `directory` and `exists`) without launching anything: M66 must hand `file_path` to its non-blocking
//!   UI/OS editor opener rather than calling ShellExecute on the UI thread. If `exists == false` and
//!   the chosen editor needs an existing file, create it off the UI thread via
//!   `create_merge_if_absent(target, "")` (expected-absent atomic create, never clobbers) first.
//!   Call `reload_merge(target)` when the user clicks
//!   apply. Custom `ConfigShellBackend`s injected via `with_config_shell_backend` can implement
//!   `supports_open_file`/`open_file` for tests or future platform support.
//!
//! # Product P-1 Providers integration contract (for M69 UI)
//!
//! - `AppSnapshot.providers` ([`ProvidersSnapshot`]) is a bounded (`DEFAULT_MAX_PROVIDERS` entries
//!   per kind, with `proxy_total_count`/`rule_total_count` and `proxy_truncated`/`rule_truncated`),
//!   redacted summary bound to `core_generation`: proxy provider names, vehicle types, node counts,
//!   optional `ProviderUsageSnapshot` (`upload`/`download`/`total`/`expire_unix` stay `None` when the
//!   core omits them — never fabricated zero; zero or missing expiry is `None`) and parsed RFC3339
//!   `updated_unix`; rule provider `rule_count`, `behavior`, `format`, `vehicle_type` and
//!   `updated_unix`. It never carries node objects, passwords, test URLs, or subscription URLs.
//! - `fetch_providers()` (`AppCommand::FetchProviders`) only issues read-only GETs for both provider
//!   lists; opening a page never triggers implicit PUT refreshes or health checks. Partial read
//!   failures (for example rule providers denied by legacy service route policy while proxy
//!   providers succeed) are reported per kind via `proxy_last_error` / `rule_last_error` without
//!   hiding the successful list.
//! - Single and batch commands run in one dedicated background slot off the actor/UI loop with a
//!   bounded in-flight queue and bounded inner batch concurrency (4). Duplicate in-flight or queued
//!   actions are rejected with `AppErrorKind::QueueFull`. Per-provider pending state is published in
//!   `BusySnapshot` (`refreshing_proxy_providers`, `refreshing_rule_providers`,
//!   `healthcheck_proxy_providers`, and the `*_all_*` / `fetching_providers` flags).
//! - Single commands (`refresh_proxy_provider`, `refresh_rule_provider`,
//!   `healthcheck_proxy_provider`) return `ProviderActionReport` on success and `Err(AppError)` on
//!   failure; batch commands (`refresh_all_proxy_providers`, `refresh_all_rule_providers`,
//!   `healthcheck_all_proxy_providers`) return `ProviderActionReport` with exact per-item
//!   `ProviderActionStatus::{Succeeded, Failed, Unsupported}` and counts. Successful refreshes
//!   re-read the list off-loop so `updated_unix`/usage update in the published snapshot.
//! - Rule refreshes use mihomo `PUT /providers/rules/{name}` (the real supported rule update API).
//!   mihomo has no rule-provider healthcheck endpoint: `healthcheck_rule_provider` always fails with
//!   `AppErrorKind::ProviderCapabilityUnsupported` and issues zero network requests. Service-mode
//!   route denials (`MethodDenied`/`RouteDenied` from `service-ipc`) also surface as
//!   `ProviderCapabilityUnsupported` rather than fake success.
//! - Every result and snapshot publication checks `core_generation`, active host, and pending host
//!   switch at completion. Queued and active provider entries carry their enqueue-time
//!   `(core_generation, host)` context and are compared individually on reconciliation: routine
//!   same-generation/host polls preserve pending work, while real generation/host transitions (or
//!   pending host switches) cancel only stale entries with `AppErrorKind::ProviderStaleGeneration`
//!   without overwriting the newer
//!   snapshot. UI must still compare result `core_generation` against its current generation.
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
mod backup;
mod command;
mod diagnostics;
mod error;
mod event;
mod host_switch;
mod merge;
mod redact;
mod snapshot;
mod streams;
mod uwp;

#[cfg(test)]
pub(crate) mod tests;

pub use actor::{
    AGENT_STATUS_SCHEMA_VERSION, AgentStatusSnapshot, AppActor, AppActorHandle, AppActorOptions,
    AppUpdateLaunchOutcome, DEFAULT_AGENT_NO_PROXY, DEFAULT_APP_UPDATE_COOLDOWN,
    DEFAULT_APP_UPDATE_INITIAL_DELAY, default_app_root_dir, default_core_data_dir,
    default_sandbox_data_root,
};
pub use actor::{
    DEFAULT_DELAY_CONCURRENCY, GeoUpdateEvent, GeoUpdateProgress, GeoUpdateReport, GeoUpdateStage,
    GeoUpdateTicket, MAX_DELAY_CONCURRENCY,
};
pub use backend::AutoLaunchRestoreBackend;
pub use backend::{ServiceClient, ServiceFut, ServiceUnitFut};
pub use backup::{
    BackupExportReport, BackupImportOptions, BackupImportReport, MissingProfilePolicy,
};
pub use command::{AppCommand, CommandKind, ProxyMode, SettingsPatch};
pub use core_api::LogLevel;
pub use core_manager::AppPaths;
pub use core_manager::backup::{
    BACKUP_SCHEMA_VERSION, MAX_BACKUP_BYTES, validate_local_backup_path_shape,
};
pub use core_manager::hotkeys::GlobalHotkeys;
pub use core_manager::logs::is_process_path_rule;
pub use core_manager::paths::GPUI_PROXY_HOME_ENV;
pub use core_manager::settings::{MAX_TEST_TIMEOUT_MS, MIN_TEST_TIMEOUT_MS};
pub use core_manager::tun_dns::{
    MAX_FAKE_IP_FILTER_APPEND, MAX_UPSTREAM_DNS,
    default_fake_ip_filter as default_fake_ip_filter_baseline,
};
pub use diagnostics::{
    DIAGNOSTIC_BUNDLE_VERSION, DiagnosticBundle, DiagnosticConfigSummary, DiagnosticCoreSummary,
    DiagnosticExportResult, DiagnosticHostSummary, DiagnosticLogEntry, DiagnosticLogsSummary,
    DiagnosticSystemInfo, MAX_DIAGNOSTIC_BUNDLE_BYTES, MAX_DIAGNOSTIC_CONFIG_YAML_CHARS,
    MAX_DIAGNOSTIC_LOG_ENTRIES, MAX_DIAGNOSTIC_LOG_LINE_CHARS, default_diagnostic_file_name,
    redact_diagnostic_error_text, validate_diagnostic_destination,
};
pub use error::{AppError, AppErrorKind};
pub use event::{
    AppEvent, AppNotification, CommandCompletion, CommandOutcome, ConnectionCloseResult,
    CoreRecoveryStatus, GroupDelayResult, NodeDelayResult, NodesDelayResult, NotificationLevel,
    RecoveryReport, SelectionResult, ShutdownReport, SkippedNodeSummary, Submission,
    SubscriptionResult, SysproxyRecoveryStatus,
};
pub use gpui_proxy_platform::app_update::AppInstallMode;
pub use gpui_proxy_platform::autolaunch::RunValueEntry;
pub use gpui_proxy_platform::hotkey::{HotkeyAction, HotkeyChord, HotkeyRegistrationState};
pub use host_switch::{HostKind, HostSwitchPhase, HostSwitchRecord};
pub use merge::{
    ConfigNotice, ConfigShellBackend, MAX_MERGE_YAML_BYTES, MergeApplyResult, MergeDocument,
    MergeOpenMode, MergeOpenResult, MergeTarget, MergeValidationReport, MergeWriteCondition,
    PlatformConfigShellBackend,
};
pub use service_ipc::route::validate_expected_status;
pub use snapshot::{
    ActorPhase, AppSnapshot, AppUpdateDownloadStatus, AppUpdateSnapshot, AutoLaunchSnapshot,
    AutoUpdateSnapshot, BusyOperation, BusySnapshot, ConnectionEntry, ConnectionsSnapshot,
    CoreLifecycleState, CoreStatusSnapshot, DEFAULT_AUTO_INTERVAL_HOURS, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_PROVIDERS, DEFAULT_MAX_RULES, DeepLinkImportPrompt, DeepLinkRegistrationStatus,
    DeepLinkSnapshot, DelayProbeSnapshot, FakeIpFlushResult, FakeIpFlushSnapshot,
    HotkeySlotSnapshot, HotkeysSnapshot, LogLine, LogSnapshot, MAX_LOG_ENTRIES, MemorySnapshot,
    NodeDelayMeta, ProfileSummary, ProfilesSnapshot, ProviderActionItemResult,
    ProviderActionReport, ProviderActionStatus, ProviderKind, ProviderOperation,
    ProviderUsageSnapshot, ProvidersSnapshot, ProxiesSnapshot, ProxyGroupSnapshot,
    ProxyNodeSnapshot, ProxyProviderEntry, RecoverableErrorSnapshot, RuleEntry, RuleProviderEntry,
    RulesSnapshot, ServiceConnectionState, ServiceInstallRequirement, ServiceSnapshot,
    SettingsSnapshot, StreamConnectionStatus, StreamKind, StreamStateSummary, StreamsSnapshot,
    SystemProxyOwnership, SystemProxySnapshot, TRAFFIC_SAMPLE_CAPACITY, TrafficSnapshot,
    TunSnapshot, VisibilitySnapshot,
};
pub use subscription::app_update::{
    AppUpdateArtifactKind, AppUpdateAsset, AppUpdateCheckOptions, AppUpdateCheckResult,
    AppUpdateSourcePreference, DEFAULT_APP_RELEASES_API_URL, DEFAULT_CNB_REPO, DEFAULT_GITHUB_REPO,
    ResolvedUpdateSource, compare_semver,
};
pub use subscription::metadata::UserInfo;
pub use subscription::profile::{
    ProfileEditPatch, ProfileKind, SubscriptionUpdatePolicy,
    validate_subscription_url as validate_profile_subscription_url,
    validate_user_agent as validate_profile_user_agent,
};
pub use uwp::{UwpLoopbackCapability, UwpLoopbackSnapshot};

#[derive(Debug)]
pub enum UiEvent {
    ReloadTheme,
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
