# Live Interface Verification (M6)

## Automated checks

Run from worktree root with `--locked` (no `Cargo.lock` changes, no new dependencies):

- `cargo fmt --all -- --check` — passes.
- `cargo check --workspace --all-targets --locked` — passes.
- `cargo test --workspace --locked` — all workspace suites pass (0 failures). For the app crate this includes pure validation/formatting unit tests and `app_actor_profile_proxy_settings_and_shutdown_integration`, which uses an isolated temporary `AppPaths` root, a loopback-only fixture subscription server, and pinned `resources/core/mihomo.exe` (`GPUI_PROXY_TEST_CORE` override supported). The integration test verifies:
  - startup recovery and isolated non-conflicting port settings;
  - failed subscription add (invalid scheme and closed loopback port with a query token marker) returns an error whose display text does not contain the token/query and leaves `profiles` unchanged;
  - successful fixture add with parsed `userinfo` metadata and redacted `url_display` (`scheme://host:port/<redacted>`), followed by an injected `503` refresh failure (asserting error redaction, unchanged `active_revision`, active profile and existing `userinfo` intact) and then a subsequent successful refresh recovery (asserting matching `profile_id`, non-empty `imported_count`, `skipped_count == 0`, non-empty `active_revision` and `userinfo.download == 2_097_152` restored from the subscription header);
  - real mihomo `start_core` to `Running` on the requested mixed port, real `Proxy`/group snapshot population, `select_node`, node/group delay commands, `set_mode` global/rule candidate commits, non-core settings updates, profile delete, and `shutdown()` returning `clean_exit == true` with core `Stopped`.

`GPUI_PROXY_TEST_CORE=<path-to-pinned-mihomo.exe>` pins the core explicitly in tests; without it the test locates `../../resources/core/mihomo.exe` relative to `crates/app` and skips only core-lifecycle steps if the binary is absent.

## Launched UI verification (real GPUI window on Windows)

Ran `target/debug/gpui-proxy.exe` with an isolated `GPUI_PROXY_HOME` (a temporary directory inside `target/tmp`), `GPUI_PROXY_CORE_PATH` pointing to pinned `mihomo.exe` (`Mihomo Meta v1.19.35 windows amd64`), and a loopback-only Python fixture server (`http://127.0.0.1:<port>`) serving test YAML (`Local-Alpha`, `Local-Beta`, groups `Proxy` and `Media`, no credentials, no GEOIP dependency). No real subscription endpoint was used. Another pre-existing `gpui-proxy.exe` instance on the machine was left untouched (isolated `GPUI_PROXY_HOME` skips the per-user single-instance mutex).

Driven with KimiCU native mouse/keyboard input, screenshots, and UIA accessibility trees:

- **UIA / accessibility labels**: navigation buttons (`打开…页面`), core controls (`启动内核`, `停止内核`, etc.), mode buttons, group tabs (`选择策略组 …，类型 …，共 … 个节点`), node cards (`选择节点 …，类型 …，延迟 …`), switches (`checked=on/off`), and labeled edit controls (`订阅地址 URL`, `订阅名称（可选）`, `搜索节点`, settings fields) all expose Chinese accessible names. Icon-only buttons (`最小化到托盘`) have `accessibility_label` and tooltip.
- **Keyboard reachability & focus**: `Tab` moved focus between sidebar buttons; inputs showed the focus ring; buttons and switches activated via `Enter`/`Space`; `Switch` toggled `checked=on` to `off` via focus + `Space` and persisted via actor. Global shortcuts `Ctrl+1`..`Ctrl+6` and `Ctrl+Q` were verified from root-window focus and child-control focus after moving handlers to `App::on_action` (element-level handlers were missed when native window root had focus).
- **Subscription form**: local invalid `ftp://` URL + `Enter` produced inline red error and status error with input preserved. Backend network failure produced loading state (`正在添加…` spinner button, disabled inputs, status `正在下载、解析并应用订阅配置…`) followed by inline error (`添加订阅失败：…`), red error toast, and preserved input; error text contained no query token. Successful add (via `Enter` in the optional name field — a gap found and fixed during verification) showed loading then success status, cleared both inputs, and rendered real metadata: active pill, redacted URL (`http://127.0.0.1:<port>/<redacted>`, query/path hidden), update interval/relative time, short revision, traffic progress bar (`已用 6.0 MB / 10.0 GB`), expire countdown (`1103 天后到期`), and disable of redundant `设为当前`. Refresh via `立即更新` and two-step delete (`确认删除`/`取消`) were exercised.
- **Settings**: invalid mixed port `99999` + `Enter` retained `99999` and showed inline error and dirty-state notice; valid ports `55787`/`55788` and loopback test URL saved via `保存网络与测速设置` hot-reloaded the running core (`实际监听 55787 / 55788`) and matched `settings.json`. Restarting the app with the same isolated `GPUI_PROXY_HOME` reloaded persisted profile and port settings.
- **Proxies & core**: real groups (`Proxy`, `Media`, `GLOBAL`) and nodes rendered with types, selected state, and untested delay labels. `当前组测速` showed loading and updated real delay states (`DIRECT` `2 ms` green, failing node `超时` red, `未测速` gray) with status `1 / 3 个节点返回延迟`. Search `Beta` filtered to `显示 1 / 3 个节点`. Clicking `Local-Beta` converged to core selection (`已切换 Proxy → Local-Beta`). Mode switch to `全局` via keyboard focus + `Enter` showed visible focus ring and updated mode; `Media` tab switched groups. Core start/stop/restart/recover buttons reflect `CoreLifecycleState` and `snapshot.busy`.
- **Logs**: shows bounded real UI session events (actor notifications, core transitions, command results, local validation errors) with level filter buttons, clear-view button, UTC timestamps, and no subscription URLs.
- **Tray and exit**: window `X` with `close_to_tray=true` hid the window while keeping the process and core running (`IsWindowVisible == False`, process alive) and the window could be restored. With `close_to_tray=false` and core running, window `X` ran `shutdown()` and exited cleanly; `Ctrl+Q` with child focus and global `App::on_action` also exited cleanly. After each clean exit, UI process and its `mihomo.exe` child were gone, `ui-state.json` had `last_exit_clean = true`, and `system_proxy_enabled` remained `false`.
- **Fixed from verification findings**: added `PressEnter` submit on optional subscription name input, moved global shortcuts to `App::on_action`, gave each page its own scroll element id so navigating from a scrolled page does not clip the next page, and removed duplicate captions above settings inputs.

## Review round 1 rework verification

Fixes for the 2 P1 and 3 P2 review findings on `756e31d` and their regression coverage:

- **Unclean forced exit terminal**: `resolve_exit_report(force, result)` returns `ExitResolution::Quit` for any `Ok` report from `force_shutdown` (including `clean_exit == false`) as well as clean normal `shutdown`, and sets `exit_done` before `app.quit()`. Tests: `unclean_forced_exit_is_terminal_while_unclean_normal_exit_can_retry` (synthetic unclean `ShutdownReport` with external-proxy preservation error, normal retryable path, and `Err` path) and `actor_force_shutdown_is_terminal_and_cached_in_real_actor` (real AppActor `force_shutdown` returns cached terminal report).
- **Unrelated settings edits and post-submit edits preserved**: `update_settings_patch` now takes `SettingsPatchOrigin::{Form, Preference}`. Preference completions never clear `settings_dirty` or sync text inputs. Form submissions capture `settings_edit_seq` (incremented on every `InputEvent::Change`); completion syncs/clears dirty only when `settings_edit_seq` is unchanged, otherwise keeps newer input and dirty banner and reports `已保存刚提交的值；保存期间的新输入尚未保存`. Test: `settings_completion_preserves_unrelated_dirty_form_and_newer_input`. Verified on the launched window:
  - typed `17890` in mixed port, toggled `自动更新订阅` via focus + `Space` -> switch persisted (`checked=off`, `设置已保存` toast), port input still `17890` and dirty banner still visible;
  - with core running, clicked `保存网络与测速设置` then appended `?extra=1` to test URL during in-flight candidate apply -> persisted `settings.json` `test_url` was the submitted `http://127.0.0.1:<port>/health` while the UI input retained `http://127.0.0.1:<port>/health?extra=1` and the dirty banner stayed.
- **Stale selection completions gated**: `NodeSelectionState` tracks latest `{seq, generation}` ticket per group alongside optimistic entry; `complete` returns `None` and changes nothing (including `action_error` and optimistic node) when ticket seq or core generation is superseded, and latest success clears prior error. Tests: `superseded_selection_failure_does_not_pollute_latest_success_in_any_order` (A-fails/B-succeeds in both completion orders) and `latest_selection_success_clears_prior_error_and_ignores_old_generation`. Launched UI check: rapid click A (`Rework-Alpha`) then B (`DIRECT`) converged to `DIRECT` selected with no error banner.
- **Timeout accessible label**: `accessible_delay_label(delay_ms, tested)` returns `超时` when `tested` and no delay. Test: `accessible_delay_label_reports_timeout_for_tested_timeout_node`. Launched UI check after `当前组测速` completed: UIA button names reported `选择节点 Rework-Alpha，Http，延迟 超时` and `选择节点 Rework-Beta，Http，延迟 超时` matching red visual `超时` pills, while `DIRECT` reported `2 毫秒`.
- **Refresh recovery tested**: see integration test bullet above — failed refresh now explicitly asserts unchanged revision and redacted error, followed by a real successful refresh and metadata assertions.

Rework checks run with no real HKCU changes and no external subscription contact (user instance PID 13832 remained alive and untouched):
- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets --locked`
- `cargo clippy -p gpui-proxy --all-targets --locked -- -D warnings`
- `GPUI_PROXY_TEST_CORE=<pinned mihomo.exe> cargo test --workspace --locked` (11 app tests, all workspace suites 0 failed)
- Clean exit of the rework UI instance via global `Ctrl+Q` stopped both UI process and its `mihomo.exe` child with `last_exit_clean = true` and `system_proxy_enabled = false`.

## Review round 2 localized fix

- Selected-node overview now calls `overview_delay_presentation(n.delay_ms, n.tested)` (pure helper next to `accessible_delay_label`): `None` with `tested=true` renders `—` with caption `超时` in warm red (`0xf87171`), untested `None` keeps `尚未测速` in muted gray, and measured values render `<ms>` with `ms 延迟`. Regression `selected_overview_distinguishes_tested_timeout_from_untested` covers all three cases and distinct timeout/untested colors.
- Locked app/workspace checks and clippy `-D warnings` rerun on the fix commit; no HKCU or external subscription contact.

## Platform and scope limitations

- **Connections, rules, live traffic, and core log streams**: M5 `AppSnapshot` does not expose `/connections`, `/rules`, traffic rate/total sampling, or a core log stream, and `AppActorHandle` does not expose controller transport/secrets to the UI crate. These pages therefore render real core/port/group summary data and explicit capability notes instead of fabricated rows; the Logs page shows real redacted UI-session events. Filed a `tower.finding` (`AppActor snapshots lack connections, rules, live traffic, and core log streams`).
- **Live HKCU system proxy writes**: automated verification left system proxy off to avoid mutating the user's live Windows proxy settings. The switch calls `AppActor::set_system_proxy`, reflects snapshot `system_proxy.enabled` and `SystemProxyOwnership` hints, and `shutdown()` always runs system-proxy cleanup/restore; `AppActor` sysproxy backend behavior itself is covered by `app-service` unit tests with mock backends.
- **Tray popup observation**: tray menu items, enabled states, and tooltip update from snapshots in `AppTray::update_state`, and menu/click forwarders use bounded channels (`try_send` for coalescible toggles). KimiCU excludes `Shell_TrayWnd` from UIA discovery, so the native tray popup itself was not screenshotted; close-to-tray window hiding and restore were verified directly.
- **Headless `test-support` feature**: enabling `gpui-kit/test-support` requires `gpui_bench_metrics`, which is not present in `Cargo.lock`, so locked tests cannot enable it without editing root `Cargo.lock` (outside `crates/app/**` scope). Verification therefore uses unit/AppActor integration tests plus real desktop window automation.
- **Pre-existing instance**: `isolated_home` mode intentionally bypasses the per-user single-instance mutex so isolated `GPUI_PROXY_HOME` test runs do not conflict with a normal running app.


---

# P2 Interface Final + Mint Navigation Reconciliation (M12)

## Modules and P2 wiring

- `src/p2.rs`: pure, unit-tested helpers — connection/rule filter+sort (stable tie-break by ID / position), selection retention by connection `id` against the underlying snapshot (not the filtered view), traffic trend/10-point average/peak and chart series point mapping (60-sample window), level/search log filtering, redacted multi-line share-link preview (base64/percent/fragment parsing that never emits passwords, UUIDs or query tokens into preview items), installer/core/Geo resource inspection mirroring actor lookup order, and in-memory `AutoLaunchBackend` / `DeepLinkBackend` / `ProxyBackend` implementations used ONLY in isolated `GPUI_PROXY_HOME` UI runs so verification never mutates real HKCU or live WinInet system proxy settings.
- `src/p2_views.rs`: `AppView` P2 views and command handlers —
  - Connections: real `ConnectionsSnapshot` from `AppActor`, `uniform_list` virtual table with fixed-height rows, stable element IDs (`conn-row-<id>` + UIA `accessibility_id`), clickable sort headers, text and TCP/UDP filters, selection by connection ID, two-step confirmation banner (`AlertDialog`) for closing one / selected / all connections, `close_connection`/`close_all_connections` results gated on `applied_to_current` and matching `core_generation` plus post-close refresh. Page/window visibility calls `set_connections_page_visible` / `set_window_visible`; a 500 ms foreground timer reads Win32 `IsWindowVisible && !IsIconic` (`window::is_presentable`) so raw `ShowWindow(SW_HIDE)` tray hiding and minimize both stop actor polling immediately.
  - Traffic: subscribes `actor.subscribe_traffic()` (and `subscribe_memory()`), 60-sample `canvas` area/line chart with distinct mint-green solid line + square markers for upload and blue dashed line + diamond markers for download (both by color AND line style AND marker shape), visible current rates, averages, peaks, trend labels (`上升 ↑` / `下降 ↓` / `平稳 →`), connection cumulative totals and accessible summary text (`Role::Label` + `Role::Image` `aria_label`). Keyboard Pause/Resume via `P` or `Space` when chart is focused (visible focus border), button click, or global `Ctrl+Shift+P` — freezes the displayed snapshot while background sampling and cumulative totals continue.
  - Rules: real `RulesSnapshot` via `refresh_rules()` and snapshot updates (generation-mismatch results ignored), `uniform_list` table with sortable headers and keyword filter, 1-based display numbers, `truncated` / `last_error` banners.
  - Logs: real `/logs` `StreamKind::Logs` stream (`LogLevel::Debug`), `LogSnapshot` from `subscribe_logs()` applied on a 150 ms UI batch timer (`borrow_and_update` watch coalescing), `Arc` row/index caches so unchanged batches do no work and batches on other pages do not call `cx.notify()`. Level and search filters, pause/resume view (background stream keeps buffering and catches up on resume), follow switch + user-scroll unfollow + scroll-to-bottom, `clear_logs()`, clear view mode for existing redacted UI session events, and a `Role::Alert` dropped-log banner plus stats (`total_dropped`, `evicted_oldest`, `dropped_frames`, `invalid_frames`, `received_total`).
  - Profiles: multi-line `Textarea` share-link import with live redacted preview, bounded first-10 preview pills, name/activate controls, `import_local_links` (clears textarea ONLY on `Ok`, keeps input and shows redacted error on `Err`); per-remote-profile `set_subscription_auto_update` switch and `set_subscription_interval` chips (24h / 72h / 168h); per-profile and URL `request_import_url` confirmation staging.
  - Settings / platform: global `auto_update_subscriptions` switch + visible `auto_update` scheduler status line; `set_auto_launch` (not `SettingsPatch`) and `set_deep_link_registration` switches with readback status; custom core path input with Enter and Apply/Clear buttons (blocked while core is not Stopped, preserves input on failure); read-only installer/core/Geo resource status card with refresh and Explorer folder buttons. Root overlay renders the `pending_import` confirmation dialog (`AlertDialog`, redacted `url_display`, optional name, activate switch, Confirm/Cancel, `Escape` to dismiss, auto-focus name field on open).
  - `src/main.rs`: passes `clash://` args and named-pipe `InstanceCommand::ImportUrl` / `ShowWindow` to `request_import_url` (never downloads directly), forwards `clash://` to the primary instance when single-instance reports `AlreadyRunning`, supports `GPUI_PROXY_PIPE_NAME` / `GPUI_PROXY_FORWARD_PIPE=1` for isolated IPC testing, and binds `Ctrl+Shift+P`. In isolated `GPUI_PROXY_HOME` mode (`APP_PLATFORM_BACKENDS_ISOLATED_MOCK`) injects in-memory auto-launch, deep-link and system-proxy backends so UI tests never touch live HKCU or Windows proxy settings.

## Reconciliation with remote commit `937e609` (`feat(app): redesign window with mint navigation`)

Per tower instruction (`sync-upstream`), inspected `937e609` and its parent `c4220b2` with `git show` / `git diff`. Before M12 edits our branch had zero `crates/app` changes relative to `c4220b2` (`git diff --stat c4220b2 HEAD -- crates/app/src` empty), so mint regions were ported directly and cleanly without rewriting `main` or branch history (tower handles ancestry).

What was kept from `937e609`:

- `src/theme.rs` mint palette and `Theme` sidebar/title_bar tokens taken verbatim.
- `src/main.rs` `TitlebarOptions { appears_transparent: true }`, `app_owns_titlebar_drag: true`, `..TitleBar::window_options()`.
- `src/ui.rs`: `TitleBar` header with logo and current page title, centered floating rounded-full navigation bar (`GPROXY` brand block, 6 pill tabs, `RUN`/`STOP` status badge), 72px borderless header, mint `linear_gradient` canvas, light mint hero card (`HERO`/`HERO_BORDER`) and adjusted delay colors, rounded-full mode switch with white selected pill button, 4-column compact node cards with status dot + type pill + selection check icon, `LOG_MUTED` for dark log text.

Adaptations made so neither mint nor P2 behavior is lost:

- The mint `TitleBar::new()` default close action calls `window.remove_window()`, which would bypass `on_window_should_close` and leave the process running under `QuitMode::Explicit`. Added explicit `TitleBar::on_close_window` that honors `exit_done` / `close_to_tray` (`window::hide_to_tray` + `note_window_visibility_changed(false)`) and otherwise runs `request_exit(false)` graceful shutdown. Verified live: with `close_to_tray=false`, clicking the custom `Close` button exited UI and mihomo cleanly with `last_exit_clean: true`.
- Kept the P2 deep-link confirmation modal and optional frame probe inside the `div().relative()` wrapper around the mint `v_flex` root; kept `render_content(window, cx)` so the traffic chart draws its mint focus border when focused.
- Dark log rows and log empty text use `theme::LOG_MUTED` (`0xa8b5c4`) rather than mint `SIDEBAR_MUTED` (`0x62736a`) so text on `LOG_BACKGROUND` (`0x111827`) stays legible.
- Download chart series and legend use blue (`0x2563eb` / `0xdbeafe` / `0x1d4ed8`) rather than `theme::PRIMARY` because mint `PRIMARY` is green and would make upload and download nearly the same hue; shape/dash encoding was already distinct.
- Full-width mint content widened table column widths and gave table headers an exact `38px` height with `uniform_list` height `TABLE_H - 38` so the bottom row is never clipped by header overlap. Row `aria_label` puts `已选中连接` at the start so screen readers / UIA truncation expose state immediately, and empty direct-mode rule cells show `—`. Rule display numbers are 1-based (`#1`..). `auto_launch_status_text` uses backend-neutral readback wording so mock backends do not claim real HKCU text.
- All `打开{页面}页面` navigation accessibility labels and `Ctrl+1..6` / `Ctrl+Q` shortcuts are unchanged.

## Verification evidence (M12 final code)

All commands run from worktree root with `--locked` and `Cargo.lock` unchanged:

- `cargo fmt --all -- --check` — passes.
- `cargo clippy -p gpui-proxy --all-targets --locked -- -D warnings` — passes with zero warnings.
- `cargo check --workspace --all-targets --locked` — passes.
- `GPUI_PROXY_TEST_CORE=D:/Work/g-proxy/resources/core/mihomo.exe cargo test --workspace --locked` — 0 failures across every workspace suite (app: 19/19, app-service: 38 unit + 2 bridge, core-api: 12 + 8 + 1 real stream + 6 REST + 11 WS, core-manager: 54 + 2 live mihomo + 9 + 29 + 10 real core, platform: 53 unit, doc-tests pass). Opt-in live registry/sysproxy/super long suites remain ignored by design.
- App tests include pure coverage for 3000-row filter/sort (`P2_3000_FILTER_SORT_AVG_MS=0.122` ms average), ID-based selection retention and removal clearing, rule position/filter/sort, 60-sample trend (`上升 ↑` / `下降 ↓` / `平稳 →`) and clamped chart points, log filter/drop accounting, share-link preview redaction (`Debug` checked for no password/UUID/query leaks), mock registry and resource checks, and `app_actor_p2_live_streams_visibility_deep_link_and_close` which runs real pinned mihomo with mock platform backends and verifies:
  - auto-launch / deep-link registration write-readback roundtrips without touching HKCU;
  - `request_import_url` and `clash://` staging never download before confirm, redact query tokens, support dismiss, confirm and reject replayed `request_id`s;
  - local multi-line share-link import counts imported/skipped and redacts `Debug`;
  - per-profile auto-update and interval persistence; custom core path set/clear while stopped and rejection while running;
  - real traffic stream samples (`<= 60`) and log stream `capacity == 2000` with `clear_logs`;
  - real `/rules` fetch with matching `core_generation`;
  - background connection polling advances while page and window are visible, and `polls_completed` freezes within 150 ms poll intervals when page or window visibility is set false;
  - 64 real HTTP CONNECT tunnels through mihomo to a loopback blackhole: `close_connection(id)` closes only that ID (`applied_to_current == true`) and `close_all_connections()` reduces active connections; `shutdown()` returns `clean_exit == true`.

### Live Windows GPUI window verification (KimiCU native input/screenshots/UIA + Win32/pipe harness)

Environment: `gpui-proxy.exe` debug app build (GPUI packages `opt-level = 3`), isolated `GPUI_PROXY_HOME` inside gitignored `target/tmp/p2-verify`, pinned `mihomo.exe` v1.19.35 via `GPUI_PROXY_CORE_PATH` (later also via custom-core-path UI), loopback Python YAML server on `127.0.0.1:54190`, named pipe `\\.\pipe\gpui-proxy-ui-m12p2verify`, isolated mock platform backends. Pre-existing user instance PID 13832 was present the whole time and was never touched or signaled. All subscriptions/URLs used loopback only and dummy `placeholder` strings — no real credentials in source, tests or screenshots.

- Cold start: `FIRST_RENDER_MS` measured 185–292 ms across isolated launches (budget 2000 ms).
- Mint UI and navigation: custom mint title bar, centered pill navigation and gradient hero rendered cleanly; `Ctrl+1..6` navigation and `打开…页面` accessible buttons verified. Custom `TitleBar` `Close` button with `close_to_tray=false` ran full shutdown (`last_exit_clean: true`, no mihomo child left); `Ctrl+Q` also exited cleanly.
- 3000-connection scenario (two runs, before and after mint integration):
  - Opened **3000 real HTTP CONNECT tunnels** through mihomo (`opened=3000 failed=0`); UI loaded **3000 / 3000** (`共 3000 条连接，当前显示 3000 条`) with background polling advancing (`polls_completed` increasing every second while visible).
  - Virtualization: UIA tree contained only ~10 visible row items out of 3000 (`uniform_list` lazy rendering).
  - Selection retention: clicked a `127.0.0.1` row (`▸` + green selection row and `已选中` state); filtering to `localhost` narrowed table to **1500** rows while hiding the selected row; clearing filter restored the exact same row (`ID 002300ac`) still selected after multiple 1 s polls. Pure test additionally verified reconciliation clears selection only when the ID leaves the underlying snapshot.
  - Sorting/filtering: sortable column headers (target/download etc.) and TCP/UDP/search filter inputs update rendered indices (`0.122 ms` average for 3000 rows).
  - Close confirmations: per-row `关闭` opened an `AlertDialog` confirmation banner; Cancel removed the banner with count unchanged at **3000**; Confirm reduced real count to **2999**. `关闭全部连接` -> Confirm reduced count to **0** (`当前暂无活动连接（总数 0）` empty state and success status).
  - Scrolling throughput (3000 real rows): `GPUI_PROXY_FRAME_PROBE=1` frame-interval probe recorded render timestamps over a 3 s sliding window into `ui-frame-stats.json`. With the window activated via real input and cursor at physical `GetWindowRect`-mapped table coordinates under ~179 Hz Win32 `mouse_event` wheel bursts, mint build measured `{"frames_3s":508,"median_fps":175.7,"median_ms":5.69,"p95_ms":7.88}` (pre-mint layout also measured `median_fps=146.8, p95_ms=8.74`). Sparse input produces on-demand frames (large idle gaps) and was not counted as throughput.
  - UI process WorkingSet with 3000 connections and active streams in debug build was ~121–156 MB (`PrivateMemorySize64` ~84–117 MB). The design §15.2 80 MiB idle-5-min threshold is a release-profile idle benchmark and was not asserted from this active debug measurement.
- Window visibility / polling stop: `最小化到托盘` hid the window (Win32 `IsWindowVisible` false), and sending real named-pipe `{"type":"show_window"}` restored it (`IsWindowVisible` true and window foreground).
- 60-sample traffic chart: rendered real curves with area fills, dashed/solid lines and distinct markers (`样本 60/60`, peaks up to ~6.5 MB/s, `趋势 上升 ↑` and `下降 ↓`). Pause/Resume verified via button, focused-chart `P` and global `Ctrl+Shift+P`; during pause the button flipped to `恢复趋势 (P)` and caption `已暂停显示` while connection cumulative totals kept rising behind the frozen rates. Fixed a `canvas` coordinate bug found during verification (`bounds.origin` offset was missing, causing the line to paint outside the chart box; fixed and re-verified inside bounds).
- Rules page: loaded **66** real `GET /rules` rules, keyword `media-03` filtered to 1 row, payload descending sort placed `media-14` first with `↓` header indicator; later builds display 1-based `#1` numbering.
- Logs page: `/logs` stream connected (`流：已连接`); 3000 real loopback requests produced **10,771** log frames, UI retained exactly **2000 / 2000**, and a real `Role::Alert` banner reported **8771** dropped/evicted logs (`淘汰最旧 8771，通道丢弃 0`). INFO filter showed only `[INFO]` items, keyword filter narrowed to 0 on non-matching text, pause kept visible top sequence unchanged, resume and `回到底部并跟随` follow switch worked, `清空日志` emptied the view (0 items) without dropping the WebSocket. UI session events tab retained (`界面事件 (N)`).
- Share-link import: pasted 2 valid links + 1 invalid line into `Textarea`; preview showed `候选 2 个节点 · 跳过 1 行` with pills `#1 trojan · Preview-Trojan` and `#2 vless · Preview-Vless` and no passwords/UUIDs in preview. Import added `本地分享测试` (`kind: "local"`, 2 imported, 1 skipped with line reason), cleared the textarea and showed the summary banner.
- Automatic updates: global switch and scheduler status row visible (`全局启用 · 已完成 X 次 · 失败 Y 次`); per-profile interval chip (`3天` = 72 h) and auto-update switch persisted `interval_hours: 72`, `interval_override_hours: 72`, `auto_update: false` in isolated `profiles.json`. Scheduler serial execution/backoff itself is covered by M10 actor tests.
- Auto-launch & deep-link registration: switches toggled via actor (`checked=on`, success toast and readback descriptions) and persisted in isolated `settings.json`; fresh restart restored `切换开机自启` to `checked=on`. Read-only registry checks confirmed **no** real HKCU changes: `HKCU:\...\Run` value `gpui-proxy` absent and `HKCU:\Software\Classes\clash` not present.
- Deep-link confirmation over real named pipe IPC: Python ctypes client sent framed `InstanceCommand` JSON (4-byte LE length + JSON) to `\\.\pipe\gpui-proxy-ui-m12p2verify`:
  - `import_url` with `?token=deep-token-98765` popped the `AlertDialog` modal with redacted `http://127.0.0.1:54190/<redacted>`, auto-focused name input, and UIA/screenshot contained **no** token. Cancel dismissed without adding a profile (`profiles.json` stayed at 1).
  - Second `import_url` + setting name + `确认并导入` downloaded and imported `管道确认订阅` (`profiles.json` grew to 2).
  - Third `import_url` + physical `Escape` closed the modal with profile count still 2.
- Custom core path and resources: while core ran, Apply button was disabled and Enter in path input showed red inline `请先停止内核再修改自定义内核路径` with input preserved. While stopped, nonexistent path produced inline actor error and kept input; valid pinned mihomo path persisted `custom_core_path`, showed success toast and switched resource card `内核来源` to `自定义内核路径` (`GeoIP 数据库 已就绪`), and core subsequently started from that custom path. Resource card also shows source sizes and Open folder buttons.

### Verification notes / limitations

- `gpui-kit/test-support` remains unavailable under the locked `Cargo.lock` (as recorded in M6), so UI verification used a real GPUI window with native mouse/keyboard input and UIA inspection rather than headless test contexts.
- GPUI AccessKit currently reports offset `BoundingRectangle` for child buttons inside `uniform_list` rows (buttons appear offset relative to their visible row in UIA dumps, while rows and non-virtualized buttons match). Row action buttons were therefore clicked using verified screenshot pixel coordinates; all non-list buttons, switches, inputs, banners and modals were clicked by fresh UIA element index or verified coordinates.
- 24-hour stability, 5-minute idle release WorkingSet, and NSIS installer UAC roundtrip benchmarks were not executed here (M9 covers packaging scripts and automated packaging tests). `GPUI_PROXY_FRAME_PROBE=1` remains opt-in and allocates nothing when disabled.


---

## Review round 1 rework (2 P2 fixes on 400adff)

### 1. Resource status resolution parity with AppActor

`inspect_core_resources` in `crates/app/src/p2.rs` now mirrors AppActor's private `resolve_core_path` (`actor.rs:5273-5298`, standard `supervisor_options == None` branch used by `main.rs`) instead of its previous independent search:

- Non-empty `settings.custom_core_path` is returned via `make_absolute` semantics (`std::path::absolute` against process CWD, or `cwd.join` for injected test CWDs) **unconditionally**, even when the file does not exist; label `自定义内核路径`.
- Otherwise explicit core path (from `GPUI_PROXY_CORE_PATH` in `main.rs`, i.e. `AppActorOptions::core_path`) is returned **unconditionally** via `make_absolute` even when missing; label `环境变量指定内核`.
- Only when neither is set does it search first `.exists()` candidate in exact actor order: `<app_home>/core/mihomo.exe` (user Core dir), `<exe_dir>/resources/core/mihomo.exe` (when `current_exe` parent exists), `<exe_dir>/mihomo.exe`, compile-time `<CARGO_MANIFEST_DIR>/../../resources/core/mihomo.exe` (repository fallback), then `make_absolute("resources/core/mihomo.exe")` (CWD fallback). If none exists it falls back to `candidates[0]` (`<app_home>/core/mihomo.exe`).
- `core_exists` still requires an existing non-empty file, so a missing explicit/custom path reports `resolved_core` matching the actor's choice and `未找到或为空文件` (`core_exists == false`) rather than claiming a fallback binary is ready. `AppActor` does not expose resolved core path in a public read-only snapshot today, so parity is kept exact in the UI mirror and covered by reference-comparison tests without modifying out-of-scope `app-service`.

Regressions (`crates/app/src/tests.rs`):

- `core_resource_status_matches_actor_resolution_exhaustively`: iterates all 32 existence combinations across the five fallback candidate locations (plus `exe_dir == None` variants) and asserts `resolved_core` equals an independent reference implementation of actor's `resolve_core_path`, including all-missing fallback to user Core `candidates[0]`.
- `core_resource_status_missing_explicit_and_custom_never_fall_back`: missing `GPUI_PROXY_CORE_PATH` explicit path does not fall back to an existing user Core binary; relative and `..` relative explicit paths match `std::path::absolute`; missing custom path overrides explicit and user fallback; empty custom path is filtered like actor; repository fallback selects `repo_core` with label `仓库内置资源`.
- Existing resource inspection assertions updated to the parity signature and still verify GeoIP detection and custom labels.

### 2. Invalid-only log batches update the visible invalid-frame counter

- Extracted the log batch change gate into pure `log_snapshot_needs_ui_update(current, next)` in `crates/app/src/p2.rs` and added `next.invalid_frames != current.invalid_frames`. `AppView::on_log_snapshot_batch` now uses this helper; an invalid-only WebSocket batch (where `invalid_frames` rises while `received_total`, entries and status stay unchanged) immediately updates `log_display` and triggers `cx.notify()` on the Logs page.
- Extracted the visible stats line into pure `log_drop_stats_text(snapshot, filtered_count)` used directly by `render_logs` (`... · 无效帧 {invalid_frames}`), so tests assert the same string rendered in UI.

Regressions:

- `invalid_only_log_batches_update_ui_gate_and_invalid_counter_text`: identical batch returns `false`; an invalid-only batch (`invalid_frames` 0 -> 4 with unchanged `received_total == 50` and unchanged entries) passes the gate and produces stats text containing `无效帧 4` and unchanged `累计接收 50`; a second invalid-only change (4 -> 9) also passes and updates text to `无效帧 9`.

### Rework checks (no real registry or external subscription contact)

- `cargo fmt -p gpui-proxy` and `cargo fmt --all -- --check` — pass.
- `cargo clippy -p gpui-proxy --all-targets --locked -- -D warnings` — passes with zero warnings.
- `cargo check --workspace --all-targets --locked` — passes.
- `GPUI_PROXY_TEST_CORE=D:/Work/g-proxy/resources/core/mihomo.exe cargo test --workspace --locked` — passes with 0 failures across all workspace suites (app **22/22**, app-service 38 + 2, core-api all suites, core-manager all suites, platform 53, doc-tests). Opt-in HKCU/sysproxy suites remained ignored.

---

## Upstream remote-history reconciliation (M13/M15)

- Actual remote commit reconciled: `937e609ff8624340ecc7a9eaa041ddb6640e798a` (`origin/main`, `feat(app): redesign window with mint navigation`).
- Reviewed history merge commit: `17e8c18c303cbc59cf1e7a83bcc639bdedc50da6` (`Merge remote-tracking branch 'origin/main' into feat/upstream-history-sync`), with parents `e1623f9c120fc2a217a1b1146094928e30f3728c` (post-M12 `main`) and `937e609ff8624340ecc7a9eaa041ddb6640e798a` (`origin/main`), and tree `676f1d8e392f9a1d457f9083747a13fce3204681` identical to `e1623f9` (M12 already integrated the mint UI/navigation changes). M14 closed as zero-diff without moving `main`, so M15 carried `17e8c18` directly.
- Branch `feat/upstream-ancestry-merge` fast-forwarded from `e1623f9` to `17e8c18` (preserving `17e8c18` and its parent links unchanged), then added only this documentation section. No product code, tests, `Cargo.lock`, or other files changed; the tree diff against `main` (`e1623f9`) is limited to `crates/app/VERIFICATION.md`.
- Ancestry verification on the branch: `git merge-base --is-ancestor 937e609ff8624340ecc7a9eaa041ddb6640e798a HEAD` and `git merge-base --is-ancestor e1623f9c120fc2a217a1b1146094928e30f3728c HEAD` both exit 0 (and `17e8c18` itself is an ancestor of `HEAD`), so a normal non-force integration into `main` makes `origin/main` (`937e609`) an ancestor of `main`.
- Push readiness: `git ls-remote --heads origin feat/upstream-ancestry-merge` is empty (no remote branch exists yet), and `937e609` (`origin/main`) is already an ancestor of `HEAD`, so a normal non-force `git push -u origin feat/upstream-ancestry-merge` is a clean fast-forward create with no force required.
- Locked checks run on this branch:
  - `cargo fmt --all -- --check` — passes.
  - `cargo check -p gpui-proxy --all-targets --locked` — passes.
  - `cargo clippy -p gpui-proxy --all-targets --locked -- -D warnings` — passes with zero warnings.
  - `GPUI_PROXY_TEST_CORE=D:/Work/g-proxy/resources/core/mihomo.exe cargo test -p gpui-proxy --locked -- --test-threads=1` — 22 passed, 0 failed (`app_actor_p2_live_streams_visibility_deep_link_and_close` also passes when run alone). With default parallel test threads, that single test intermittently failed at `tests.rs:1132` with `ProfileDownload: subscription network transport error: error sending request`; the pre-existing `FixtureServer` read loop in `crates/app/src/tests.rs` breaks at `read_total >= 4` bytes and drops the socket with unread request bytes (TCP RST on Windows). Test code was left unchanged because product/test edits are out of scope for this history-only mission.
