use std::{
    cell::RefCell,
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use anyhow::Result;
use gpui_kit::component::TitleBar;
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppActor, AppActorHandle, AppActorOptions, AppPaths, AppRuntime, UiEvent, bounded_events,
};
use gpui_proxy_platform::{
    InstanceStatus, acquire_single_instance_named,
    deeplink::extract_deep_link_from_args,
    instance_pipe_name_for_namespace,
    single_instance::{
        ClientOptions, CommandServerHandle, InstanceCommand, ServerOptions, send_command,
        spawn_command_listener,
    },
};

use crate::i18n;
use crate::state;
use crate::state::AppView;
use crate::terminal_proxy::{effective_mixed_port, write_terminal_command_to_clipboard};
use crate::theme;
use crate::tray::{self, AppTray, TrayAction};
use crate::{SecondaryAction, parse_launch_args, primary_window_visibility, secondary_action};
use crate::{logging, platform_window};

fn pipe_server_options(pipe_name: Option<&str>) -> Result<ServerOptions> {
    match pipe_name {
        Some(name) => Ok(ServerOptions::named(name)?),
        None => Ok(ServerOptions::for_current_user()?),
    }
}

fn pipe_client_options(pipe_name: Option<&str>) -> Result<ClientOptions> {
    match pipe_name {
        Some(name) => Ok(ClientOptions::named(name)?),
        None => Ok(ClientOptions::for_current_user()?),
    }
}

fn send_to_primary(command: &InstanceCommand, pipe_name: Option<&str>) -> Result<()> {
    send_command(command, &pipe_client_options(pipe_name)?).map_err(|err| {
        tracing::error!(error = %err, "single-instance command forwarding failed");
        anyhow::anyhow!(err)
    })
}

struct SingleInstancePipe {
    command_server: Option<CommandServerHandle>,
    async_rx: Option<async_channel::Receiver<InstanceCommand>>,
    bridge_join: Option<std::thread::JoinHandle<()>>,
}

impl SingleInstancePipe {
    fn start(pipe_name: Option<&str>) -> Self {
        let mut listener = Self {
            command_server: None,
            async_rx: None,
            bridge_join: None,
        };
        let (std_tx, std_rx) = std::sync::mpsc::sync_channel::<InstanceCommand>(32);
        let (async_tx, async_rx) = async_channel::bounded::<InstanceCommand>(32);
        let spawn_res = pipe_server_options(pipe_name)
            .map_err(|err| err.to_string())
            .and_then(|opts| {
                let bridge = std::thread::Builder::new()
                    .name("deep-link-pipe-bridge".to_owned())
                    .spawn(move || {
                        while let Ok(command) = std_rx.recv() {
                            if async_tx.send_blocking(command).is_err() {
                                break;
                            }
                        }
                    })
                    .map_err(|err| err.to_string())?;
                match spawn_command_listener(opts, std_tx) {
                    Ok(handle) => Ok((handle, bridge)),
                    Err(err) => {
                        drop(bridge);
                        Err(err.to_string())
                    }
                }
            });
        match spawn_res {
            Ok((handle, bridge)) => {
                listener.command_server = Some(handle);
                listener.bridge_join = Some(bridge);
                listener.async_rx = Some(async_rx);
            }
            Err(err) => {
                tracing::error!(error = %err, "single-instance pipe listener unavailable");
            }
        }
        listener
    }

    fn stop(&mut self) {
        if let Some(rx) = self.async_rx.take() {
            rx.close();
        }
        if let Some(server) = self.command_server.take() {
            server.stop();
        }
        if let Some(bridge) = self.bridge_join.take() {
            let _ = bridge.join();
        }
    }
}

impl Drop for SingleInstancePipe {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
struct ActiveWindowSlot {
    view: WeakEntity<AppView>,
    handle: AnyWindowHandle,
}

type WindowReadyCallback = Box<dyn FnOnce(&mut AppView, &mut Context<AppView>) + 'static>;

#[derive(Clone)]
struct WindowHostContext {
    actor: AppActorHandle,
    tray: Rc<AppTray>,
    close_to_tray: Arc<AtomicBool>,
    exit_done: Arc<AtomicBool>,
    startup_recovery_started: Arc<AtomicBool>,
    events_tx: async_channel::Sender<UiEvent>,
    started_at: Instant,
    theme_preset_path: PathBuf,
    active_window: Rc<RefCell<Option<ActiveWindowSlot>>>,
}

impl WindowHostContext {
    fn live_window(&self) -> Option<ActiveWindowSlot> {
        let mut slot = self.active_window.borrow_mut();
        if let Some(existing) = slot.as_ref() {
            if existing.view.upgrade().is_some() {
                return Some(existing.clone());
            }
            *slot = None;
        }
        None
    }

    fn open_or_show_window(
        &self,
        initial_import_url: Option<String>,
        on_ready: Option<WindowReadyCallback>,
        cx: &mut App,
    ) {
        if let Some(existing) = self.live_window() {
            let view_weak = existing.view.clone();
            let _ = existing.handle.update(cx, |_, window, app| {
                platform_window::show_and_activate(window);
                let _ = view_weak.update(app, |view, cx| {
                    view.note_window_visibility_changed(true, cx);
                    if let Some(url) = initial_import_url.as_deref() {
                        view.request_external_import(url, cx);
                    }
                    if let Some(callback) = on_ready {
                        callback(view, cx);
                    }
                });
            });
            return;
        }

        let options = WindowOptions {
            titlebar: Some(TitlebarOptions {
                title: Some("GProxy".into()),
                appears_transparent: true,
                ..Default::default()
            }),
            app_owns_titlebar_drag: true,
            window_bounds: Some(WindowBounds::centered(
                None,
                size(px(1340.0), px(840.0)),
                cx,
            )),
            window_min_size: Some(size(px(1100.0), px(700.0))),
            focus: true,
            show: true,
            ..TitleBar::window_options()
        };

        let ctx = self.clone();
        let run_startup_recovery = !ctx.startup_recovery_started.swap(true, Ordering::SeqCst);
        let result = gpui_kit::open_window(options, cx, move |window, cx| {
            platform_window::set_icon(window);
            let view = cx.new(|cx| {
                AppView::new(
                    window,
                    ctx.actor.clone(),
                    ctx.tray.clone(),
                    ctx.close_to_tray.clone(),
                    ctx.exit_done.clone(),
                    ctx.events_tx.clone(),
                    ctx.started_at,
                    ctx.theme_preset_path.clone(),
                    run_startup_recovery,
                    cx,
                )
            });
            let view_weak = view.downgrade();
            let handle = window.window_handle();
            *ctx.active_window.borrow_mut() = Some(ActiveWindowSlot {
                view: view_weak.clone(),
                handle,
            });

            let slot_on_close = ctx.active_window.clone();
            window.on_window_should_close(cx, move |window, app| {
                let keep_closing = view_weak
                    .update(app, |view, cx| view.handle_window_close_request(window, cx))
                    .unwrap_or(true);
                if keep_closing || ctx.close_to_tray.load(Ordering::SeqCst) {
                    *slot_on_close.borrow_mut() = None;
                }
                keep_closing
            });

            if let Some(initial_focus) = view.read(cx).initial_focus_handle(cx) {
                window.focus(&initial_focus, cx);
            }
            if let Some(url) = initial_import_url {
                view.update(cx, |view, cx| view.request_external_import(&url, cx));
                window.activate_window();
            }
            if let Some(callback) = on_ready {
                view.update(cx, callback);
            }
            view
        });
        result.detach_and_log_err(cx);
    }

    fn destroy_window_to_tray(&self, cx: &mut App) {
        let Some(existing) = self.live_window() else {
            return;
        };
        let view_weak = existing.view.clone();
        *self.active_window.borrow_mut() = None;
        let _ = existing.handle.update(cx, |_, window, app| {
            let _ = view_weak.update(app, |view, cx| {
                view.note_window_hidden_to_tray(cx);
            });
            window.remove_window();
        });
    }
}

pub(crate) fn run() -> Result<()> {
    let started_at = Instant::now();
    let raw_args: Vec<String> = std::env::args().collect();
    let launch = parse_launch_args(raw_args.iter().skip(1).map(String::as_str));
    let sandbox_mode = crate::sandbox_mode_enabled();
    let data_root = crate::app_data_root_for_mode(sandbox_mode);
    let _log_guard = logging::init_file_logging(&logging::logs_dir_for_root(&data_root));

    tracing::info!(
        exit_flag = launch.exit,
        show_window_flag = launch.show_window,
        silent_start_to_tray_flag = launch.silent_start_to_tray,
        "gpui-proxy starting"
    );

    let initial_import_url = match extract_deep_link_from_args(raw_args.iter()) {
        Ok(url) => url,
        Err(err) => {
            tracing::warn!(error = %err, "deep-link CLI argument rejected");
            None
        }
    };
    let instance_namespace = if sandbox_mode {
        Some(gpui_proxy_platform::sandbox::SANDBOX_INSTANCE_NAMESPACE)
    } else {
        None
    };
    let pipe_name_override = match crate::pipe_name_env_override() {
        Some(name) => Some(name),
        None => match instance_namespace {
            Some(ns) => Some(instance_pipe_name_for_namespace(Some(ns))?),
            None => None,
        },
    };

    let instance_guard = match acquire_single_instance_named(instance_namespace)? {
        InstanceStatus::Primary(guard) => {
            if launch.exit {
                tracing::info!("--exit requested with no running primary instance");
                return Ok(());
            }
            tracing::info!("single-instance primary acquired");
            guard
        }
        InstanceStatus::AlreadyRunning => {
            let action = secondary_action(launch, initial_import_url.as_deref());
            let command = match action {
                SecondaryAction::Exit => InstanceCommand::Exit,
                SecondaryAction::Import(url) => {
                    InstanceCommand::import_url(&url).map_err(|err| anyhow::anyhow!("{err}"))?
                }
                SecondaryAction::ShowWindow => InstanceCommand::ShowWindow,
                SecondaryAction::IgnoreSilentDuplicate => {
                    tracing::info!(
                        "silent start requested while primary is running; primary window left unchanged"
                    );
                    return Ok(());
                }
            };
            send_to_primary(&command, pipe_name_override.as_deref())?;
            tracing::info!("command forwarded to running primary instance; secondary exiting");
            return Ok(());
        }
    };

    let mut pipe_listener = SingleInstancePipe::start(pipe_name_override.as_deref());

    let runtime = AppRuntime::new(2)?;
    let runtime_handle = runtime.handle();
    let mut actor_options = AppActorOptions::default().with_paths(AppPaths::new(data_root.clone()));
    actor_options.auto_start_core_after_recovery = true;
    if let Some(core_path) =
        std::env::var_os("GPUI_PROXY_CORE_PATH").filter(|value| !value.is_empty())
    {
        actor_options.core_path = Some(PathBuf::from(core_path));
    }
    if let Some(pipe) = crate::service_pipe_env_override() {
        actor_options = actor_options.with_service_pipe_name(pipe);
    }
    if let Ok(exe) = std::env::current_exe() {
        actor_options = actor_options.with_platform_exe_path(exe);
    }
    if sandbox_mode {
        actor_options.app_update_sandbox_mode = true;
        actor_options = actor_options
            .with_sysproxy_backend(gpui_proxy_platform::sandbox::SandboxProxyBackend::default())
            .with_auto_launch_backend(
                gpui_proxy_platform::sandbox::SandboxAutoLaunchBackend::default(),
            )
            .with_deep_link_backend(gpui_proxy_platform::sandbox::SandboxDeepLinkBackend::default())
            .with_hotkey_runtime(Arc::new(gpui_proxy_platform::sandbox::SandboxHotkeyRuntime))
            .with_service_manager(Arc::new(
                gpui_proxy_platform::sandbox::SandboxServiceManager,
            ))
            .with_service_installed(false);
    }
    let actor = AppActor::spawn(&runtime_handle, actor_options)?;

    let saved_language = i18n::load_language(&i18n::language_path_for_root(&data_root));
    i18n::set_language(saved_language);

    let (events_tx, events_rx) = bounded_events();
    let (tray_actions_tx, tray_actions_rx) = async_channel::bounded::<TrayAction>(16);
    let tray = Rc::new(tray::build_tray(events_tx.clone(), tray_actions_tx)?);
    let close_to_tray = Arc::new(AtomicBool::new(true));
    let exit_done = Arc::new(AtomicBool::new(false));
    let startup_recovery_started = Arc::new(AtomicBool::new(false));
    let shutdown_actor = actor.clone();
    let pipe_async_rx_for_app = pipe_listener.async_rx.clone();
    let theme_preset_path = theme::preset_path_for_root(&data_root);
    let initial_theme_preset = theme::load_preset(&theme_preset_path);
    let initial_theme_colors = theme::load_initial_colors(&theme::colors_path());
    let primary_visibility = primary_window_visibility(launch, initial_import_url.as_deref());

    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            theme::configure(initial_theme_colors, initial_theme_preset, cx);
            theme::watch_colors(events_tx.clone());
            cx.set_quit_mode(QuitMode::Explicit);
            cx.bind_keys([
                KeyBinding::new("ctrl-q", state::QuitApp, None),
                KeyBinding::new("ctrl-shift-p", state::ToggleTrafficPause, None),
                KeyBinding::new("ctrl-shift-t", state::ToggleTun, None),
            ]);

            let host = WindowHostContext {
                actor: actor.clone(),
                tray: tray.clone(),
                close_to_tray: close_to_tray.clone(),
                exit_done: exit_done.clone(),
                startup_recovery_started: startup_recovery_started.clone(),
                events_tx: events_tx.clone(),
                started_at,
                theme_preset_path: theme_preset_path.clone(),
                active_window: Rc::new(RefCell::new(None)),
            };

            let host_quit = host.clone();
            cx.on_action(move |_: &state::QuitApp, app| {
                if let Some(slot) = host_quit.live_window() {
                    let _ = slot.view.update(app, |view, cx| view.request_exit(false, cx));
                }
            });
            let host_pause = host.clone();
            cx.on_action(move |_: &state::ToggleTrafficPause, app| {
                if let Some(slot) = host_pause.live_window() {
                    let _ = slot
                        .view
                        .update(app, |view, cx| view.toggle_traffic_paused(cx));
                }
            });
            let host_tun = host.clone();
            cx.on_action(move |_: &state::ToggleTun, app| {
                if let Some(slot) = host_tun.live_window() {
                    let _ = slot
                        .view
                        .update(app, |view, cx| view.toggle_tun_from_tray(cx));
                }
            });

            if primary_visibility.show {
                host.open_or_show_window(initial_import_url.clone(), None, cx);
            } else {
                // Silent start directly in lightweight zero-window tray residency.
                if !startup_recovery_started.swap(true, Ordering::SeqCst) {
                    let silent_actor = actor.clone();
                    let silent_tray = tray.clone();
                    let silent_close = close_to_tray.clone();
                    cx.spawn(async move |_cx| {
                        let _ = silent_actor.set_window_visible(false).await;
                        let _ = silent_actor.recover_startup().await;
                        let snap = silent_actor.snapshot();
                        silent_close.store(snap.settings.close_to_tray, Ordering::SeqCst);
                        silent_tray.update_state(&snap, false, false, false);
                    })
                    .detach();
                }
            }

            // Keep tray state synced even while no GPUI window is open.
            {
                let host_sync = host.clone();
                let mut snap_rx = actor.subscribe_snapshots();
                cx.spawn(async move |cx| {
                    while snap_rx.changed().await.is_ok() {
                        let snap = snap_rx.borrow_and_update().clone();
                        cx.update(|_| {
                            if host_sync.live_window().is_none() {
                                host_sync
                                    .close_to_tray
                                    .store(snap.settings.close_to_tray, Ordering::SeqCst);
                                host_sync.tray.update_state(&snap, false, false, false);
                            }
                        });
                    }
                })
                .detach();
            }

            // App-level UiEvent loop (survives window destruction/recreation).
            {
                let host_events = host.clone();
                cx.spawn(async move |cx| {
                    while let Ok(event) = events_rx.recv().await {
                        match event {
                            UiEvent::ReloadTheme => {
                                cx.update(|app| match theme::apply_pending_reload(app) {
                                    Ok(true) => {
                                        tracing::info!("theme colors hot reloaded");
                                        if let Some(slot) = host_events.live_window() {
                                            let _ = slot.view.update(app, |view, cx| {
                                                view.on_theme_reloaded(cx);
                                                view.apply_status(
                                                    "主题颜色已热重载".to_string(),
                                                    gpui_proxy_app_service::NotificationLevel::Success,
                                                    cx,
                                                );
                                            });
                                        }
                                    }
                                    Ok(false) => {}
                                    Err(err) => {
                                        tracing::warn!(error = %err, "theme hot reload failed");
                                        if let Some(slot) = host_events.live_window() {
                                            let _ = slot.view.update(app, |view, cx| {
                                                view.apply_status(
                                                    "主题颜色热重载失败，已保留当前主题配色"
                                                        .to_string(),
                                                    gpui_proxy_app_service::NotificationLevel::Warning,
                                                    cx,
                                                );
                                            });
                                        }
                                    }
                                });
                            }
                            UiEvent::BackgroundCompleted(message) => {
                                cx.update(|app| {
                                    if let Some(slot) = host_events.live_window() {
                                        let _ = slot
                                            .view
                                            .update(app, |view, cx| view.set_status(message, cx));
                                    }
                                });
                            }
                            UiEvent::HideWindow => {
                                cx.update(|app| {
                                    host_events.destroy_window_to_tray(app);
                                });
                            }
                            UiEvent::ShowWindow => {
                                cx.update(|app| {
                                    host_events.open_or_show_window(None, None, app);
                                });
                            }
                            UiEvent::ToggleWindow => {
                                cx.update(|app| {
                                    if host_events.live_window().is_some() {
                                        host_events.destroy_window_to_tray(app);
                                    } else {
                                        host_events.open_or_show_window(None, None, app);
                                    }
                                });
                            }
                            UiEvent::ExitRequested => {
                                let has_window = cx.update(|app| {
                                    if let Some(slot) = host_events.live_window() {
                                        let _ = slot.handle.update(app, |_, window, _| {
                                            platform_window::show_and_activate(window);
                                        });
                                        let _ = slot.view.update(app, |view, cx| {
                                            view.note_window_visibility_changed(true, cx);
                                            view.request_exit(false, cx);
                                        });
                                        true
                                    } else {
                                        false
                                    }
                                });
                                if !has_window {
                                    // Lightweight exit directly without flashing a window unless recovery is needed.
                                    let exit_actor = host_events.actor.clone();
                                    let report = exit_actor.shutdown().await;
                                    match report {
                                        Ok(rep) if rep.clean_exit => {
                                            host_events.exit_done.store(true, Ordering::SeqCst);
                                            cx.update(|app| app.quit());
                                        }
                                        _ => {
                                            cx.update(|app| {
                                                host_events.open_or_show_window(
                                                    None,
                                                    Some(Box::new(|view, cx| {
                                                        view.request_exit(false, cx);
                                                    })),
                                                    app,
                                                );
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                })
                .detach();
            }

            // App-level TrayAction loop (works both with window open and in zero-window lightweight mode).
            {
                let host_tray = host.clone();
                cx.spawn(async move |cx| {
                    while let Ok(action) = tray_actions_rx.recv().await {
                        match action {
                            TrayAction::OpenWindow => {
                                cx.update(|app| {
                                    host_tray.open_or_show_window(None, None, app);
                                });
                            }
                            TrayAction::Core => {
                                let handled = cx.update(|app| {
                                    if let Some(slot) = host_tray.live_window() {
                                        let _ = slot
                                            .view
                                            .update(app, |view, cx| view.toggle_core(cx));
                                        true
                                    } else {
                                        false
                                    }
                                });
                                if !handled {
                                    let actor_bg = host_tray.actor.clone();
                                    let running = actor_bg.snapshot().core.is_running();
                                    if running {
                                        let _ = actor_bg.stop_core().await;
                                    } else {
                                        let _ = actor_bg.start_core().await;
                                    }
                                }
                            }
                            TrayAction::SystemProxy => {
                                let handled = cx.update(|app| {
                                    if let Some(slot) = host_tray.live_window() {
                                        let _ = slot.view.update(app, |view, cx| {
                                            view.toggle_system_proxy_from_tray(cx)
                                        });
                                        true
                                    } else {
                                        false
                                    }
                                });
                                if !handled {
                                    let actor_bg = host_tray.actor.clone();
                                    let next = !actor_bg.snapshot().system_proxy.enabled;
                                    let _ = actor_bg.set_system_proxy(next).await;
                                }
                            }
                            TrayAction::Tun => {
                                cx.update(|app| {
                                    host_tray.open_or_show_window(
                                        None,
                                        Some(Box::new(|view, cx| {
                                            view.toggle_tun_from_tray(cx);
                                        })),
                                        app,
                                    );
                                });
                            }
                            TrayAction::SetMode(mode) => {
                                let handled = cx.update(|app| {
                                    if let Some(slot) = host_tray.live_window() {
                                        let _ = slot.view.update(app, |view, cx| {
                                            view.set_proxy_mode_from_tray(mode, cx)
                                        });
                                        true
                                    } else {
                                        false
                                    }
                                });
                                if !handled {
                                    let _ = host_tray.actor.set_mode(mode).await;
                                }
                            }
                            TrayAction::SelectNode { group, node } => {
                                let handled = cx.update(|app| {
                                    if let Some(slot) = host_tray.live_window() {
                                        let _ = slot.view.update(app, |view, cx| {
                                            view.select_proxy_node(&group, &node, cx)
                                        });
                                        true
                                    } else {
                                        false
                                    }
                                });
                                if !handled {
                                    let _ = host_tray
                                        .actor
                                        .submit_select_node(group, node)
                                        .await;
                                }
                            }
                            TrayAction::CopyTerminal(shell) => {
                                cx.update(|app| {
                                    if let Some(slot) = host_tray.live_window() {
                                        let _ = slot.view.update(app, |view, cx| {
                                            view.copy_terminal_proxy_command(shell, cx)
                                        });
                                    } else {
                                        let snap = host_tray.actor.snapshot();
                                        let port = effective_mixed_port(&snap.settings);
                                        let _ = write_terminal_command_to_clipboard(
                                            shell,
                                            port,
                                            &mut |text| {
                                                app.write_to_clipboard(ClipboardItem::new_string(
                                                    text,
                                                ));
                                            },
                                        );
                                    }
                                });
                            }
                        }
                    }
                })
                .detach();
            }

            // App-level single-instance pipe loop (survives window destruction/recreation).
            if let Some(pipe_rx) = pipe_async_rx_for_app {
                let host_pipe = host.clone();
                cx.spawn(async move |cx| {
                    while let Ok(command) = pipe_rx.recv().await {
                        match command {
                            InstanceCommand::ImportUrl { url } => {
                                cx.update(|app| {
                                    host_pipe.open_or_show_window(Some(url), None, app);
                                });
                            }
                            InstanceCommand::ShowWindow => {
                                cx.update(|app| {
                                    host_pipe.open_or_show_window(None, None, app);
                                });
                            }
                            InstanceCommand::Exit => {
                                let _ = host_pipe.events_tx.try_send(UiEvent::ExitRequested);
                            }
                        }
                    }
                })
                .detach();
            }
        });

    runtime
        .handle()
        .tokio_handle()
        .block_on(async move { shutdown_actor.shutdown().await.ok() });
    pipe_listener.stop();
    drop(runtime);
    drop(instance_guard);
    tracing::info!("gpui-proxy exited cleanly");
    Ok(())
}
