use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

use anyhow::Result;
use gpui_kit::component::TitleBar;
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppActor, AppActorOptions, AppPaths, AppRuntime, UiEvent, bounded_events,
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

use crate::state;
use crate::state::AppView;
use crate::theme;
use crate::tray::{self, TrayAction};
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

    let (events_tx, events_rx) = bounded_events();
    let (tray_actions_tx, tray_actions_rx) = async_channel::bounded::<TrayAction>(16);
    let tray = tray::build_tray(events_tx.clone(), tray_actions_tx)?;
    let close_to_tray = Arc::new(AtomicBool::new(true));
    let exit_done = Arc::new(AtomicBool::new(false));
    let shutdown_actor = actor.clone();
    let pipe_async_rx_for_view = pipe_listener.async_rx.clone();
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
                focus: primary_visibility.focus,
                show: primary_visibility.show,
                ..TitleBar::window_options()
            };

            let initial_import_for_view = initial_import_url.clone();
            let theme_preset_path_for_view = theme_preset_path.clone();
            gpui_kit::open_window(options, cx, move |window, cx| {
                platform_window::set_icon(window);
                let view = cx.new(|cx| {
                    AppView::new(
                        window,
                        actor,
                        tray,
                        close_to_tray,
                        exit_done,
                        events_tx.clone(),
                        started_at,
                        theme_preset_path_for_view,
                        cx,
                    )
                });
                let view_weak = view.downgrade();

                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &state::QuitApp, app| {
                        let _ = weak.update(app, |view, cx| view.request_exit(false, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &state::ToggleTrafficPause, app| {
                        let _ = weak.update(app, |view, cx| view.toggle_traffic_paused(cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &state::ToggleTun, app| {
                        let _ = weak.update(app, |view, cx| view.toggle_tun_from_tray(cx));
                    }
                });

                window.on_window_should_close(cx, move |window, app| {
                    view_weak
                        .update(app, |view, cx| view.handle_window_close_request(window, cx))
                        .unwrap_or(false)
                });

                if let Some(initial_focus) = view.read(cx).initial_focus_handle(cx) {
                    window.focus(&initial_focus, cx);
                }

                let view_weak_events = view.downgrade();
                let window_handle = window.window_handle();
                cx.spawn(async move |cx| {
                    while let Ok(event) = events_rx.recv().await {
                        let result = match event {
                            UiEvent::ReloadTheme => view_weak_events
                                .update(cx, |view, cx| match theme::apply_pending_reload(cx) {
                                    Ok(true) => {
                                        tracing::info!("theme colors hot reloaded");
                                        view.on_theme_reloaded(cx);
                                        view.apply_status(
                                            "主题颜色已热重载".to_string(),
                                            gpui_proxy_app_service::NotificationLevel::Success,
                                            cx,
                                        );
                                    }
                                    Ok(false) => {}
                                    Err(err) => {
                                        tracing::warn!(error = %err, "theme hot reload failed");
                                        view.apply_status(
                                            "主题颜色热重载失败，已保留当前主题配色".to_string(),
                                            gpui_proxy_app_service::NotificationLevel::Warning,
                                            cx,
                                        );
                                    }
                                })
                                .map(|_| ()),
                            UiEvent::BackgroundCompleted(message) => view_weak_events
                                .update(cx, |view, cx| view.set_status(message, cx))
                                .map(|_| ()),
                            UiEvent::HideWindow => window_handle.update(cx, |_, window, app| {
                                platform_window::hide_to_tray(window);
                                let _ = view_weak_events.update(app, |view, cx| {
                                    view.note_window_hidden_to_tray(cx);
                                });
                            }),
                            UiEvent::ShowWindow => window_handle.update(cx, |_, window, app| {
                                platform_window::show_and_activate(window);
                                let _ = view_weak_events.update(app, |view, cx| {
                                    view.note_window_visibility_changed(true, cx);
                                });
                            }),
                            UiEvent::ToggleWindow => window_handle.update(cx, |_, window, app| {
                                platform_window::toggle(window);
                                let shown = platform_window::is_presentable(window);
                                let _ = view_weak_events.update(app, |view, cx| {
                                    if shown {
                                        view.note_window_visibility_changed(true, cx);
                                    } else {
                                        view.note_window_hidden_to_tray(cx);
                                    }
                                });
                            }),
                            UiEvent::ExitRequested => {
                                let _ = window_handle.update(cx, |_, window, _| {
                                    platform_window::show_and_activate(window);
                                });
                                view_weak_events
                                    .update(cx, |view, cx| {
                                        view.note_window_visibility_changed(true, cx);
                                        view.request_exit(false, cx);
                                    })
                                    .map(|_| ())
                            }
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                })
                .detach();

                let view_weak_tray = view.downgrade();
                let window_handle_tray = window.window_handle();
                cx.spawn(async move |cx| {
                    while let Ok(action) = tray_actions_rx.recv().await {
                        let result = match action {
                            TrayAction::Core => {
                                view_weak_tray.update(cx, |view, cx| view.toggle_core(cx))
                            }
                            TrayAction::SystemProxy => view_weak_tray
                                .update(cx, |view, cx| view.toggle_system_proxy_from_tray(cx)),
                            TrayAction::Tun => {
                                view_weak_tray.update(cx, |view, cx| view.toggle_tun_from_tray(cx))
                            }
                            TrayAction::OpenWindow => {
                                window_handle_tray.update(cx, |_, window, app| {
                                    platform_window::show_and_activate(window);
                                    let _ = view_weak_tray.update(app, |view, cx| {
                                        view.note_window_visibility_changed(true, cx);
                                    });
                                })
                            }
                            TrayAction::SetMode(mode) => view_weak_tray
                                .update(cx, |view, cx| view.set_proxy_mode_from_tray(mode, cx)),
                            TrayAction::CopyTerminal(shell) => view_weak_tray
                                .update(cx, |view, cx| view.copy_terminal_proxy_command(shell, cx)),
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                })
                .detach();

                if let Some(pipe_rx) = pipe_async_rx_for_view {
                    let view_weak_pipe = view.downgrade();
                    let window_handle_pipe = window.window_handle();
                    cx.spawn(async move |cx| {
                        while let Ok(command) = pipe_rx.recv().await {
                            match command {
                                InstanceCommand::ImportUrl { url } => {
                                    let _ = window_handle_pipe.update(cx, |_, window, _| {
                                        platform_window::show_and_activate(window);
                                    });
                                    let _ = view_weak_pipe.update(cx, |view, cx| {
                                        view.note_window_visibility_changed(true, cx);
                                        view.request_external_import(&url, cx);
                                    });
                                }
                                InstanceCommand::ShowWindow => {
                                    let _ = window_handle_pipe.update(cx, |_, window, _| {
                                        platform_window::show_and_activate(window);
                                    });
                                    let _ = view_weak_pipe.update(cx, |view, cx| {
                                        view.note_window_visibility_changed(true, cx);
                                    });
                                }
                                InstanceCommand::Exit => {
                                    let _ = view_weak_pipe.update(cx, |view, cx| {
                                        view.request_exit(false, cx);
                                    });
                                }
                            }
                        }
                    })
                    .detach();
                }

                if let Some(url) = initial_import_for_view {
                    view.update(cx, |view, cx| view.request_external_import(&url, cx));
                    window.activate_window();
                }

                view
            })
            .detach_and_log_err(cx);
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
