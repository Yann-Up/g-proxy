mod p2;
mod p2_views;
mod theme;
mod tray;
mod tun;
mod tun_views;
mod ui;
mod window;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_tun;

use std::{
    path::PathBuf,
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
    AppActor, AppActorOptions, AppPaths, AppRuntime, UiEvent, bounded_events,
};
use gpui_proxy_platform::{
    InstanceStatus, acquire_single_instance,
    deeplink::extract_deep_link_from_args,
    single_instance::{
        ClientOptions, CommandServerHandle, InstanceCommand, ServerOptions, send_command,
        spawn_command_listener,
    },
};
use tray::TrayAction;
use ui::AppView;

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

fn forward_import_to_pipe(url: &str, pipe_name: Option<&str>) {
    let result = InstanceCommand::import_url(url)
        .map_err(|err| anyhow::anyhow!("{err}"))
        .and_then(|cmd| {
            let client = pipe_client_options(pipe_name)?;
            send_command(&cmd, &client).map_err(|err| anyhow::anyhow!("{err}"))
        });
    match result {
        Ok(()) => println!("DEEP_LINK_FORWARDED_TO_PRIMARY"),
        Err(err) => eprintln!("DEEP_LINK_FORWARD_FAILED: {err}"),
    }
}

fn main() -> Result<()> {
    let started_at = Instant::now();
    let isolated_home = std::env::var_os(gpui_proxy_app_service::GPUI_PROXY_HOME_ENV)
        .is_some_and(|value| !value.is_empty());
    let pipe_name_override = std::env::var("GPUI_PROXY_PIPE_NAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let initial_import_url = match extract_deep_link_from_args(std::env::args()) {
        Ok(url) => url,
        Err(err) => {
            eprintln!("DEEP_LINK_ARG_REJECTED: {err}");
            None
        }
    };

    if isolated_home && std::env::var("GPUI_PROXY_FORWARD_PIPE").ok().as_deref() == Some("1") {
        if let Some(url) = initial_import_url.as_deref() {
            forward_import_to_pipe(url, pipe_name_override.as_deref());
        }
        return Ok(());
    }

    let _instance_guard = if isolated_home {
        println!("APP_SINGLE_INSTANCE_ISOLATED_HOME");
        None
    } else {
        match acquire_single_instance()? {
            InstanceStatus::Primary(guard) => {
                println!("APP_SINGLE_INSTANCE_PRIMARY");
                Some(guard)
            }
            InstanceStatus::AlreadyRunning => {
                println!("APP_SINGLE_INSTANCE_SECONDARY");
                if let Some(url) = initial_import_url.as_deref() {
                    forward_import_to_pipe(url, pipe_name_override.as_deref());
                }
                return Ok(());
            }
        }
    };

    let runtime = AppRuntime::new(2)?;
    let runtime_handle = runtime.handle();
    let mut actor_options = AppActorOptions::default();
    if let Some(home) = std::env::var_os(gpui_proxy_app_service::GPUI_PROXY_HOME_ENV)
        .filter(|value| !value.is_empty())
    {
        actor_options.paths = Some(AppPaths::new(home));
    }
    if let Some(core_path) =
        std::env::var_os("GPUI_PROXY_CORE_PATH").filter(|value| !value.is_empty())
    {
        actor_options.core_path = Some(PathBuf::from(core_path));
    }
    if isolated_home {
        actor_options = actor_options
            .with_auto_launch_backend(p2::MemoryAutoLaunchBackend::default())
            .with_deep_link_backend(p2::MemoryDeepLinkBackend::default())
            .with_sysproxy_backend(p2::MemoryProxyBackend::default());
        if let Ok(pipe) = std::env::var("GPUI_PROXY_SERVICE_PIPE") {
            let pipe = pipe.trim().to_owned();
            if !pipe.is_empty() {
                actor_options = actor_options.with_service_pipe_name(pipe);
            }
        }
        match std::env::var("GPUI_PROXY_SERVICE_INSTALLED")
            .ok()
            .as_deref()
        {
            Some("1") => actor_options = actor_options.with_service_installed(true),
            Some("0") => actor_options = actor_options.with_service_installed(false),
            _ => {}
        }
        if let Ok(exe) = std::env::current_exe() {
            actor_options = actor_options.with_platform_exe_path(exe);
        }
        println!("APP_PLATFORM_BACKENDS_ISOLATED_MOCK");
    }
    let actor = AppActor::spawn(&runtime_handle, actor_options)?;

    let mut pipe_async_rx: Option<async_channel::Receiver<InstanceCommand>> = None;
    let want_listener = !isolated_home || pipe_name_override.is_some();
    if want_listener {
        let (std_tx, std_rx) = std::sync::mpsc::sync_channel::<InstanceCommand>(32);
        let (async_tx, async_rx) = async_channel::bounded::<InstanceCommand>(32);
        let spawn_res = pipe_server_options(pipe_name_override.as_deref())
            .map_err(|err| err.to_string())
            .and_then(|opts| {
                std::thread::Builder::new()
                    .name("deep-link-pipe-bridge".to_owned())
                    .spawn(move || {
                        while let Ok(command) = std_rx.recv() {
                            if async_tx.send_blocking(command).is_err() {
                                break;
                            }
                        }
                    })
                    .map_err(|err| err.to_string())?;
                spawn_command_listener(opts, std_tx).map_err(|err| err.to_string())
            });
        match spawn_res {
            Ok(handle) => {
                let _server: &'static CommandServerHandle = Box::leak(Box::new(handle));
                pipe_async_rx = Some(async_rx);
            }
            Err(err) => {
                eprintln!("DEEP_LINK_LISTENER_UNAVAILABLE pipe={pipe_name_override:?}: {err}")
            }
        }
    }

    let (events_tx, events_rx) = bounded_events();
    let (tray_actions_tx, tray_actions_rx) = async_channel::bounded::<TrayAction>(16);
    let tray = tray::build_tray(events_tx.clone(), tray_actions_tx)?;
    let close_to_tray = Arc::new(AtomicBool::new(true));
    let exit_done = Arc::new(AtomicBool::new(false));
    let shutdown_actor = actor.clone();

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            theme::configure(cx);
            cx.set_quit_mode(QuitMode::Explicit);
            cx.bind_keys([
                KeyBinding::new("ctrl-q", ui::QuitApp, None),
                KeyBinding::new("ctrl-1", ui::NavProxies, None),
                KeyBinding::new("ctrl-2", ui::NavConnections, None),
                KeyBinding::new("ctrl-3", ui::NavProfiles, None),
                KeyBinding::new("ctrl-4", ui::NavRules, None),
                KeyBinding::new("ctrl-5", ui::NavLogs, None),
                KeyBinding::new("ctrl-6", ui::NavSettings, None),
                KeyBinding::new("ctrl-shift-p", ui::ToggleTrafficPause, None),
                KeyBinding::new("ctrl-shift-t", ui::ToggleTun, None),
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
                    size(px(1280.0), px(800.0)),
                    cx,
                )),
                window_min_size: Some(size(px(1080.0), px(700.0))),
                ..TitleBar::window_options()
            };

            let close_to_tray_for_window = close_to_tray.clone();
            let exit_done_for_window = exit_done.clone();
            let initial_import_for_view = initial_import_url.clone();
            gpui_kit::open_window(options, cx, move |window, cx| {
                window::set_icon(window);
                let view = cx.new(|cx| {
                    AppView::new(
                        window,
                        actor,
                        tray,
                        close_to_tray,
                        exit_done,
                        events_tx.clone(),
                        started_at,
                        cx,
                    )
                });
                if isolated_home && let Ok(script) = std::env::var("GPUI_PROXY_ELEVATION_MOCK") {
                    match tun::ScriptedElevationLauncher::from_script(&script) {
                        Ok(launcher) => view.update(cx, |view, _| {
                            view.set_elevation_launcher(Arc::new(launcher));
                        }),
                        Err(err) => eprintln!("ELEVATION_MOCK_SCRIPT_INVALID: {err}"),
                    }
                }
                let view_weak = view.downgrade();

                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::QuitApp, app| {
                        let _ = weak.update(app, |view, cx| view.request_exit(false, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::NavProxies, app| {
                        let _ = weak.update(app, |view, cx| view.navigate(ui::Page::Proxies, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::NavConnections, app| {
                        let _ =
                            weak.update(app, |view, cx| view.navigate(ui::Page::Connections, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::NavProfiles, app| {
                        let _ = weak.update(app, |view, cx| view.navigate(ui::Page::Profiles, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::NavRules, app| {
                        let _ = weak.update(app, |view, cx| view.navigate(ui::Page::Rules, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::NavLogs, app| {
                        let _ = weak.update(app, |view, cx| view.navigate(ui::Page::Logs, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::NavSettings, app| {
                        let _ = weak.update(app, |view, cx| view.navigate(ui::Page::Settings, cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::ToggleTrafficPause, app| {
                        let _ = weak.update(app, |view, cx| view.toggle_traffic_paused(cx));
                    }
                });
                cx.on_action({
                    let weak = view.downgrade();
                    move |_: &ui::ToggleTun, app| {
                        let _ = weak.update(app, |view, cx| view.toggle_tun_from_tray(cx));
                    }
                });

                window.on_window_should_close(cx, move |window, app| {
                    if exit_done_for_window.load(Ordering::SeqCst) {
                        return true;
                    }
                    if close_to_tray_for_window.load(Ordering::SeqCst) {
                        window::hide_to_tray(window);
                        let _ = view_weak.update(app, |view, cx| {
                            view.note_window_visibility_changed(false, cx);
                        });
                        return false;
                    }
                    let _ = view_weak.update(app, |view, cx| view.request_exit(false, cx));
                    false
                });

                if let Some(initial_focus) = view.read(cx).initial_focus_handle(cx) {
                    window.focus(&initial_focus, cx);
                }

                let view_weak_events = view.downgrade();
                let window_handle = window.window_handle();
                cx.spawn(async move |cx| {
                    while let Ok(event) = events_rx.recv().await {
                        let result = match event {
                            UiEvent::BackgroundCompleted(message) => view_weak_events
                                .update(cx, |view, cx| view.set_status(message, cx))
                                .map(|_| ()),
                            UiEvent::HideWindow => window_handle.update(cx, |_, window, app| {
                                window::hide_to_tray(window);
                                let _ = view_weak_events.update(app, |view, cx| {
                                    view.note_window_visibility_changed(false, cx);
                                });
                            }),
                            UiEvent::ShowWindow => window_handle.update(cx, |_, window, app| {
                                window::show_and_activate(window);
                                let _ = view_weak_events.update(app, |view, cx| {
                                    view.note_window_visibility_changed(true, cx);
                                });
                            }),
                            UiEvent::ToggleWindow => window_handle.update(cx, |_, window, app| {
                                window::toggle(window);
                                let shown = window::is_presentable(window);
                                let _ = view_weak_events.update(app, |view, cx| {
                                    view.note_window_visibility_changed(shown, cx);
                                });
                            }),
                            UiEvent::ExitRequested => view_weak_events
                                .update(cx, |view, cx| view.request_exit(false, cx))
                                .map(|_| ()),
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                })
                .detach();

                let view_weak_tray = view.downgrade();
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
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                })
                .detach();

                if let Some(pipe_rx) = pipe_async_rx {
                    let view_weak_pipe = view.downgrade();
                    let window_handle_pipe = window.window_handle();
                    cx.spawn(async move |cx| {
                        while let Ok(command) = pipe_rx.recv().await {
                            let shown = match command {
                                InstanceCommand::ImportUrl { url } => {
                                    let _ = view_weak_pipe.update(cx, |view, cx| {
                                        view.request_external_import(&url, cx);
                                    });
                                    true
                                }
                                InstanceCommand::ShowWindow => true,
                                InstanceCommand::Exit => {
                                    let _ = view_weak_pipe.update(cx, |view, cx| {
                                        view.request_exit(false, cx);
                                    });
                                    false
                                }
                            };
                            let _ = window_handle_pipe.update(cx, |_, window, _| {
                                window::show_and_activate(window);
                            });
                            if shown {
                                let _ = view_weak_pipe.update(cx, |view, cx| {
                                    view.note_window_visibility_changed(true, cx);
                                });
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
    drop(runtime);
    Ok(())
}
