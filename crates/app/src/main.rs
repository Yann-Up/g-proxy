mod theme;
mod tray;
mod ui;
mod window;

#[cfg(test)]
mod tests;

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
use gpui_proxy_platform::{InstanceStatus, acquire_single_instance};
use tray::TrayAction;
use ui::AppView;

fn main() -> Result<()> {
    let started_at = Instant::now();
    let isolated_home = std::env::var_os(gpui_proxy_app_service::GPUI_PROXY_HOME_ENV)
        .is_some_and(|value| !value.is_empty());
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
    let actor = AppActor::spawn(&runtime_handle, actor_options)?;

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

                window.on_window_should_close(cx, move |window, app| {
                    if exit_done_for_window.load(Ordering::SeqCst) {
                        return true;
                    }
                    if close_to_tray_for_window.load(Ordering::SeqCst) {
                        window::hide_to_tray(window);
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
                            UiEvent::HideWindow => window_handle.update(cx, |_, window, _| {
                                window::hide_to_tray(window);
                            }),
                            UiEvent::ShowWindow => window_handle.update(cx, |_, window, _| {
                                window::show_and_activate(window);
                            }),
                            UiEvent::ToggleWindow => window_handle.update(cx, |_, window, _| {
                                window::toggle(window);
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
                            TrayAction::ToggleCore => {
                                view_weak_tray.update(cx, |view, cx| view.toggle_core(cx))
                            }
                            TrayAction::ToggleSystemProxy => view_weak_tray
                                .update(cx, |view, cx| view.toggle_system_proxy_from_tray(cx)),
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                })
                .detach();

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
