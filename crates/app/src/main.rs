mod theme;
mod tray;
mod ui;
mod window;

use std::time::Instant;

use anyhow::Result;
use gpui_kit::*;
use gpui_proxy_app_service::{AppRuntime, UiEvent, bounded_events};
use gpui_proxy_platform::{InstanceStatus, acquire_single_instance};
use ui::AppView;

fn main() -> Result<()> {
    let started_at = Instant::now();
    let _instance_guard = match acquire_single_instance()? {
        InstanceStatus::Primary(guard) => {
            println!("P0_SINGLE_INSTANCE_PRIMARY");
            guard
        }
        InstanceStatus::AlreadyRunning => {
            println!("P0_SINGLE_INSTANCE_SECONDARY");
            return Ok(());
        }
    };

    let runtime = AppRuntime::new(2)?;
    let runtime_handle = runtime.handle();
    let (events_tx, events_rx) = bounded_events();
    let _tray = tray::build_tray(events_tx.clone())?;

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            theme::configure(cx);
            cx.set_quit_mode(QuitMode::Explicit);

            let options = WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("GProxy".into()),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::centered(
                    None,
                    size(px(1280.0), px(800.0)),
                    cx,
                )),
                window_min_size: Some(size(px(1080.0), px(700.0))),
                ..Default::default()
            };

            gpui_kit::open_window(options, cx, move |window, cx| {
                window::set_icon(window);
                window.on_window_should_close(cx, |window, _| {
                    window::hide_to_tray(window);
                    false
                });

                let view = cx.new(|_| AppView::new(runtime_handle, events_tx.clone(), started_at));
                let view_weak = view.downgrade();
                let window_handle = window.window_handle();

                cx.spawn(async move |cx| {
                    while let Ok(event) = events_rx.recv().await {
                        let result = match event {
                            UiEvent::BackgroundCompleted(message) => view_weak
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
                            UiEvent::ExitRequested => {
                                cx.update(|app| app.quit());
                                break;
                            }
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

    drop(runtime);
    Ok(())
}
