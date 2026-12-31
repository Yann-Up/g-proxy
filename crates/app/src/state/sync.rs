use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use gpui_kit::*;
use gpui_proxy_app_service::{
    AppSnapshot, CoreLifecycleState, CoreRecoveryStatus, NotificationLevel, SettingsSnapshot,
};

use crate::components::core_state_label;
use crate::pages::connections::model::reconcile_connection_selection;
use crate::state::AppView;
use crate::state::PendingClose;
use crate::state::busy::BusyOp;
use crate::state::formatting::log_level_tag;
use crate::state::formatting::resolve_notification_message;
use crate::state::formatting::sanitize_user_message;
use crate::state::formatting::should_clone_log_snapshot;
use crate::state::formatting::sync_input_value;

impl AppView {
    pub fn set_status(&mut self, status: String, cx: &mut Context<Self>) {
        self.apply_status(status, NotificationLevel::Info, cx);
    }

    pub(crate) fn apply_status(
        &mut self,
        message: String,
        level: NotificationLevel,
        cx: &mut Context<Self>,
    ) {
        self.apply_status_with_toast(message, level, true, cx);
    }

    pub(crate) fn apply_status_with_toast(
        &mut self,
        message: String,
        level: NotificationLevel,
        show_toast: bool,
        cx: &mut Context<Self>,
    ) {
        let message = sanitize_user_message(message);
        self.push_log(log_level_tag(level), message.clone());
        self.shell.status = message.clone();
        self.shell.status_level = level;
        if show_toast && level != NotificationLevel::Info {
            self.push_toast(level, message, cx);
        }
        cx.notify();
    }

    pub(crate) fn apply_snapshot(&mut self, snapshot: AppSnapshot, cx: &mut Context<Self>) {
        if snapshot.core.state != self.lifecycle.last_seen_core_state {
            self.lifecycle.last_seen_core_state = snapshot.core.state;
            let detail = match &snapshot.core.last_error {
                Some(err) if snapshot.core.state == CoreLifecycleState::Crashed => {
                    format!(
                        "内核状态变为 {}：{err}",
                        core_state_label(snapshot.core.state)
                    )
                }
                _ => format!("内核状态变为 {}", core_state_label(snapshot.core.state)),
            };
            let level = if snapshot.core.state == CoreLifecycleState::Crashed {
                "WARN"
            } else {
                "INFO"
            };
            self.push_log(level, detail);
        }

        self.proxies.selection_state.prune(&snapshot.proxies);

        let group_still_exists = self
            .proxies
            .selected_group
            .as_deref()
            .is_some_and(|name| snapshot.proxies.find_group(name).is_some());
        if !group_still_exists {
            self.proxies.selected_group = snapshot
                .proxies
                .groups
                .first()
                .map(|group| group.name.clone());
        }

        if !self.settings.settings_dirty {
            self.sync_settings_inputs_from(&snapshot.settings, cx);
        }
        if !self.settings.hotkeys_dirty && !self.hotkeys_busy() {
            let hotkeys = snapshot.settings.global_hotkeys.clone();
            self.sync_hotkey_inputs_from(&hotkeys, cx);
        }
        self.lifecycle
            .close_to_tray_flag
            .store(snapshot.settings.close_to_tray, Ordering::SeqCst);

        if let Some(note) = &snapshot.last_notification
            && let Some((seq, level, message)) =
                resolve_notification_message(note, self.lifecycle.last_notification_seq)
        {
            self.lifecycle.last_notification_seq = seq;
            self.shell.status = message.clone();
            self.shell.status_level = level;
            self.push_log(log_level_tag(level), message.clone());
            self.push_toast(level, message, cx);
        }

        self.tray.update_state(
            &snapshot,
            self.busy.ops.contains(&BusyOp::Core),
            self.busy.ops.contains(&BusyOp::Sysproxy),
            self.busy.ops.contains(&BusyOp::TunSwitch),
        );
        let mut selected_conn = self.connections.selected_connection_id.clone();
        if reconcile_connection_selection(&mut selected_conn, &snapshot.connections.connections) {
            self.connections.selected_connection_id = selected_conn;
        }
        if matches!(
            self.connections.confirm_close_target.as_ref(),
            Some(PendingClose::Connection(id))
                if !snapshot.connections.connections.iter().any(|c| &c.id == id)
        ) {
            self.connections.confirm_close_target = None;
        }
        let conns_changed = snapshot.connections != self.snapshot.connections;
        let rules_changed = snapshot.rules != self.snapshot.rules;
        if conns_changed {
            self.connections.conn_rows_cache = Arc::new(snapshot.connections.connections.clone());
        }
        if rules_changed {
            self.rules.rule_rows_cache = Arc::new(snapshot.rules.rules.clone());
        }
        let old_custom_core = self.snapshot.settings.custom_core_path.clone();
        let prompt_opened = snapshot.deep_link.pending_import.is_some()
            && self.snapshot.deep_link.pending_import.is_none();
        if prompt_opened {
            let name_input = self.deep_link.deep_link_name_input.clone();
            let _ = self.window_handle.update(cx, move |_, window, app| {
                name_input.update(app, |state, cx| state.focus(window, cx));
            });
        }
        self.apply_tun_snapshot_extras(&snapshot);
        if let Some(target) = self.merge.target()
            && !crate::state::merge_model::merge_target_exists(&target, &snapshot.profiles.profiles)
        {
            self.merge.active = None;
            self.apply_status(
                "目标订阅已被删除，已关闭对应的 Merge 窗口".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
        }
        let allow_lan_changed = snapshot.settings.allow_lan != self.snapshot.settings.allow_lan;
        self.settings
            .uwp_loopback
            .observe_backend(&snapshot.uwp_loopback);
        self.snapshot = snapshot;
        if !self.snapshot.settings.allow_lan {
            self.settings.lan.clear();
        } else if allow_lan_changed {
            self.refresh_lan_addresses(cx);
        }
        if conns_changed {
            self.rebuild_connection_cache();
        }
        if rules_changed {
            self.rebuild_rule_cache();
        }
        if self.snapshot.settings.custom_core_path != old_custom_core {
            self.refresh_resource_status_async(cx);
        }
        cx.notify();
    }

    pub(crate) fn sync_settings_inputs_from(&self, settings: &SettingsSnapshot, cx: &mut App) {
        let mixed_port = self.settings.mixed_port_input.clone();
        let controller_port = self.settings.controller_port_input.clone();
        let test_url = self.settings.test_url_input.clone();
        let test_timeout = self.settings.test_timeout_input.clone();
        let bypass = self.settings.bypass_input.clone();
        let mixed_value = settings.mixed_port.to_string();
        let controller_value = settings.controller_port.to_string();
        let test_url_value = settings.test_url.clone();
        let test_timeout_value = settings.test_timeout_ms.to_string();
        let bypass_value = settings.system_proxy_bypass.clone();
        let filter_input = self.settings.fake_ip_filter_input.clone();
        let dns_input = self.settings.upstream_dns_input.clone();
        let filter_value = settings.custom_fake_ip_filter.join("\n");
        let dns_value = settings.upstream_dns.join("\n");
        let _ = self.window_handle.update(cx, move |_, window, app| {
            sync_input_value(&mixed_port, &mixed_value, window, app);
            sync_input_value(&controller_port, &controller_value, window, app);
            sync_input_value(&test_url, &test_url_value, window, app);
            sync_input_value(&test_timeout, &test_timeout_value, window, app);
            sync_input_value(&bypass, &bypass_value, window, app);
            for (input, value) in [(filter_input, filter_value), (dns_input, dns_value)] {
                if input.read(app).value() != value.as_str() {
                    input.update(app, |state, cx| state.set_value(value, window, cx));
                }
            }
        });
    }

    pub(crate) fn clear_pending_core(&mut self) {
        self.busy.ops.remove(&BusyOp::Core);
        self.proxies.pending_core_action.take();
        self.tray.update_state(
            &self.snapshot,
            false,
            self.busy.ops.contains(&BusyOp::Sysproxy),
            self.busy.ops.contains(&BusyOp::TunSwitch),
        );
    }

    pub(crate) fn finish_initialization(
        &mut self,
        cx: &mut Context<Self>,
        mut snap_rx: tokio::sync::watch::Receiver<AppSnapshot>,
        visibility_poll_rx: async_channel::Receiver<()>,
        run_startup_recovery: bool,
    ) {
        let initial_window_visible = self.lifecycle.window_visible;
        self.rebuild_connection_cache();
        self.rebuild_rule_cache();
        self.refresh_node_filter_cache_if_needed(cx);
        self.refresh_resource_status_async(cx);
        if self.snapshot.settings.allow_lan {
            self.refresh_lan_addresses(cx);
        }
        self.push_log("INFO", "界面已启动，正在加载初始状态".to_owned());
        self.busy.ops.insert(BusyOp::RecoverStartup);

        let mut traffic_rx = self.actor.subscribe_traffic();
        cx.spawn(async move |this, cx| {
            while traffic_rx.changed().await.is_ok() {
                let traffic = traffic_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.on_traffic_snapshot(traffic, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let mut memory_rx = self.actor.subscribe_memory();
        cx.spawn(async move |this, cx| {
            while memory_rx.changed().await.is_ok() {
                let memory = memory_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.on_memory_snapshot(memory, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let mut logs_rx = self.actor.subscribe_logs();
        cx.spawn(async move |this, cx| {
            while logs_rx.changed().await.is_ok() {
                let needs_clone = this
                    .update(cx, |this, _| {
                        should_clone_log_snapshot(
                            this.logs.log_paused,
                            this.lifecycle.window_visible,
                            this.shell.page,
                            this.logs.logs_view_mode,
                        )
                    })
                    .unwrap_or(false);
                if !needs_clone {
                    continue;
                }
                let snapshot = logs_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.on_log_snapshot_batch(snapshot, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let initial_visibility_actor = self.actor.clone();
        cx.spawn(async move |_this, _cx| {
            let _ = initial_visibility_actor
                .set_window_visible(initial_window_visible)
                .await;
        })
        .detach();

        cx.spawn(async move |this, cx| {
            loop {
                let paused = this
                    .update(cx, |this, _| this.lifecycle.visibility_poll_paused)
                    .unwrap_or(true);
                if paused {
                    if visibility_poll_rx.recv().await.is_err() {
                        break;
                    }
                    continue;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                let step = this.update(cx, |this, cx| {
                    if this.lifecycle.visibility_poll_paused {
                        return None;
                    }
                    let shown = this
                        .window_handle
                        .update(cx, |_, window, _| crate::platform_window::is_presentable(window))
                        .unwrap_or(true);
                    if shown != this.lifecycle.window_visible {
                        this.note_window_visibility_changed(shown, cx);
                    }
                    #[cfg(feature = "frame-probe")]
                    let write_job = {
                        let mut write_job = None;
                        if let Some(probe) = this.lifecycle.frame_probe.as_mut() {
                        let now = Instant::now();
                        let recent: Vec<Instant> = probe
                            .iter()
                            .filter(|t| now.duration_since(**t).as_millis() < 3000)
                            .copied()
                            .collect();
                        if recent.len() > 10 {
                            let mut intervals: Vec<f64> = recent
                                .windows(2)
                                .map(|w| w[1].duration_since(w[0]).as_secs_f64())
                                .filter(|d| *d > 0.0 && *d < 1.0)
                                .collect();
                            intervals.sort_by(|a, b| a.total_cmp(b));
                            if !intervals.is_empty() {
                                let median = intervals[intervals.len() / 2];
                                let p95 = intervals[(intervals.len() * 95 / 100).min(intervals.len() - 1)];
                                let fps = 1.0 / median;
                                let p95_ms = p95 * 1000.0;
                                let json = format!(
                                    "{{\"frames_3s\":{},\"median_fps\":{:.1},\"median_ms\":{:.2},\"p95_ms\":{:.2}}}",
                                    intervals.len(), fps, median * 1000.0, p95_ms
                                );
                                write_job = Some((this.lifecycle.app_home_dir.join("ui-frame-stats.json"), json));
                            }
                        }
                        if probe.len() > 2000 {
                            let tail = probe.split_off(probe.len() - 500);
                            *probe = tail;
                        }
                        }
                        write_job
                    };
                    #[cfg(not(feature = "frame-probe"))]
                    let write_job: Option<(std::path::PathBuf, String)> = None;
                    write_job
                });
                match step {
                    Ok(Some((path, json))) => {
                        let bg = cx.background_executor();
                        let _ = bg.spawn(async move { std::fs::write(path, json) }).await;
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        })
        .detach();

        cx.spawn(async move |this, cx| {
            loop {
                if snap_rx.changed().await.is_err() {
                    break;
                }
                let snapshot = snap_rx.borrow_and_update().clone();
                if this
                    .update(cx, |this, cx| this.apply_snapshot(snapshot, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        if !run_startup_recovery {
            return;
        }
        let startup_actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = startup_actor.recover_startup().await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::RecoverStartup);
                match result {
                    Ok(report) => {
                        if let CoreRecoveryStatus::Failed(err) = &report.core {
                            let message = format!(
                                "内核自动启动或恢复失败：{}。请检查配置后手动重启内核",
                                err.message
                            );
                            this.shell.action_error = Some(message.clone());
                            this.apply_status(message, NotificationLevel::Error, cx);
                        } else if !report.is_clean() || report.unclean_exit_detected {
                            this.apply_status(
                                "启动恢复已执行：存在需要留意的上次会话或外部系统代理状态"
                                    .to_owned(),
                                NotificationLevel::Warning,
                                cx,
                            );
                        } else if report.core_running {
                            this.apply_status(
                                "启动恢复完成，Mihomo 内核已启动".to_owned(),
                                NotificationLevel::Success,
                                cx,
                            );
                        } else {
                            this.apply_status(
                                "启动恢复检查完成，运行环境就绪".to_owned(),
                                NotificationLevel::Success,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        this.shell.action_error = Some(format!("启动恢复失败：{}", err.message));
                        this.apply_status(
                            format!("启动恢复失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }
}
