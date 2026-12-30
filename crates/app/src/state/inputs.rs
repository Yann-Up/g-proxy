use core_manager::preview_share_links;
use gpui_kit::component::input::InputEvent;
use gpui_kit::*;

use crate::state::AppView;

impl AppView {
    pub(crate) fn subscribe_inputs(&mut self, cx: &mut Context<Self>) {
        let url_input = self.profiles.url_input.clone();
        let name_input = self.profiles.name_input.clone();
        let search_input = self.proxies.search_input.clone();
        let mixed_port_input = self.settings.mixed_port_input.clone();
        let controller_port_input = self.settings.controller_port_input.clone();
        let test_url_input = self.settings.test_url_input.clone();
        let test_timeout_input = self.settings.test_timeout_input.clone();
        let bypass_input = self.settings.bypass_input.clone();
        let conn_search_input = self.connections.conn_search_input.clone();
        let conn_process_input = self.connections.conn_process_input.clone();
        let rule_search_input = self.rules.rule_search_input.clone();
        let log_search_input = self.logs.log_search_input.clone();
        let links_input = self.profiles.links_input.clone();
        let custom_core_input = self.settings.custom_core_input.clone();
        let merge_editor_input = self.merge.editor_input.clone();
        let uwp_search_input = self.settings.uwp_search_input.clone();

        let mut subscriptions = Vec::new();
        subscriptions.push(
            cx.subscribe(&merge_editor_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.note_merge_editor_input(cx);
                }
            }),
        );
        subscriptions.push(cx.subscribe(&url_input, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.submit_subscription(cx);
            } else if matches!(event, InputEvent::Change)
                && this.profiles.subscription_error.take().is_some()
            {
                cx.notify();
            }
        }));
        subscriptions.push(
            cx.subscribe(&name_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_subscription(cx);
                }
            }),
        );
        subscriptions.push(
            cx.subscribe(&search_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.cx_notify_search(cx);
                }
            }),
        );
        subscriptions.push(cx.subscribe(
            &conn_search_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.connections.conn_query = entity.read(cx).value().to_string();
                    this.rebuild_connection_cache();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &conn_process_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    let raw = entity.read(cx).value();
                    this.connections.conn_process_query = raw
                        .chars()
                        .take(crate::pages::connections::model::MAX_PROCESS_FILTER_CHARS)
                        .collect();
                    this.rebuild_connection_cache();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &rule_search_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.rules.rule_query = entity.read(cx).value().to_string();
                    this.rebuild_rule_cache();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &log_search_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.logs.log_query = entity.read(cx).value().to_string();
                    this.rebuild_log_cache();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &uwp_search_input,
            |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    let text = entity.read(cx).value().to_string();
                    this.settings.uwp_loopback.set_query(&text);
                    cx.notify();
                }
            },
        ));
        subscriptions.push(
            cx.subscribe(&links_input, |this, entity, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    let text = entity.read(cx).value().to_string();
                    this.profiles.links_preview = Some(preview_share_links(&text));
                    this.profiles.links_error = None;
                    cx.notify();
                }
            }),
        );
        subscriptions.push(
            cx.subscribe(&custom_core_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.apply_custom_core_path(false, cx);
                }
            }),
        );
        for input in [
            &mixed_port_input,
            &controller_port_input,
            &test_url_input,
            &test_timeout_input,
            &bypass_input,
        ] {
            subscriptions.push(cx.subscribe(
                input,
                |this, _, event: &InputEvent, cx| match event {
                    InputEvent::Change => {
                        this.settings.settings_dirty = true;
                        this.settings.settings_edit_seq =
                            this.settings.settings_edit_seq.wrapping_add(1);
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => this.submit_settings_form(cx),
                    _ => {}
                },
            ));
        }
        for input in [
            self.settings.fake_ip_filter_input.clone(),
            self.settings.upstream_dns_input.clone(),
        ] {
            subscriptions.push(cx.subscribe(&input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.settings.settings_dirty = true;
                    this.settings.settings_edit_seq =
                        this.settings.settings_edit_seq.wrapping_add(1);
                    cx.notify();
                }
            }));
        }
        for input in [
            &self.settings.toggle_hotkey_input,
            &self.settings.cycle_hotkey_input,
        ] {
            subscriptions.push(cx.subscribe(input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.settings.hotkeys_dirty = true;
                    this.settings.hotkeys_edit_seq = this.settings.hotkeys_edit_seq.wrapping_add(1);
                    cx.notify();
                }
            }));
        }
        self._subscriptions = subscriptions;
    }
}
