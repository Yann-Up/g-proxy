use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    GlobalHotkeys, HotkeyChord, HotkeyRegistrationState, NotificationLevel,
};

use crate::components::primitives::{card, labeled_input, setting_row};
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::state::formatting::sync_input_value;
use crate::theme;
use gpui_proxy_app_service::HotkeySlotSnapshot;

pub(crate) fn build_global_hotkeys_from_inputs(
    toggle_raw: &str,
    cycle_raw: &str,
) -> Result<GlobalHotkeys, String> {
    let normalize = |raw: &str| -> Result<Option<String>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let chord = HotkeyChord::parse(trimmed).map_err(|e| e.message.to_string())?;
        Ok(Some(chord.canonical()))
    };
    let hotkeys = GlobalHotkeys {
        toggle_system_proxy: normalize(toggle_raw)?,
        cycle_proxy_mode: normalize(cycle_raw)?,
    };
    hotkeys.validate().map_err(str::to_string)?;
    Ok(hotkeys)
}

pub(crate) fn hotkey_slot_status_text(slot: &HotkeySlotSnapshot) -> String {
    match slot.state {
        HotkeyRegistrationState::Disabled => "当前状态：未启用".to_string(),
        HotkeyRegistrationState::Registered => format!(
            "当前状态：已注册（{}）",
            slot.desired.as_deref().unwrap_or("—")
        ),
        HotkeyRegistrationState::Conflict => format!(
            "当前状态：冲突未生效（{} 被其他程序占用）",
            slot.desired.as_deref().unwrap_or("—")
        ),
        HotkeyRegistrationState::Failed => format!(
            "当前状态：注册失败（{}）{}",
            slot.desired.as_deref().unwrap_or("—"),
            slot.message
                .as_deref()
                .map(|m| format!("：{m}"))
                .unwrap_or_default()
        ),
    }
}

pub(crate) fn hotkeys_save_presentation(
    snap: &gpui_proxy_app_service::HotkeysSnapshot,
) -> (String, NotificationLevel) {
    let problem = match (snap.toggle_system_proxy.state, snap.cycle_proxy_mode.state) {
        (HotkeyRegistrationState::Conflict, _) | (_, HotkeyRegistrationState::Conflict) => Some((
            "快捷键偏好已保存，但存在系统冲突未生效的组合，请更换组合或查看状态",
            NotificationLevel::Warning,
        )),
        (HotkeyRegistrationState::Failed, _) | (_, HotkeyRegistrationState::Failed) => Some((
            "快捷键偏好已保存，但系统注册未确认成功，请查看状态后重试",
            NotificationLevel::Error,
        )),
        _ => None,
    };
    match problem {
        Some((msg, level)) => (msg.to_string(), level),
        None => (
            "全局快捷键已保存并注册完成（留空动作保持禁用）".to_string(),
            NotificationLevel::Success,
        ),
    }
}

impl AppView {
    pub(crate) fn hotkeys_busy(&self) -> bool {
        self.busy.ops.contains(&BusyOp::GlobalHotkeys)
            || self.snapshot.busy.active.as_ref().is_some_and(|active| {
                matches!(
                    active.kind,
                    gpui_proxy_app_service::CommandKind::SetGlobalHotkeys
                )
            })
    }

    pub(crate) fn sync_hotkey_inputs_from(&self, hotkeys: &GlobalHotkeys, cx: &mut App) {
        let toggle = self.settings.toggle_hotkey_input.clone();
        let cycle = self.settings.cycle_hotkey_input.clone();
        let toggle_val = hotkeys.toggle_system_proxy.clone().unwrap_or_default();
        let cycle_val = hotkeys.cycle_proxy_mode.clone().unwrap_or_default();
        let _ = self.window_handle.update(cx, move |_, window, app| {
            sync_input_value(&toggle, &toggle_val, window, app);
            sync_input_value(&cycle, &cycle_val, window, app);
        });
    }

    pub(crate) fn submit_global_hotkeys(&mut self, cx: &mut Context<Self>) {
        if self.hotkeys_busy() {
            return;
        }
        let toggle_raw = self
            .settings
            .toggle_hotkey_input
            .read(cx)
            .value()
            .to_string();
        let cycle_raw = self
            .settings
            .cycle_hotkey_input
            .read(cx)
            .value()
            .to_string();
        let hotkeys = match build_global_hotkeys_from_inputs(&toggle_raw, &cycle_raw) {
            Ok(value) => value,
            Err(msg) => {
                self.settings.hotkeys_error = Some(format!("快捷键无效：{msg}"));
                self.apply_status(format!("快捷键无效：{msg}"), NotificationLevel::Error, cx);
                return;
            }
        };

        self.settings.hotkeys_op_seq = self.settings.hotkeys_op_seq.wrapping_add(1);
        let op_seq = self.settings.hotkeys_op_seq;
        let edit_seq_at_submit = self.settings.hotkeys_edit_seq;
        self.busy.ops.insert(BusyOp::GlobalHotkeys);
        self.settings.hotkeys_error = None;
        self.apply_status(
            "正在保存快捷键偏好并更新系统注册…".to_owned(),
            NotificationLevel::Info,
            cx,
        );

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_global_hotkeys(hotkeys).await;
            let latest_hotkeys = actor.snapshot().settings.global_hotkeys;
            let _ = this.update(cx, move |this, cx| {
                if this.settings.hotkeys_op_seq != op_seq {
                    return;
                }
                this.busy.ops.remove(&BusyOp::GlobalHotkeys);
                match result {
                    Ok(snap) => {
                        if this.settings.hotkeys_edit_seq == edit_seq_at_submit {
                            this.settings.hotkeys_dirty = false;
                            this.sync_hotkey_inputs_from(&latest_hotkeys, cx);
                            let (message, level) = hotkeys_save_presentation(&snap);
                            this.settings.hotkeys_error = if level == NotificationLevel::Success {
                                None
                            } else {
                                Some(message.clone())
                            };
                            this.apply_status(message, level, cx);
                        } else {
                            this.settings.hotkeys_dirty = true;
                            this.apply_status(
                                "快捷键偏好已提交；保存期间的新输入尚未保存，请再次点击保存"
                                    .to_owned(),
                                NotificationLevel::Info,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        let message = format!("保存全局快捷键失败：{}", err.message);
                        this.settings.hotkeys_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_hotkeys_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.hotkeys_busy();
        card()
            .v_flex()
            .w_full()
            .gap_3()
            .p_5()
            .pb_5()
            .child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(
                        div()
                            .text_base()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child("全局快捷键"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("示例：Ctrl+Shift+P / Ctrl+Shift+M；支持 Ctrl 或 Alt 加字母、数字、F1-F24、Space 等。留空表示禁用，不支持 Win 修饰键。"),
                    ),
            )
            .child(setting_row(
                "切换系统代理",
                hotkey_slot_status_text(&self.snapshot.hotkeys.toggle_system_proxy),
                labeled_input(
                    &self.settings.toggle_hotkey_input,
                    "hotkey-toggle-sysproxy",
                    "切换系统代理全局快捷键输入",
                    240.,
                ),
                true,
            ))
            .child(setting_row(
                "循环代理模式",
                hotkey_slot_status_text(&self.snapshot.hotkeys.cycle_proxy_mode),
                labeled_input(
                    &self.settings.cycle_hotkey_input,
                    "hotkey-cycle-mode",
                    "循环代理模式全局快捷键输入",
                    240.,
                ),
                false,
            ))
            .child(
                h_flex()
                    .w_full()
                    .gap_3()
                    .items_center()
                    .child(
                        Button::new("save-global-hotkeys")
                            .primary()
                            .small()
                            .h_9()
                            .px_4()
                            .label(if busy { "保存中…" } else { "保存快捷键" })
                            .loading(busy)
                            .disabled(busy)
                            .accessibility_label("保存并注册全局快捷键")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.submit_global_hotkeys(cx);
                            })),
                    )
                    .child(
                        Button::new("reset-global-hotkeys")
                            .ghost()
                            .small()
                            .h_9()
                            .label("还原为已保存值")
                            .disabled(busy)
                            .accessibility_label("还原全局快捷键为已保存值")
                            .on_click(cx.listener(|this, _, _, cx| {
                                let current = this.snapshot.settings.global_hotkeys.clone();
                                this.sync_hotkey_inputs_from(&current, cx);
                                this.settings.hotkeys_dirty = false;
                                this.settings.hotkeys_edit_seq =
                                    this.settings.hotkeys_edit_seq.wrapping_add(1);
                                this.settings.hotkeys_error = None;
                                cx.notify();
                            })),
                    ),
            )
            .when_some(self.settings.hotkeys_error.clone(), |col, error| {
                col.child(
                    div()
                        .id("hotkeys-inline-error")
                        .text_sm()
                        .text_color(rgb(theme::colors().danger))
                        .child(error),
                )
            })
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_global_hotkeys_from_inputs, hotkey_slot_status_text, hotkeys_save_presentation,
    };
    use gpui_proxy_app_service::{HotkeyRegistrationState, HotkeySlotSnapshot, NotificationLevel};

    #[test]
    fn input_normalization_and_validation_cover_canonical_and_conflicts() {
        let cfg = build_global_hotkeys_from_inputs("ctrl+shift+p", " Control+Alt+M ").unwrap();
        assert_eq!(cfg.toggle_system_proxy.as_deref(), Some("Ctrl+Shift+P"));
        assert_eq!(cfg.cycle_proxy_mode.as_deref(), Some("Ctrl+Alt+M"));
        assert!(build_global_hotkeys_from_inputs("", "").unwrap().is_empty());
        assert!(build_global_hotkeys_from_inputs("Ctrl+P", "Ctrl+P").is_err());
        assert!(build_global_hotkeys_from_inputs("Win+L", "").is_err());
        assert!(build_global_hotkeys_from_inputs("Alt+F4", "").is_err());
    }

    #[test]
    fn status_text_is_truthful_for_each_registration_state() {
        let mut slot = HotkeySlotSnapshot::default();
        assert!(hotkey_slot_status_text(&slot).contains("未启用"));
        slot.desired = Some("Ctrl+Shift+P".into());
        slot.state = HotkeyRegistrationState::Registered;
        assert!(hotkey_slot_status_text(&slot).contains("已注册"));
        slot.state = HotkeyRegistrationState::Conflict;
        assert!(hotkey_slot_status_text(&slot).contains("冲突未生效"));
        slot.state = HotkeyRegistrationState::Failed;
        assert!(hotkey_slot_status_text(&slot).contains("注册失败"));

        let conflict_snap = gpui_proxy_app_service::HotkeysSnapshot {
            toggle_system_proxy: slot.clone(),
            cycle_proxy_mode: HotkeySlotSnapshot::default(),
            generation: 1,
        };
        let (_, level) = hotkeys_save_presentation(&conflict_snap);
        assert_ne!(level, NotificationLevel::Success);
    }
}
