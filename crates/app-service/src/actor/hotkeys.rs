use super::*;
use crate::snapshot::{HotkeySlotSnapshot, HotkeysSnapshot};
use core_manager::hotkeys::GlobalHotkeys;
use gpui_proxy_platform::hotkey::{
    GlobalHotkeyRuntime, HotkeyAction, HotkeyActionStatus, HotkeyBinding, HotkeyChord,
    HotkeyRegistrationState, HotkeyTrigger,
};
use std::collections::VecDeque;

pub(crate) struct HotkeyActorState {
    pub runtime: Arc<dyn GlobalHotkeyRuntime>,
    pub event_rx: async_channel::Receiver<HotkeyTrigger>,
    pub generation: u64,
    pub last_desired: Option<GlobalHotkeys>,
    pub shut_down: bool,
}

impl HotkeyActorState {
    pub(crate) fn new(runtime: Arc<dyn GlobalHotkeyRuntime>) -> Self {
        let (tx, event_rx) = async_channel::bounded(32);
        runtime.set_event_callback(Arc::new(move |trigger| {
            let _ = tx.try_send(trigger);
        }));
        Self {
            runtime,
            event_rx,
            generation: 0,
            last_desired: None,
            shut_down: false,
        }
    }
}

fn hotkeys_to_bindings(hotkeys: &GlobalHotkeys) -> Result<Vec<HotkeyBinding>, AppError> {
    hotkeys
        .validate()
        .map_err(|msg| AppError::new(AppErrorKind::SettingsInvalid, msg))?;
    let mut out = Vec::new();
    for (action, text) in [
        (
            HotkeyAction::ToggleSystemProxy,
            &hotkeys.toggle_system_proxy,
        ),
        (HotkeyAction::CycleProxyMode, &hotkeys.cycle_proxy_mode),
    ] {
        if let Some(text) = text {
            let chord = HotkeyChord::parse_canonical(text)
                .map_err(|e| AppError::new(AppErrorKind::SettingsInvalid, e.message))?;
            out.push(HotkeyBinding { action, chord });
        }
    }
    Ok(out)
}

fn snapshot_from_statuses(generation: u64, statuses: &[HotkeyActionStatus]) -> HotkeysSnapshot {
    let make_slot = |action: HotkeyAction| {
        statuses
            .iter()
            .find(|s| s.action == action)
            .map(|s| HotkeySlotSnapshot {
                desired: s.desired.clone(),
                state: s.state,
                message: s.message.clone(),
            })
            .unwrap_or_default()
    };
    HotkeysSnapshot {
        toggle_system_proxy: make_slot(HotkeyAction::ToggleSystemProxy),
        cycle_proxy_mode: make_slot(HotkeyAction::CycleProxyMode),
        generation,
    }
}

fn failed_runtime_snapshot(generation: u64, hotkeys: &GlobalHotkeys) -> HotkeysSnapshot {
    let slot = |text: &Option<String>| HotkeySlotSnapshot {
        desired: text.clone(),
        state: if text.is_some() {
            HotkeyRegistrationState::Failed
        } else {
            HotkeyRegistrationState::Disabled
        },
        message: text
            .as_ref()
            .map(|_| "快捷键注册服务未响应，当前无法确认系统注册状态".to_string()),
    };
    HotkeysSnapshot {
        toggle_system_proxy: slot(&hotkeys.toggle_system_proxy),
        cycle_proxy_mode: slot(&hotkeys.cycle_proxy_mode),
        generation,
    }
}

fn same_command_kind(a: &AppCommand, b: &AppCommand) -> bool {
    matches!(
        (a, b),
        (AppCommand::ToggleSystemProxy, AppCommand::ToggleSystemProxy)
            | (AppCommand::CycleProxyMode, AppCommand::CycleProxyMode)
    )
}

impl ActorState {
    pub(crate) fn hotkeys_healthy_for(&self, desired: &GlobalHotkeys) -> bool {
        if self.hotkeys.last_desired.as_ref() != Some(desired) {
            return false;
        }
        let check = |text: &Option<String>, slot: &HotkeySlotSnapshot| match text {
            Some(value) => {
                slot.desired.as_deref() == Some(value.as_str())
                    && slot.state == HotkeyRegistrationState::Registered
            }
            None => slot.state == HotkeyRegistrationState::Disabled,
        };
        check(
            &desired.toggle_system_proxy,
            &self.snapshot.hotkeys.toggle_system_proxy,
        ) && check(
            &desired.cycle_proxy_mode,
            &self.snapshot.hotkeys.cycle_proxy_mode,
        )
    }

    pub(crate) async fn apply_hotkeys_runtime(
        &mut self,
        desired: GlobalHotkeys,
        force: bool,
    ) -> Result<HotkeysSnapshot, AppError> {
        let bindings = hotkeys_to_bindings(&desired)?;
        if !force && self.hotkeys_healthy_for(&desired) {
            return Ok(self.snapshot.hotkeys.clone());
        }
        let generation = self.hotkeys.generation.wrapping_add(1).max(1);
        let runtime = self.hotkeys.runtime.clone();
        let result = tokio::task::spawn_blocking(move || runtime.apply(generation, bindings)).await;
        self.hotkeys.generation = generation;
        self.snapshot.hotkeys = match result {
            Ok(Ok(statuses)) => {
                self.hotkeys.last_desired = Some(desired);
                snapshot_from_statuses(generation, &statuses)
            }
            Ok(Err(_)) | Err(_) => {
                self.hotkeys.last_desired = None;
                failed_runtime_snapshot(generation, &desired)
            }
        };
        Ok(self.snapshot.hotkeys.clone())
    }

    pub(crate) async fn reconcile_startup_hotkeys(&mut self) {
        let desired = self.storage.settings.global_hotkeys.clone();
        if let Err(err) = self.apply_hotkeys_runtime(desired, true).await {
            tracing::warn!(kind = ?err.kind, "initial global hotkey validation failed");
        }
    }

    pub(crate) async fn set_global_hotkeys_inner(
        &mut self,
        hotkeys: GlobalHotkeys,
    ) -> Result<HotkeysSnapshot, AppError> {
        hotkeys_to_bindings(&hotkeys)?;
        let mut settings = self.load_settings_from_disk().await?;
        if settings.global_hotkeys != hotkeys {
            settings.global_hotkeys = hotkeys.clone();
            self.save_settings_to_disk(settings.clone()).await?;
        }
        self.storage.settings = settings;
        self.refresh_settings_snapshot();
        let snap = self.apply_hotkeys_runtime(hotkeys, false).await?;
        self.publish();
        Ok(snap)
    }

    pub(crate) async fn cycle_proxy_mode_inner(
        &mut self,
        op_seq: u64,
    ) -> Result<ProxyMode, AppError> {
        let settings = self.load_settings_from_disk().await?;
        let next = match ProxyMode::from_setting(&settings.mode) {
            ProxyMode::Rule => ProxyMode::Global,
            ProxyMode::Global => ProxyMode::Direct,
            ProxyMode::Direct => ProxyMode::Rule,
        };
        self.set_mode_inner(next, op_seq).await?;
        Ok(next)
    }

    pub(crate) fn command_for_hotkey_trigger(&self, trigger: &HotkeyTrigger) -> Option<AppCommand> {
        if trigger.generation != self.hotkeys.generation
            || self.hotkeys.shut_down
            || self.snapshot.phase != ActorPhase::Ready
        {
            return None;
        }
        let desired = self.hotkeys.last_desired.as_ref()?;
        match trigger.action {
            HotkeyAction::ToggleSystemProxy if desired.toggle_system_proxy.is_some() => {
                Some(AppCommand::ToggleSystemProxy)
            }
            HotkeyAction::CycleProxyMode if desired.cycle_proxy_mode.is_some() => {
                Some(AppCommand::CycleProxyMode)
            }
            _ => None,
        }
    }

    pub(crate) fn enqueue_hotkey_trigger(
        &mut self,
        trigger: HotkeyTrigger,
        pending: &mut VecDeque<Envelope>,
    ) {
        if pending.len() >= self.options.command_capacity.max(1) {
            return;
        }
        let Some(command) = self.command_for_hotkey_trigger(&trigger) else {
            return;
        };
        if pending
            .iter()
            .any(|env| same_command_kind(&env.command, &command))
            || self
                .snapshot
                .busy
                .active
                .as_ref()
                .is_some_and(|active| active.kind == command.kind())
        {
            return;
        }
        let (reply_tx, _reply_rx) = oneshot::channel();
        pending.push_back(Envelope {
            command,
            operation_id: format!("hotkey-{}", Uuid::new_v4().simple()),
            selection_seq: None,
            reply: reply_tx,
            op_seq: None,
            follow_winner: false,
            followers: Vec::new(),
            settings_reply: None,
        });
    }

    pub(crate) fn drain_hotkey_triggers(
        &mut self,
        hotkey_rx: &async_channel::Receiver<HotkeyTrigger>,
        pending: &mut VecDeque<Envelope>,
        max_push: usize,
    ) {
        let start_len = pending.len();
        for _ in 0..8 {
            if pending.len().saturating_sub(start_len) >= max_push {
                break;
            }
            let Ok(trigger) = hotkey_rx.try_recv() else {
                break;
            };
            self.enqueue_hotkey_trigger(trigger, pending);
        }
    }

    pub(crate) async fn shutdown_hotkeys_runtime(&mut self) {
        if self.hotkeys.shut_down {
            return;
        }
        let runtime = self.hotkeys.runtime.clone();
        let result = tokio::task::spawn_blocking(move || runtime.shutdown()).await;
        match result {
            Ok(Ok(())) => {
                self.hotkeys.shut_down = true;
                self.snapshot.hotkeys.toggle_system_proxy.state = HotkeyRegistrationState::Disabled;
                self.snapshot.hotkeys.cycle_proxy_mode.state = HotkeyRegistrationState::Disabled;
            }
            Ok(Err(_)) | Err(_) => {
                tracing::warn!("global hotkey runtime shutdown did not complete cleanly");
            }
        }
    }
}
