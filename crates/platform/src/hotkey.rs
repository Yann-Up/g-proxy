use std::collections::BTreeMap;
use std::fmt;
use std::sync::mpsc as std_mpsc;
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;
pub const MOD_WIN: u32 = 0x0008;
pub const MOD_NOREPEAT: u32 = 0x4000;
pub const WM_HOTKEY_MSG: u32 = 0x0312;

const MAX_SHORTCUT_TEXT: usize = 64;
const HOTKEY_TOGGLE_SYS_PROXY_ID: i32 = 1;
const HOTKEY_CYCLE_MODE_ID: i32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HotkeyAction {
    ToggleSystemProxy,
    CycleProxyMode,
}

impl HotkeyAction {
    pub const ALL: [Self; 2] = [Self::ToggleSystemProxy, Self::CycleProxyMode];

    pub const fn id(self) -> i32 {
        match self {
            Self::ToggleSystemProxy => HOTKEY_TOGGLE_SYS_PROXY_ID,
            Self::CycleProxyMode => HOTKEY_CYCLE_MODE_ID,
        }
    }

    pub fn from_id(id: i32) -> Option<Self> {
        match id {
            HOTKEY_TOGGLE_SYS_PROXY_ID => Some(Self::ToggleSystemProxy),
            HOTKEY_CYCLE_MODE_ID => Some(Self::CycleProxyMode),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HotkeyChord {
    pub modifiers: u32,
    pub vk: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyParseError {
    pub message: &'static str,
}

impl fmt::Display for HotkeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for HotkeyParseError {}

fn parse_err(message: &'static str) -> HotkeyParseError {
    HotkeyParseError { message }
}

fn modifier_flag(name: &str) -> Option<u32> {
    match name.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => Some(MOD_CONTROL),
        "alt" => Some(MOD_ALT),
        "shift" => Some(MOD_SHIFT),
        "win" | "meta" | "super" => Some(MOD_WIN),
        _ => None,
    }
}

fn key_vk(name: &str) -> Option<u32> {
    let upper = name.trim().to_ascii_uppercase();
    if upper.len() == 1 {
        let b = upper.as_bytes()[0];
        if b.is_ascii_alphanumeric() {
            return Some(u32::from(b));
        }
    }
    if let Some(suffix) = upper.strip_prefix('F')
        && let Ok(n) = suffix.parse::<u32>()
        && (1..=24).contains(&n)
        && suffix == n.to_string()
    {
        return Some(0x70 + n - 1);
    }
    match upper.as_str() {
        "SPACE" => Some(0x20),
        "ENTER" | "RETURN" => Some(0x0D),
        "TAB" => Some(0x09),
        "ESC" | "ESCAPE" => Some(0x1B),
        "BACKSPACE" => Some(0x08),
        "INSERT" | "INS" => Some(0x2D),
        "DELETE" | "DEL" => Some(0x2E),
        "HOME" => Some(0x24),
        "END" => Some(0x23),
        "PAGEUP" => Some(0x21),
        "PAGEDOWN" => Some(0x22),
        "UP" => Some(0x26),
        "DOWN" => Some(0x28),
        "LEFT" => Some(0x25),
        "RIGHT" => Some(0x27),
        "PLUS" => Some(0xBB),
        "COMMA" => Some(0xBC),
        "MINUS" => Some(0xBD),
        "PERIOD" => Some(0xBE),
        "SLASH" => Some(0xBF),
        "SEMICOLON" => Some(0xBA),
        "BACKTICK" => Some(0xC0),
        "BRACKETLEFT" => Some(0xDB),
        "BACKSLASH" => Some(0xDC),
        "BRACKETRIGHT" => Some(0xDD),
        "QUOTE" => Some(0xDE),
        _ => None,
    }
}

fn vk_name(vk: u32) -> Option<String> {
    match vk {
        0x30..=0x39 | 0x41..=0x5A => char::from_u32(vk).map(|c| c.to_string()),
        0x70..=0x87 => Some(format!("F{}", vk - 0x70 + 1)),
        0x20 => Some("Space".to_string()),
        0x0D => Some("Enter".to_string()),
        0x09 => Some("Tab".to_string()),
        0x1B => Some("Esc".to_string()),
        0x08 => Some("Backspace".to_string()),
        0x2D => Some("Insert".to_string()),
        0x2E => Some("Delete".to_string()),
        0x24 => Some("Home".to_string()),
        0x23 => Some("End".to_string()),
        0x21 => Some("PageUp".to_string()),
        0x22 => Some("PageDown".to_string()),
        0x26 => Some("Up".to_string()),
        0x28 => Some("Down".to_string()),
        0x25 => Some("Left".to_string()),
        0x27 => Some("Right".to_string()),
        0xBB => Some("Plus".to_string()),
        0xBC => Some("Comma".to_string()),
        0xBD => Some("Minus".to_string()),
        0xBE => Some("Period".to_string()),
        0xBF => Some("Slash".to_string()),
        0xBA => Some("Semicolon".to_string()),
        0xC0 => Some("Backtick".to_string()),
        0xDB => Some("BracketLeft".to_string()),
        0xDC => Some("Backslash".to_string()),
        0xDD => Some("BracketRight".to_string()),
        0xDE => Some("Quote".to_string()),
        _ => None,
    }
}

impl HotkeyChord {
    pub fn validate(&self) -> Result<(), HotkeyParseError> {
        let allowed = MOD_CONTROL | MOD_ALT | MOD_SHIFT;
        if self.modifiers & !allowed != 0 {
            return Err(parse_err("快捷键修饰键无效或不支持 Win 修饰键"));
        }
        if self.modifiers & (MOD_CONTROL | MOD_ALT) == 0 {
            return Err(parse_err("全局快捷键必须包含 Ctrl 或 Alt 修饰键"));
        }
        if vk_name(self.vk).is_none() {
            return Err(parse_err("快捷键按键不受支持"));
        }
        if self.vk == 0x2E && self.modifiers == (MOD_CONTROL | MOD_ALT) {
            return Err(parse_err("快捷键与系统保留组合冲突"));
        }
        if self.modifiers & MOD_ALT != 0 && matches!(self.vk, 0x09 | 0x73) {
            return Err(parse_err("快捷键与系统保留组合冲突（Alt+Tab/Alt+F4）"));
        }
        if self.modifiers & MOD_CONTROL != 0 && self.vk == 0x1B {
            return Err(parse_err("快捷键与系统保留组合冲突（Ctrl+Esc）"));
        }
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Self, HotkeyParseError> {
        if text.is_empty() || text.len() > MAX_SHORTCUT_TEXT || text.trim() != text {
            return Err(parse_err("快捷键不能为空、超长或含首尾空白"));
        }
        let mut modifiers = 0u32;
        let mut key: Option<u32> = None;
        for part in text.split('+') {
            let token = part.trim();
            if token.is_empty() {
                return Err(parse_err("快捷键格式无效"));
            }
            if let Some(flag) = modifier_flag(token) {
                if modifiers & flag != 0 {
                    return Err(parse_err("快捷键修饰键重复"));
                }
                modifiers |= flag;
            } else if key.is_some() {
                return Err(parse_err("快捷键只能包含一个主按键"));
            } else {
                key = Some(key_vk(token).ok_or(parse_err("快捷键按键名称不受支持"))?);
            }
        }
        let vk = key.ok_or(parse_err("快捷键缺少主按键"))?;
        let chord = Self { modifiers, vk };
        chord.validate()?;
        Ok(chord)
    }

    pub fn canonical(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.modifiers & MOD_CONTROL != 0 {
            parts.push("Ctrl".to_string());
        }
        if self.modifiers & MOD_ALT != 0 {
            parts.push("Alt".to_string());
        }
        if self.modifiers & MOD_SHIFT != 0 {
            parts.push("Shift".to_string());
        }
        if let Some(name) = vk_name(self.vk) {
            parts.push(name);
        }
        parts.join("+")
    }

    pub fn parse_canonical(text: &str) -> Result<Self, HotkeyParseError> {
        let chord = Self::parse(text)?;
        if chord.canonical() != text {
            return Err(parse_err("快捷键必须使用规范形式（如 Ctrl+Shift+P）"));
        }
        Ok(chord)
    }
}

impl fmt::Display for HotkeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyBinding {
    pub action: HotkeyAction,
    pub chord: HotkeyChord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyTrigger {
    pub action: HotkeyAction,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyRegisterError {
    pub conflict: bool,
    pub code: Option<i32>,
    pub message: String,
}

impl fmt::Display for HotkeyRegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HotkeyRegisterError {}

pub trait HotkeyApi {
    fn register(&self, id: i32, chord: HotkeyChord) -> Result<(), HotkeyRegisterError>;
    fn unregister(&self, id: i32) -> Result<(), HotkeyRegisterError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotkeyRegistrationState {
    Disabled,
    Registered,
    Conflict,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyActionStatus {
    pub action: HotkeyAction,
    pub desired: Option<String>,
    pub state: HotkeyRegistrationState,
    pub message: Option<String>,
}

#[derive(Debug, Default)]
pub struct HotkeyRegistry {
    active: BTreeMap<HotkeyAction, HotkeyChord>,
    generation: u64,
}

impl HotkeyRegistry {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn apply<A: HotkeyApi>(
        &mut self,
        generation: u64,
        bindings: &[HotkeyBinding],
        api: &A,
    ) -> Vec<HotkeyActionStatus> {
        let old_ids: Vec<HotkeyAction> = self.active.keys().copied().collect();
        for action in old_ids {
            let _ = api.unregister(action.id());
        }
        self.active.clear();
        self.generation = generation;

        let mut statuses = Vec::new();
        for action in HotkeyAction::ALL {
            let binding = bindings.iter().find(|b| b.action == action);
            let Some(binding) = binding else {
                statuses.push(HotkeyActionStatus {
                    action,
                    desired: None,
                    state: HotkeyRegistrationState::Disabled,
                    message: None,
                });
                continue;
            };
            let desired = Some(binding.chord.canonical());
            match api.register(action.id(), binding.chord) {
                Ok(()) => {
                    self.active.insert(action, binding.chord);
                    statuses.push(HotkeyActionStatus {
                        action,
                        desired,
                        state: HotkeyRegistrationState::Registered,
                        message: None,
                    });
                }
                Err(err) => {
                    let (state, message) = if err.conflict {
                        (
                            HotkeyRegistrationState::Conflict,
                            "快捷键已被其他程序占用（系统冲突）".to_string(),
                        )
                    } else {
                        (
                            HotkeyRegistrationState::Failed,
                            format!("系统注册快捷键失败（代码 {:?}）", err.code),
                        )
                    };
                    statuses.push(HotkeyActionStatus {
                        action,
                        desired,
                        state,
                        message: Some(message),
                    });
                }
            }
        }
        statuses
    }

    pub fn handle_message(&self, message: u32, wparam: usize) -> Option<HotkeyTrigger> {
        if message != WM_HOTKEY_MSG {
            return None;
        }
        let id = i32::try_from(wparam).ok()?;
        let action = HotkeyAction::from_id(id)?;
        if !self.active.contains_key(&action) {
            return None;
        }
        Some(HotkeyTrigger {
            action,
            generation: self.generation,
        })
    }

    pub fn shutdown<A: HotkeyApi>(&mut self, api: &A) -> Vec<String> {
        let mut errors = Vec::new();
        for action in self.active.keys().copied().collect::<Vec<_>>() {
            if let Err(err) = api.unregister(action.id()) {
                errors.push(format!("注销快捷键 {} 失败", action.id()));
                let _ = err;
            }
        }
        self.active.clear();
        self.generation = self.generation.wrapping_add(1);
        errors
    }
}

pub type HotkeyEventCallback = std::sync::Arc<dyn Fn(HotkeyTrigger) + Send + Sync>;

pub trait GlobalHotkeyRuntime: Send + Sync {
    fn set_event_callback(&self, callback: HotkeyEventCallback);
    fn apply(
        &self,
        generation: u64,
        bindings: Vec<HotkeyBinding>,
    ) -> Result<Vec<HotkeyActionStatus>, String>;
    fn shutdown(&self) -> Result<(), String>;
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(windows)]
mod windows_runtime {
    use std::io;
    use std::ptr;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        MOD_NOREPEAT as WIN_MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetMessageW, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, WM_APP, WM_QUIT,
    };

    use super::*;

    const WM_APP_HOTKEY_CMD: u32 = WM_APP + 0x4B1;
    const ERROR_HOTKEY_ALREADY_REGISTERED: i32 = 1409;

    struct WindowsHotkeyApi;

    impl HotkeyApi for WindowsHotkeyApi {
        fn register(&self, id: i32, chord: HotkeyChord) -> Result<(), HotkeyRegisterError> {
            // SAFETY: called on the owning message-loop thread with a thread-local registration
            // (null HWND) and validated modifier/virtual-key values; no pointer dereference occurs.
            let ok = unsafe {
                RegisterHotKey(
                    ptr::null_mut(),
                    id,
                    chord.modifiers | WIN_MOD_NOREPEAT,
                    chord.vk,
                )
            };
            if ok != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            let code = err.raw_os_error();
            Err(HotkeyRegisterError {
                conflict: code == Some(ERROR_HOTKEY_ALREADY_REGISTERED),
                code,
                message: format!("RegisterHotKey failed: {err}"),
            })
        }

        fn unregister(&self, id: i32) -> Result<(), HotkeyRegisterError> {
            // SAFETY: called on the same thread that registered this numeric id with a null HWND.
            let ok = unsafe { UnregisterHotKey(ptr::null_mut(), id) };
            if ok != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            Err(HotkeyRegisterError {
                conflict: false,
                code: err.raw_os_error(),
                message: format!("UnregisterHotKey failed: {err}"),
            })
        }
    }

    enum WorkerCommand {
        Apply {
            generation: u64,
            bindings: Vec<HotkeyBinding>,
            reply: std_mpsc::Sender<Vec<HotkeyActionStatus>>,
        },
        Shutdown,
    }

    struct WorkerHandle {
        thread_id: u32,
        cmd_tx: std_mpsc::Sender<WorkerCommand>,
        join: Option<JoinHandle<()>>,
    }

    pub struct WindowsGlobalHotkeyRuntime {
        worker: Mutex<Option<WorkerHandle>>,
        callback: std::sync::Arc<Mutex<Option<HotkeyEventCallback>>>,
    }

    impl Default for WindowsGlobalHotkeyRuntime {
        fn default() -> Self {
            Self::new()
        }
    }

    impl WindowsGlobalHotkeyRuntime {
        pub fn new() -> Self {
            Self {
                worker: Mutex::new(None),
                callback: std::sync::Arc::new(Mutex::new(None)),
            }
        }

        fn start_worker(&self) -> Result<(), String> {
            let mut guard = lock_unpoisoned(&self.worker);
            if guard.is_some() {
                return Ok(());
            }
            let (cmd_tx, cmd_rx) = std_mpsc::channel::<WorkerCommand>();
            let (ready_tx, ready_rx) = std_mpsc::sync_channel::<u32>(1);
            let callback = self.callback.clone();
            let join = thread::Builder::new()
                .name("gproxy-hotkeys".to_string())
                .spawn(move || {
                    // SAFETY: MSG is a plain Win32 struct; zeroed bytes are valid initial storage
                    // and PeekMessageW/GetMessageW overwrite the fields they read/write.
                    let mut msg: MSG = unsafe { std::mem::zeroed() };
                    // SAFETY: msg is a valid writable MSG on this thread; PeekMessageW forces
                    // Windows to create the thread message queue before publishing thread_id.
                    unsafe { PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_NOREMOVE) };
                    // SAFETY: GetCurrentThreadId takes no parameters and has no unsafe preconditions.
                    let thread_id = unsafe { GetCurrentThreadId() };
                    if ready_tx.send(thread_id).is_err() {
                        return;
                    }
                    let api = WindowsHotkeyApi;
                    let mut registry = HotkeyRegistry::default();
                    'outer: loop {
                        // SAFETY: msg is valid writable storage on this thread; null HWND selects
                        // thread messages and GetMessageW blocks until a message or WM_QUIT arrives.
                        let ret = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
                        if ret <= 0 {
                            break;
                        }
                        if msg.message == WM_HOTKEY_MSG
                            && let Some(trigger) = registry.handle_message(msg.message, msg.wParam)
                            && let Some(cb) = lock_unpoisoned(&callback).clone()
                        {
                            cb(trigger);
                        }
                        for command in cmd_rx.try_iter() {
                            match command {
                                WorkerCommand::Apply {
                                    generation,
                                    bindings,
                                    reply,
                                } => {
                                    let statuses = registry.apply(generation, &bindings, &api);
                                    let _ = reply.send(statuses);
                                }
                                WorkerCommand::Shutdown => break 'outer,
                            }
                        }
                    }
                    let _ = registry.shutdown(&api);
                })
                .map_err(|_| "无法启动全局快捷键线程".to_string())?;
            let thread_id = ready_rx
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| "全局快捷键线程初始化超时".to_string())?;
            *guard = Some(WorkerHandle {
                thread_id,
                cmd_tx,
                join: Some(join),
            });
            Ok(())
        }

        fn post_wake(&self, thread_id: u32) -> Result<(), String> {
            // SAFETY: thread_id belongs to our live worker thread; posting a WM_APP message with
            // zero payload carries no pointers and only wakes GetMessageW.
            let ok = unsafe { PostThreadMessageW(thread_id, WM_APP_HOTKEY_CMD, 0, 0) };
            if ok == 0 {
                return Err("无法唤醒全局快捷键线程".to_string());
            }
            Ok(())
        }

        fn stop_worker(&self) -> Result<(), String> {
            let mut handle = lock_unpoisoned(&self.worker).take();
            let Some(mut worker) = handle.take() else {
                return Ok(());
            };
            let _ = worker.cmd_tx.send(WorkerCommand::Shutdown);
            // SAFETY: worker.thread_id is our dedicated loop thread; WM_QUIT has no pointer payload
            // and terminates its GetMessageW loop so Drop/unregister completes.
            unsafe { PostThreadMessageW(worker.thread_id, WM_QUIT, 0, 0) };
            if let Some(join) = worker.join.take() {
                join.join()
                    .map_err(|_| "全局快捷键线程异常退出".to_string())?;
            }
            Ok(())
        }
    }

    impl GlobalHotkeyRuntime for WindowsGlobalHotkeyRuntime {
        fn set_event_callback(&self, cb: HotkeyEventCallback) {
            *lock_unpoisoned(&self.callback) = Some(cb);
        }

        fn apply(
            &self,
            generation: u64,
            bindings: Vec<HotkeyBinding>,
        ) -> Result<Vec<HotkeyActionStatus>, String> {
            for b in &bindings {
                b.chord.validate().map_err(|e| e.message.to_string())?;
            }
            if bindings.is_empty() && lock_unpoisoned(&self.worker).is_none() {
                return Ok(HotkeyAction::ALL
                    .into_iter()
                    .map(|action| HotkeyActionStatus {
                        action,
                        desired: None,
                        state: HotkeyRegistrationState::Disabled,
                        message: None,
                    })
                    .collect());
            }
            self.start_worker()?;
            let thread_id = lock_unpoisoned(&self.worker)
                .as_ref()
                .map(|w| w.thread_id)
                .ok_or_else(|| "全局快捷键线程不可用".to_string())?;
            let (reply_tx, reply_rx) = std_mpsc::channel();
            lock_unpoisoned(&self.worker)
                .as_ref()
                .ok_or_else(|| "全局快捷键线程不可用".to_string())?
                .cmd_tx
                .send(WorkerCommand::Apply {
                    generation,
                    bindings,
                    reply: reply_tx,
                })
                .map_err(|_| "全局快捷键线程已退出".to_string())?;
            self.post_wake(thread_id)?;
            reply_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "全局快捷键注册超时或线程未响应".to_string())
        }

        fn shutdown(&self) -> Result<(), String> {
            self.stop_worker()
        }
    }

    impl Drop for WindowsGlobalHotkeyRuntime {
        fn drop(&mut self) {
            let _ = self.stop_worker();
        }
    }
}

#[cfg(windows)]
pub use windows_runtime::WindowsGlobalHotkeyRuntime;

#[cfg(not(windows))]
pub struct UnsupportedGlobalHotkeyRuntime;

#[cfg(not(windows))]
impl Default for UnsupportedGlobalHotkeyRuntime {
    fn default() -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl GlobalHotkeyRuntime for UnsupportedGlobalHotkeyRuntime {
    fn set_event_callback(&self, _callback: HotkeyEventCallback) {}

    fn apply(
        &self,
        _generation: u64,
        bindings: Vec<HotkeyBinding>,
    ) -> Result<Vec<HotkeyActionStatus>, String> {
        Ok(HotkeyAction::ALL
            .into_iter()
            .map(|action| {
                let desired = bindings
                    .iter()
                    .find(|b| b.action == action)
                    .map(|b| b.chord.canonical());
                HotkeyActionStatus {
                    action,
                    desired,
                    state: if bindings.is_empty() {
                        HotkeyRegistrationState::Disabled
                    } else {
                        HotkeyRegistrationState::Failed
                    },
                    message: if desired.is_some() {
                        Some("当前平台不支持全局快捷键".to_string())
                    } else {
                        None
                    },
                }
            })
            .collect())
    }

    fn shutdown(&self) -> Result<(), String> {
        Ok(())
    }
}

pub fn default_global_hotkey_runtime() -> std::sync::Arc<dyn GlobalHotkeyRuntime> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(WindowsGlobalHotkeyRuntime::new())
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(UnsupportedGlobalHotkeyRuntime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockApi {
        fail_conflict: Mutex<Vec<i32>>,
        fail_hard: Mutex<Vec<i32>>,
        registered: Mutex<BTreeMap<i32, HotkeyChord>>,
        unregister_calls: Mutex<Vec<i32>>,
    }

    impl MockApi {
        fn new() -> Self {
            Self {
                fail_conflict: Mutex::new(Vec::new()),
                fail_hard: Mutex::new(Vec::new()),
                registered: Mutex::new(BTreeMap::new()),
                unregister_calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl HotkeyApi for MockApi {
        fn register(&self, id: i32, chord: HotkeyChord) -> Result<(), HotkeyRegisterError> {
            if lock_unpoisoned(&self.fail_conflict).contains(&id) {
                return Err(HotkeyRegisterError {
                    conflict: true,
                    code: Some(1409),
                    message: "mock conflict".into(),
                });
            }
            if lock_unpoisoned(&self.fail_hard).contains(&id) {
                return Err(HotkeyRegisterError {
                    conflict: false,
                    code: Some(5),
                    message: "mock failure".into(),
                });
            }
            lock_unpoisoned(&self.registered).insert(id, chord);
            Ok(())
        }

        fn unregister(&self, id: i32) -> Result<(), HotkeyRegisterError> {
            lock_unpoisoned(&self.unregister_calls).push(id);
            lock_unpoisoned(&self.registered).remove(&id);
            Ok(())
        }
    }

    #[test]
    fn parse_canonical_modifiers_vk_and_rejections() {
        let c = HotkeyChord::parse("ctrl+shift+p").unwrap();
        assert_eq!(c.canonical(), "Ctrl+Shift+P");
        assert!(HotkeyChord::parse_canonical("Ctrl+Shift+P").is_ok());
        assert!(HotkeyChord::parse_canonical("ctrl+shift+p").is_err());
        assert!(HotkeyChord::parse("Shift+P").is_err());
        assert!(HotkeyChord::parse("Win+L").is_err());
        assert!(HotkeyChord::parse("Ctrl+Alt+Delete").is_err());
        assert!(HotkeyChord::parse("Alt+F4").is_err());
        assert!(HotkeyChord::parse("Alt+Tab").is_err());
        assert!(HotkeyChord::parse("Ctrl+Esc").is_err());
        assert!(HotkeyChord::parse("Ctrl+Ctrl+A").is_err());
        assert!(HotkeyChord::parse("Ctrl+A+B").is_err());
        assert!(HotkeyChord::parse("").is_err());
        assert!(HotkeyChord::parse(" F1 ").is_err());
        assert!(HotkeyChord::parse("F12").is_err());
        assert_eq!(HotkeyChord::parse("Ctrl+F12").unwrap().vk, 0x7B);
        assert_eq!(
            HotkeyChord::parse("Control+Return").unwrap().canonical(),
            "Ctrl+Enter"
        );
    }

    #[test]
    fn registry_register_unregister_conflict_and_wm_hotkey_mapping() {
        let api = MockApi::new();
        let mut registry = HotkeyRegistry::default();
        let b1 = HotkeyBinding {
            action: HotkeyAction::ToggleSystemProxy,
            chord: HotkeyChord::parse("Ctrl+Shift+P").unwrap(),
        };
        let b2 = HotkeyBinding {
            action: HotkeyAction::CycleProxyMode,
            chord: HotkeyChord::parse("Ctrl+Shift+M").unwrap(),
        };
        lock_unpoisoned(&api.fail_conflict).push(2);
        let statuses = registry.apply(7, &[b1, b2], &api);
        assert_eq!(statuses[0].state, HotkeyRegistrationState::Registered);
        assert_eq!(statuses[1].state, HotkeyRegistrationState::Conflict);
        assert_eq!(lock_unpoisoned(&api.registered).len(), 1);

        let trig = registry.handle_message(WM_HOTKEY_MSG, b1.action.id() as usize);
        assert_eq!(
            trig,
            Some(HotkeyTrigger {
                action: HotkeyAction::ToggleSystemProxy,
                generation: 7
            })
        );
        assert!(registry.handle_message(WM_HOTKEY_MSG, 99).is_none());
        assert!(
            registry
                .handle_message(0x999, b1.action.id() as usize)
                .is_none()
        );

        lock_unpoisoned(&api.fail_conflict).clear();
        lock_unpoisoned(&api.fail_hard).push(1);
        let statuses2 = registry.apply(8, &[b1, b2], &api);
        assert_eq!(statuses2[0].state, HotkeyRegistrationState::Failed);
        assert_eq!(statuses2[1].state, HotkeyRegistrationState::Registered);
        assert!(
            registry
                .handle_message(WM_HOTKEY_MSG, b1.action.id() as usize)
                .is_none()
        );
        assert_eq!(registry.shutdown(&api), Vec::<String>::new());
        assert!(lock_unpoisoned(&api.registered).is_empty());
    }

    #[test]
    fn registry_ignores_unknown_messages_and_unknown_ids() {
        let api = MockApi::new();
        let mut registry = HotkeyRegistry::default();
        let statuses = registry.apply(1, &[], &api);
        assert!(
            statuses
                .iter()
                .all(|s| s.state == HotkeyRegistrationState::Disabled)
        );
        assert!(registry.handle_message(WM_HOTKEY_MSG, 1).is_none());
    }
}
