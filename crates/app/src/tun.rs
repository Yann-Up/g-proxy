#[cfg(test)]
use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use gpui_proxy_app_service::{
    AppErrorKind, AppSnapshot, CoreLifecycleState, HostKind, HostSwitchPhase, HostSwitchRecord,
    RecoverableErrorSnapshot, ServiceConnectionState, ServiceInstallRequirement, ServiceSnapshot,
};
use gpui_proxy_platform::privilege::{
    ElevationError, ServicePaths, is_elevation_user_cancel, is_strict_sid_string,
    quote_windows_args, sha256_file, shell_error_description,
};

use crate::theme;

pub(crate) const TUN_BUSY_KEY: &str = "tun-switch";
pub(crate) const TUN_STACK_BUSY_KEY: &str = "tun-stack";
pub(crate) const SERVICE_RECONNECT_BUSY_KEY: &str = "service-reconnect";
pub(crate) const SERVICE_REFRESH_BUSY_KEY: &str = "service-refresh";
pub(crate) const ELEVATION_BUSY_KEY: &str = "service-elevate";

pub(crate) const TUN_STACKS: [&str; 3] = ["mixed", "system", "gvisor"];
pub(crate) const SERVICE_INSTALLER_ENV: &str = "GPUI_PROXY_SERVICE_INSTALLER";
pub(crate) const DEFAULT_SERVICE_INSTALLER_EXE: &str = "gpui-proxy-service-setup.exe";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ElevatedServiceAction {
    Install,
    Repair,
    Upgrade,
}

impl ElevatedServiceAction {
    pub(crate) const ALL: [Self; 3] = [Self::Install, Self::Repair, Self::Upgrade];

    pub(crate) const fn tag(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Repair => "repair",
            Self::Upgrade => "upgrade",
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Install => "安装特权服务",
            Self::Repair => "修复特权服务",
            Self::Upgrade => "升级服务组件",
        }
    }

    pub(crate) const fn verb_arg(self) -> &'static str {
        match self {
            Self::Install => "--install-service",
            Self::Repair => "--repair-service",
            Self::Upgrade => "--upgrade-service",
        }
    }

    pub(crate) fn args(self, user_sid: &str) -> Vec<String> {
        vec![
            self.verb_arg().to_owned(),
            "--authorized-user-sid".to_owned(),
            user_sid.to_owned(),
        ]
    }

    pub(crate) const fn summary(self) -> &'static str {
        match self {
            Self::Install => {
                "在 %ProgramFiles%\\gpui-proxy\\service 写入受保护服务与内核，并在 ProgramData 初始化受保护运行目录后注册系统服务。只需安装一次，之后日常开关 TUN 不再触发 UAC。"
            }
            Self::Repair => {
                "校验并修复受保护目录 ACL、服务二进制与哈希以及 SCM 注册项；安装器会先停止异常服务实例。修复过程需要一次 UAC 管理员授权。"
            }
            Self::Upgrade => {
                "通过独立提权安装器更新服务自身或服务专用 mihomo 内核，并校验暂存文件哈希。普通 UI 升级不会静默替换服务二进制。"
            }
        }
    }

    pub(crate) fn next_steps(self) -> String {
        "下一步：确认后系统会弹出一次 Windows UAC 管理员授权提示；请点击「是」允许运行。安装器退出后界面会依据其退出码与前后版本/服务状态自动核对。若点击「否」或关闭 UAC 窗口，界面会明确显示已取消，不会把取消当作成功。"
            .to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceElevationRequest {
    pub(crate) action: ElevatedServiceAction,
    pub(crate) exe: PathBuf,
    pub(crate) args: Vec<String>,
}

pub(crate) fn resolve_service_installer_exe(
    env_override: Option<OsString>,
    current_exe: Option<&Path>,
) -> PathBuf {
    if let Some(raw) = env_override {
        let text = raw.to_string_lossy();
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(dir) = current_exe.and_then(Path::parent) {
        return dir.join(DEFAULT_SERVICE_INSTALLER_EXE);
    }
    PathBuf::from(DEFAULT_SERVICE_INSTALLER_EXE)
}

pub(crate) fn build_service_elevation_request(
    action: ElevatedServiceAction,
    env_override: Option<OsString>,
    current_exe: Option<&Path>,
) -> Result<ServiceElevationRequest, ElevationError> {
    let sid = gpui_proxy_platform::current_user_sid().map_err(|_| {
        ElevationError::InvalidArgument("无法解析当前非提权用户的 SID，未启动提权安装器")
    })?;
    build_service_elevation_request_with_sid(action, env_override, current_exe, &sid)
}

pub(crate) fn build_service_elevation_request_with_sid(
    action: ElevatedServiceAction,
    env_override: Option<OsString>,
    current_exe: Option<&Path>,
    user_sid: &str,
) -> Result<ServiceElevationRequest, ElevationError> {
    if !is_strict_sid_string(user_sid) {
        return Err(ElevationError::InvalidArgument(
            "当前用户 SID 格式无效，未启动提权安装器",
        ));
    }
    Ok(ServiceElevationRequest {
        action,
        exe: resolve_service_installer_exe(env_override, current_exe),
        args: action.args(user_sid),
    })
}

pub(crate) fn validate_service_installer_exe(exe: &Path) -> Result<(), ElevationError> {
    if !exe.is_absolute() {
        return Err(ElevationError::InvalidTarget(
            "service installer path must be absolute",
        ));
    }
    if !exe
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(ElevationError::InvalidTarget(
            "service installer target must be an .exe executable",
        ));
    }
    Ok(())
}

pub(crate) trait ElevationLauncher: Send + Sync {
    fn run(&self, request: &ServiceElevationRequest) -> Result<u32, ElevationError>;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BinaryHashes {
    pub(crate) service_exe: Option<String>,
    pub(crate) core_exe: Option<String>,
}

pub(crate) fn capture_service_binary_hashes() -> BinaryHashes {
    let Ok(paths) = ServicePaths::discover() else {
        return BinaryHashes::default();
    };
    BinaryHashes {
        service_exe: sha256_file(&paths.service_exe).ok(),
        core_exe: sha256_file(&paths.core_exe).ok(),
    }
}

pub(crate) struct WindowsElevationLauncher;

impl ElevationLauncher for WindowsElevationLauncher {
    #[cfg(windows)]
    fn run(&self, request: &ServiceElevationRequest) -> Result<u32, ElevationError> {
        use std::{
            mem, ptr,
            time::{Duration, Instant},
        };
        use windows_sys::Win32::{
            Foundation::{
                CloseHandle, ERROR_CANCELLED, ERROR_TIMEOUT, GetLastError, HANDLE, WAIT_OBJECT_0,
                WAIT_TIMEOUT,
            },
            System::Threading::{GetExitCodeProcess, WaitForSingleObject},
            UI::{
                Shell::{
                    SE_ERR_ACCESSDENIED, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
                    ShellExecuteExW,
                },
                WindowsAndMessaging::SW_SHOWNORMAL,
            },
        };

        struct ProcessGuard(HANDLE);
        impl Drop for ProcessGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }

        fn wide_null(value: &str) -> Vec<u16> {
            value.encode_utf16().chain(std::iter::once(0)).collect()
        }

        validate_service_installer_exe(&request.exe)?;
        if !request.exe.is_file() {
            return Err(ElevationError::InvalidTarget(
                "service installer executable was not found beside the application",
            ));
        }
        let exe_str = request.exe.to_str().ok_or(ElevationError::InvalidTarget(
            "service installer path must be UTF-8",
        ))?;
        if exe_str.contains('\0') || exe_str.contains('"') {
            return Err(ElevationError::InvalidTarget(
                "service installer path contains NUL or quote",
            ));
        }
        let params = quote_windows_args(request.args.iter().map(String::as_str))?;
        let file_w = wide_null(exe_str);
        let params_w = wide_null(&params);
        let verb_w = wide_null("runas");

        let mut info: SHELLEXECUTEINFOW = unsafe { mem::zeroed() };
        info.cbSize = mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb_w.as_ptr();
        info.lpFile = file_w.as_ptr();
        info.lpParameters = if params.is_empty() {
            ptr::null()
        } else {
            params_w.as_ptr()
        };
        info.nShow = SW_SHOWNORMAL;

        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let os_error = unsafe { GetLastError() };
            let hinst = info.hInstApp as isize;
            if os_error == ERROR_CANCELLED || hinst == SE_ERR_ACCESSDENIED as isize {
                return Err(ElevationError::UserCancelled);
            }
            return Err(ElevationError::Failed {
                shell_error: if (0..=32).contains(&hinst) {
                    hinst as u32
                } else {
                    0
                },
                os_error,
            });
        }
        if info.hProcess.is_null() {
            return Err(ElevationError::Failed {
                shell_error: 0,
                os_error: 0,
            });
        }
        let process = ProcessGuard(info.hProcess);
        let started = Instant::now();
        let max_wait = Duration::from_secs(30 * 60);
        loop {
            let rc = unsafe { WaitForSingleObject(process.0, 1000) };
            if rc == WAIT_OBJECT_0 {
                let mut exit_code = 0u32;
                if unsafe { GetExitCodeProcess(process.0, &mut exit_code) } != 0 {
                    return Ok(exit_code);
                }
                return Err(ElevationError::Failed {
                    shell_error: 0,
                    os_error: unsafe { GetLastError() },
                });
            }
            if rc != WAIT_TIMEOUT {
                return Err(ElevationError::Failed {
                    shell_error: 0,
                    os_error: unsafe { GetLastError() },
                });
            }
            if started.elapsed() >= max_wait {
                return Err(ElevationError::Failed {
                    shell_error: 0,
                    os_error: ERROR_TIMEOUT,
                });
            }
        }
    }

    #[cfg(not(windows))]
    fn run(&self, _request: &ServiceElevationRequest) -> Result<u32, ElevationError> {
        Err(ElevationError::InvalidTarget(
            "service elevation is only supported on Windows",
        ))
    }
}

#[cfg(test)]
pub(crate) struct ScriptedElevationLauncher {
    queue: std::sync::Mutex<VecDeque<Result<u32, ElevationError>>>,
    last: Result<u32, ElevationError>,
    calls: std::sync::Mutex<Vec<ServiceElevationRequest>>,
}

#[cfg(test)]
impl ScriptedElevationLauncher {
    pub(crate) fn from_script(script: &str) -> Result<Self, String> {
        let mut outcomes = VecDeque::new();
        for raw in script.split(',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            let outcome = match token {
                "cancel" | "uac-cancel" => Err(ElevationError::UserCancelled),
                "fail" | "launch-fail" => Err(ElevationError::Failed {
                    shell_error: 2,
                    os_error: 2,
                }),
                "invalid-target" => Err(ElevationError::InvalidTarget(
                    "simulated invalid installer target",
                )),
                "ok" => Ok(0),
                other if other.starts_with("exit:") || other.starts_with("code:") => {
                    let code_text = other.split_once(':').map(|(_, v)| v).unwrap_or("");
                    let code = code_text
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| format!("invalid scripted installer exit code: {other}"))?;
                    Ok(code)
                }
                other => return Err(format!("unknown elevation script token: {other}")),
            };
            outcomes.push_back(outcome);
        }
        let last = outcomes
            .back()
            .cloned()
            .unwrap_or(Err(ElevationError::UserCancelled));
        Ok(Self {
            queue: std::sync::Mutex::new(outcomes),
            last,
            calls: std::sync::Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn calls(&self) -> Vec<ServiceElevationRequest> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn take_outcome(&self) -> Result<u32, ElevationError> {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.pop_front().unwrap_or_else(|| self.last.clone())
    }
}

#[cfg(test)]
impl ElevationLauncher for ScriptedElevationLauncher {
    fn run(&self, request: &ServiceElevationRequest) -> Result<u32, ElevationError> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(request.clone());
        self.take_outcome()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BannerTone {
    Info,
    Success,
    Warning,
    Danger,
}

impl BannerTone {
    pub(crate) fn colors(self) -> (u32, u32) {
        match self {
            Self::Info => (theme::colors().hover, theme::colors().muted_text),
            Self::Success => (theme::colors().accent_soft, theme::colors().accent_text),
            Self::Warning => (theme::colors().warning_soft, theme::colors().warning),
            Self::Danger => (theme::colors().danger_soft, theme::colors().danger),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceMaintenanceSnapshot {
    pub(crate) installed: bool,
    pub(crate) install_requirement: ServiceInstallRequirement,
    pub(crate) core_version: Option<String>,
    pub(crate) service_exe_sha256: Option<String>,
    pub(crate) core_exe_sha256: Option<String>,
}

impl ServiceMaintenanceSnapshot {
    pub(crate) fn capture(service: &ServiceSnapshot, core_version: Option<String>) -> Self {
        Self {
            installed: service.installed,
            install_requirement: service.install_requirement,
            core_version,
            service_exe_sha256: None,
            core_exe_sha256: None,
        }
    }

    pub(crate) fn with_hashes(mut self, hashes: &BinaryHashes) -> Self {
        self.service_exe_sha256 = hashes.service_exe.clone();
        self.core_exe_sha256 = hashes.core_exe.clone();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MaintenanceContext {
    pub(crate) before: ServiceMaintenanceSnapshot,
    pub(crate) after_hashes: BinaryHashes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ElevationUiState {
    Idle,
    Running(ElevatedServiceAction),
    UacCancelled {
        action: ElevatedServiceAction,
    },
    LaunchFailed {
        action: ElevatedServiceAction,
        detail: String,
    },
    InstallerFailed {
        action: ElevatedServiceAction,
        exit_code: u32,
    },
    UnconfirmedOutcome {
        action: ElevatedServiceAction,
        detail: String,
    },
    LaunchedPendingConfirmation {
        action: ElevatedServiceAction,
        exit_code: u32,
        context: MaintenanceContext,
    },
    ConfirmedInstalled {
        action: ElevatedServiceAction,
    },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PostExitRefreshScheduler {
    queued: bool,
}

impl PostExitRefreshScheduler {
    pub(crate) fn installer_finished(&mut self, result: &Result<u32, ElevationError>) -> bool {
        if matches!(result, Ok(0)) {
            self.queued = true;
            true
        } else {
            self.queued = false;
            false
        }
    }

    pub(crate) fn refresh_started(&mut self, query_seq: u64, launch_floor: u64) {
        if query_seq > launch_floor {
            self.queued = false;
        }
    }

    pub(crate) fn after_refresh_completed(&mut self, elevation_needs_refresh: bool) -> bool {
        if !elevation_needs_refresh {
            self.queued = false;
            return false;
        }
        self.queued
    }

    pub(crate) fn cancel(&mut self) {
        self.queued = false;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MaintenanceCheck {
    Confirmed,
    Pending,
    Failed,
    Unconfirmed(String),
}

pub(crate) fn evaluate_maintenance_check(
    action: ElevatedServiceAction,
    exit_code: u32,
    before: &ServiceMaintenanceSnapshot,
    service: Option<&ServiceSnapshot>,
    core_version: Option<&str>,
    after_hashes: &BinaryHashes,
) -> MaintenanceCheck {
    if exit_code != 0 {
        return MaintenanceCheck::Failed;
    }
    let Some(svc) = service else {
        return MaintenanceCheck::Pending;
    };
    if !svc.installed || svc.install_requirement != ServiceInstallRequirement::NotRequired {
        return MaintenanceCheck::Pending;
    }
    if action == ElevatedServiceAction::Upgrade {
        let version_changed = match (before.core_version.as_deref(), core_version) {
            (Some(b), Some(a)) => b != a,
            _ => false,
        };
        let service_bin_changed = match (
            before.service_exe_sha256.as_deref(),
            after_hashes.service_exe.as_deref(),
        ) {
            (Some(b), Some(a)) => b != a,
            _ => false,
        };
        let core_bin_changed = match (
            before.core_exe_sha256.as_deref(),
            after_hashes.core_exe.as_deref(),
        ) {
            (Some(b), Some(a)) => b != a,
            _ => false,
        };
        if !(version_changed || service_bin_changed || core_bin_changed) {
            return MaintenanceCheck::Unconfirmed(format!(
                "安装器退出码为 0 且服务当前已安装并就绪，但前后内核版本（{} → {}）与受保护二进制哈希均未确认变化。不会把未核实的升级误报为成功，请刷新服务状态复核。",
                before.core_version.as_deref().unwrap_or("未知"),
                core_version.unwrap_or("未知"),
            ));
        }
    }
    MaintenanceCheck::Confirmed
}

impl ElevationUiState {
    pub(crate) fn from_elevation_result(
        action: ElevatedServiceAction,
        result: &Result<u32, ElevationError>,
        context: &MaintenanceContext,
    ) -> Self {
        match result {
            Ok(exit_code) if *exit_code == 0 => Self::LaunchedPendingConfirmation {
                action,
                exit_code: *exit_code,
                context: context.clone(),
            },
            Ok(exit_code) => Self::InstallerFailed {
                action,
                exit_code: *exit_code,
            },
            Err(err) if is_elevation_user_cancel(err) => Self::UacCancelled { action },
            Err(err) => Self::LaunchFailed {
                action,
                detail: elevation_error_detail(err),
            },
        }
    }

    pub(crate) fn needs_post_launch_refresh(&self) -> bool {
        matches!(self, Self::LaunchedPendingConfirmation { .. })
    }

    pub(crate) fn banner(
        &self,
        host_switch_unresolved: bool,
    ) -> Option<ElevationBannerPresentation> {
        let action = match self {
            Self::Idle => return None,
            Self::Running(action) => *action,
            Self::UacCancelled { action }
            | Self::LaunchFailed { action, .. }
            | Self::InstallerFailed { action, .. }
            | Self::UnconfirmedOutcome { action, .. }
            | Self::LaunchedPendingConfirmation { action, .. }
            | Self::ConfirmedInstalled { action } => *action,
        };
        let label = action.label();
        let (tone, title, detail, can_retry_elevation, can_refresh_service) = match self {
            Self::Idle => return None,
            Self::Running(_) => (
                BannerTone::Info,
                format!("正在请求管理员权限以{label}…"),
                "Windows 正在显示 UAC 授权提示。请在系统对话框中选择「是」或「否」；本界面不会代替你确认授权。".to_owned(),
                false,
                false,
            ),
            Self::UacCancelled { .. } => (
                BannerTone::Warning,
                format!("已取消 UAC 授权：{label}未执行"),
                "你在 Windows UAC 提示中选择了取消（或关闭了提示）。服务文件、注册表服务和当前 TUN 运行状态均未被本次操作改变。".to_owned(),
                true,
                false,
            ),
            Self::LaunchFailed { detail, .. } => (
                BannerTone::Danger,
                format!("{label}启动失败（未进入安装）"),
                detail.clone(),
                true,
                false,
            ),
            Self::InstallerFailed { exit_code, .. } => (
                BannerTone::Danger,
                format!("{label}安装器退出码 {exit_code}（未成功完成）"),
                format!("提权安装器进程已运行完毕，但返回非 0 退出码 {exit_code}。即使当前服务仍显示已安装，界面也不会把这次{label}判定为成功。可查看日志后重试或刷新服务状态。"),
                true,
                true,
            ),
            Self::UnconfirmedOutcome { detail, .. } => (
                BannerTone::Warning,
                format!("{label}结果尚未核实"),
                detail.clone(),
                true,
                true,
            ),
            Self::LaunchedPendingConfirmation { exit_code, .. } => (
                BannerTone::Info,
                format!("{label}安装器已退出（退出码 {exit_code}），等待完成确认"),
                "安装器进程已结束且退出码为 0，正在以其退出后的服务状态查询及前后版本/二进制哈希核对结果。核对通过前不会显示成功。".to_owned(),
                false,
                true,
            ),
            Self::ConfirmedInstalled { .. } => (
                BannerTone::Success,
                format!("服务状态已确认：{label}后核对完成"),
                "提权安装器退出码为 0，且其退出后的服务状态查询已确认安装要求满足（升级操作另已核对到版本或二进制变化）。现在可以正常开关 TUN，日常切换不会弹出 UAC。".to_owned(),
                false,
                true,
            ),
        };
        let mut next_step = if can_retry_elevation
            && matches!(self, Self::UacCancelled { .. })
            && !host_switch_unresolved
        {
            "你可以点击「重试」再次尝试，或点击「返回普通模式」继续使用普通本地模式。再次尝试时会重新弹出一次 UAC 授权提示，由你决定是否允许。".to_owned()
        } else if matches!(self, Self::InstallerFailed { .. }) {
            "排查建议：确认安装器未被安全软件拦截、目标二进制未被占用后点击「重试」；也可以先点击「刷新服务状态」查看当前服务实际状态。".to_owned()
        } else if matches!(self, Self::UnconfirmedOutcome { .. }) {
            "请确认目标安装包包含新版本组件；可点击「刷新服务状态」重新拉取最新版本与服务状态，或重试升级。".to_owned()
        } else if tone == BannerTone::Danger {
            format!(
                "排查建议：确认应用目录下存在 {}，磁盘与权限未被限制后点击重试；也可以关闭提示后右键完整安装包以管理员身份运行。重试会重新请求一次 UAC 授权。",
                DEFAULT_SERVICE_INSTALLER_EXE
            )
        } else if tone == BannerTone::Success {
            "服务状态与安装结果来自安装器退出后的实时核对；如需再次同步可点击「刷新服务状态」。"
                .to_owned()
        } else if matches!(self, Self::UacCancelled { .. }) {
            "你可以点击「重试」再次尝试 UAC 授权。".to_owned()
        } else {
            action.next_steps()
        };
        if host_switch_unresolved {
            next_step.push_str(
                " 注意：当前存在未完成的宿主切换（host_switch），请直接点击「重试切换 / 对账」完成或回滚切换；对账完成前不能直接返回/切换 TUN 或开启系统代理。",
            );
        }
        let announcement = format!("{title}。{detail} {next_step}");
        Some(ElevationBannerPresentation {
            action,
            tone,
            title,
            detail,
            next_step,
            can_retry_elevation,
            can_refresh_service,
            can_return_ordinary: !host_switch_unresolved
                && !matches!(self, Self::Idle | Self::ConfirmedInstalled { .. }),
            show_reconcile: host_switch_unresolved,
            dismissible: !matches!(self, Self::Running(_) | Self::Idle),
            announcement,
        })
    }
}

pub(crate) fn apply_launcher_result_at_query_seq(
    action: ElevatedServiceAction,
    result: &Result<u32, ElevationError>,
    context: &MaintenanceContext,
    current_query_seq: u64,
    previous_floor_seq: u64,
) -> (ElevationUiState, u64) {
    let next_state = ElevationUiState::from_elevation_result(action, result, context);
    let next_floor = if next_state.needs_post_launch_refresh() {
        current_query_seq
    } else {
        previous_floor_seq
    };
    (next_state, next_floor)
}

pub(crate) fn confirm_elevation_after_status_refresh(
    state: &ElevationUiState,
    query_seq: u64,
    launch_floor_seq: u64,
    service: Option<&ServiceSnapshot>,
    core_version: Option<&str>,
) -> ElevationUiState {
    if query_seq <= launch_floor_seq || !state.needs_post_launch_refresh() {
        return state.clone();
    }
    let ElevationUiState::LaunchedPendingConfirmation {
        action,
        exit_code,
        context,
    } = state
    else {
        return state.clone();
    };
    match evaluate_maintenance_check(
        *action,
        *exit_code,
        &context.before,
        service,
        core_version,
        &context.after_hashes,
    ) {
        MaintenanceCheck::Confirmed => ElevationUiState::ConfirmedInstalled { action: *action },
        MaintenanceCheck::Pending => state.clone(),
        MaintenanceCheck::Failed => ElevationUiState::InstallerFailed {
            action: *action,
            exit_code: *exit_code,
        },
        MaintenanceCheck::Unconfirmed(detail) => ElevationUiState::UnconfirmedOutcome {
            action: *action,
            detail,
        },
    }
}

pub(crate) fn can_direct_set_tun_enabled(snapshot: &AppSnapshot) -> Result<(), &'static str> {
    if snapshot.host_switch.is_some() || snapshot.tun.switching {
        Err(
            "存在未完成的宿主切换（host_switch）：请先点击「重试切换 / 对账」完成或回滚切换后再切换 TUN",
        )
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DisconnectIncidentTracker {
    pub(crate) active: bool,
    pub(crate) dismissed: bool,
    pub(crate) incident_seq: u64,
}

impl DisconnectIncidentTracker {
    pub(crate) fn observe(&mut self, snapshot: &AppSnapshot) {
        let incident = snapshot.active_host == HostKind::Service
            && (!snapshot.service.connected || snapshot.service.reconnecting);
        if incident {
            if !self.active {
                self.active = true;
                self.dismissed = false;
                self.incident_seq = self.incident_seq.wrapping_add(1);
            }
        } else {
            self.active = false;
            self.dismissed = false;
        }
    }

    pub(crate) fn dismiss(&mut self) {
        if self.active {
            self.dismissed = true;
        }
    }
}

fn elevation_error_detail(err: &ElevationError) -> String {
    match err {
        ElevationError::InvalidTarget(reason) => {
            format!(
                "提权目标校验未通过：{reason}。请检查服务安装器路径是否为有效的绝对 .exe 路径。"
            )
        }
        ElevationError::InvalidArgument(reason) => {
            format!("提权参数校验未通过：{reason}。未执行任何安装操作。")
        }
        ElevationError::UserCancelled => "用户取消了 UAC 授权提示。".to_owned(),
        ElevationError::Failed {
            shell_error,
            os_error,
        } => {
            if *shell_error == 0 && *os_error == windows_sys::Win32::Foundation::ERROR_TIMEOUT {
                "等待提权安装器进程退出超时，未能确认安装结果。".to_owned()
            } else {
                format!(
                    "调用 ShellExecuteExW runas 失败：{}（SE_ERR={shell_error}，OS 错误码 {os_error}）。提权安装器未能启动或未能取得退出码。",
                    shell_error_description(*shell_error)
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElevationBannerPresentation {
    pub(crate) action: ElevatedServiceAction,
    pub(crate) tone: BannerTone,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) next_step: String,
    pub(crate) can_retry_elevation: bool,
    pub(crate) can_refresh_service: bool,
    pub(crate) can_return_ordinary: bool,
    pub(crate) show_reconcile: bool,
    pub(crate) dismissible: bool,
    pub(crate) announcement: String,
}

pub(crate) fn host_kind_label(kind: HostKind) -> &'static str {
    match kind {
        HostKind::Local => "普通本地",
        HostKind::Service => "TUN 特权服务",
    }
}

pub(crate) fn host_switch_phase_text(phase: HostSwitchPhase) -> &'static str {
    match phase {
        HostSwitchPhase::Prepared => "已记录切换计划并生成候选配置",
        HostSwitchPhase::OldStopped => "已安全关闭系统代理并停止原宿主内核",
        HostSwitchPhase::TargetStarted => "目标宿主内核已启动，正在提交并校验配置",
        HostSwitchPhase::Committed => "目标配置已提交，正在切换控制通道",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostSwitchProgressPresentation {
    pub(crate) title: String,
    pub(crate) direction: String,
    pub(crate) phase_text: String,
    pub(crate) step_label: String,
    pub(crate) badge_text: String,
    pub(crate) fraction_num: u32,
    pub(crate) fraction_den: u32,
    pub(crate) prev_sysproxy_text: String,
    pub(crate) announcement: String,
}

pub(crate) fn host_switch_progress_presentation(
    record: &HostSwitchRecord,
) -> HostSwitchProgressPresentation {
    let direction = format!(
        "{} → {}",
        host_kind_label(record.from_host),
        host_kind_label(record.to_host)
    );
    let phase_text = host_switch_phase_text(record.phase);
    let step = u32::from(record.phase.order()) + 1;
    let step_label = format!("步骤 {step}/4 · {}", record.phase.as_str());
    let prev_sysproxy_text = if record.prev_system_proxy_enabled {
        "切换前系统代理为开启状态；进入 TUN 服务宿主前会安全关闭，回退普通模式时按恢复规则处理。"
            .to_owned()
    } else {
        "切换前系统代理为关闭状态；切换期间系统代理始终保持关闭。".to_owned()
    };
    let title = if record.to_host == HostKind::Service {
        "正在开启 TUN（普通模式 → 特权服务）"
    } else {
        "正在关闭 TUN（特权服务 → 普通模式）"
    };
    let announcement = format!(
        "{title}。{direction}。当前{step_label}：{phase_text}。在目标宿主提交前不会显示 TUN 已启用。"
    );
    HostSwitchProgressPresentation {
        title: title.to_owned(),
        direction,
        phase_text: phase_text.to_owned(),
        step_label,
        badge_text: format!("切换中 {step}/4"),
        fraction_num: step,
        fraction_den: 4,
        prev_sysproxy_text,
        announcement,
    }
}

pub(crate) fn sysproxy_blocked_by_tun(snapshot: &AppSnapshot) -> bool {
    snapshot.tun.active
        || snapshot.tun.enabled
        || snapshot.active_host == HostKind::Service
        || snapshot.service.tun_active
        || snapshot.service.desired_running
        || snapshot.host_switch.is_some()
        || snapshot.tun.switching
        || matches!(
            snapshot.service.state,
            CoreLifecycleState::Running | CoreLifecycleState::Starting
        )
}

pub(crate) fn sysproxy_switch_disabled(snapshot: &AppSnapshot, sysproxy_local_busy: bool) -> bool {
    sysproxy_local_busy
        || snapshot.system_proxy.ownership
            == gpui_proxy_app_service::SystemProxyOwnership::WriteInProgress
        || snapshot.phase != gpui_proxy_app_service::ActorPhase::Ready
        || (sysproxy_blocked_by_tun(snapshot) && !snapshot.system_proxy.enabled)
}

pub(crate) fn system_proxy_mutex_hint(snapshot: &AppSnapshot) -> Option<String> {
    if snapshot.host_switch.is_some() || snapshot.tun.switching {
        return Some(
            "宿主切换进行中：正在安全协调系统代理与 TUN，完成后才能切换系统代理。".to_owned(),
        );
    }
    if sysproxy_blocked_by_tun(snapshot) {
        return Some(
            "TUN 与系统代理互斥：TUN 通过虚拟网卡接管流量，启用期间系统代理保持关闭；特权服务不会写入用户 HKCU 代理设置。如需系统代理，请先关闭 TUN 返回普通模式。"
                .to_owned(),
        );
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunStatusPresentation {
    pub(crate) badge_text: String,
    pub(crate) tone: BannerTone,
    pub(crate) headline: String,
    pub(crate) detail: String,
    pub(crate) switch_checked: bool,
    pub(crate) switch_disabled: bool,
    pub(crate) accessibility_label: String,
}

pub(crate) fn tun_switch_checked(snapshot: &AppSnapshot) -> bool {
    snapshot.tun.active
        && snapshot
            .host_switch
            .as_ref()
            .is_none_or(|record| record.phase == HostSwitchPhase::Committed)
}

pub(crate) fn tun_switch_disabled(snapshot: &AppSnapshot, tun_local_busy: bool) -> bool {
    tun_local_busy
        || snapshot.tun.switching
        || snapshot.host_switch.is_some()
        || snapshot.phase != gpui_proxy_app_service::ActorPhase::Ready
}

pub(crate) fn tun_status_presentation(
    snapshot: &AppSnapshot,
    tun_local_busy: bool,
) -> TunStatusPresentation {
    let switch_checked = tun_switch_checked(snapshot);
    let switch_disabled = tun_switch_disabled(snapshot, tun_local_busy);
    if let Some(record) = &snapshot.host_switch {
        let progress = host_switch_progress_presentation(record);
        if host_switch_stalled(snapshot) {
            return TunStatusPresentation {
                badge_text: "切换待对账".to_owned(),
                tone: BannerTone::Warning,
                headline: "TUN 宿主切换未完成，等待重试或对账".to_owned(),
                detail: format!(
                    "{} · 上次尝试已报错，后台 host_switch 记录仍保留保护，请使用持久提示中的「重试切换 / 对账」",
                    progress.step_label
                ),
                switch_checked: false,
                switch_disabled: true,
                accessibility_label: format!(
                    "TUN 模式开关已锁定：宿主切换未完成待对账，当前停留在阶段 {}",
                    record.phase.as_str()
                ),
            };
        }
        return TunStatusPresentation {
            badge_text: progress.badge_text,
            tone: BannerTone::Info,
            headline: progress.title,
            detail: format!("{} · {}", progress.step_label, progress.phase_text),
            switch_checked,
            switch_disabled: true,
            accessibility_label: format!("TUN 模式开关，正在切换宿主：{}", progress.announcement),
        };
    }
    if snapshot.tun.active && snapshot.active_host == HostKind::Service {
        return TunStatusPresentation {
            badge_text: "TUN 已提交运行".to_owned(),
            tone: BannerTone::Success,
            headline: "TUN 模式已启用并已提交".to_owned(),
            detail: format!(
                "由特权服务内核接管流量（栈 {}），系统代理已关闭并互斥保护。关闭 TUN 将切换回普通本地内核，全程无需 UAC。",
                snapshot.tun.stack
            ),
            switch_checked,
            switch_disabled,
            accessibility_label: format!(
                "TUN 模式开关，当前已开启并提交，栈 {}，与系统代理互斥，关闭后返回普通本地模式",
                snapshot.tun.stack
            ),
        };
    }
    if snapshot.active_host == HostKind::Service {
        return TunStatusPresentation {
            badge_text: "服务宿主待确认".to_owned(),
            tone: BannerTone::Warning,
            headline: "当前挂在服务宿主，但 TUN 尚未确认活跃".to_owned(),
            detail: if snapshot.service.connected {
                "服务已连接，但 TUN 状态未满足提交确认条件（可能正在启动或状态同步中）。TUN 不会被提前标记为已开启。"
                    .to_owned()
            } else {
                "服务连接尚未恢复，TUN 实际状态未知。可重连服务，或安全返回普通模式。".to_owned()
            },
            switch_checked,
            switch_disabled,
            accessibility_label: "TUN 模式开关，当前服务宿主 TUN 状态待确认".to_owned(),
        };
    }
    TunStatusPresentation {
        badge_text: "普通本地模式".to_owned(),
        tone: BannerTone::Info,
        headline: "TUN 未启用，当前为普通本地内核".to_owned(),
        detail: if snapshot.service.installed {
            "特权服务已安装。开启 TUN 将关闭系统代理并切换到服务宿主，日常开关不会触发 UAC。"
                .to_owned()
        } else {
            "首次开启 TUN 需要先通过一次提权安装器安装特权服务（UAC）；安装后日常开关 TUN 不再触发 UAC。"
                .to_owned()
        },
        switch_checked,
        switch_disabled,
        accessibility_label: if snapshot.service.installed {
            "TUN 模式开关，当前已关闭。开启后将关闭系统代理并切换到特权服务".to_owned()
        } else {
            "TUN 模式开关，当前已关闭。首次开启需要先通过 UAC 安装特权服务".to_owned()
        },
    }
}

pub(crate) fn tun_stack_label(stack: &str) -> &'static str {
    match stack {
        "system" => "system",
        "gvisor" => "gvisor",
        _ => "mixed",
    }
}

pub(crate) fn tun_stack_description(stack: &str) -> &'static str {
    match stack {
        "system" => "使用操作系统协议栈处理 TUN 流量（内核态 TCP/IP，部分环境兼容性更好）",
        "gvisor" => "使用 gvisor 用户态协议栈（隔离性好、无需系统协议栈参与）",
        _ => "自动组合 system 与 gvisor 处理混合流量（默认推荐）",
    }
}

pub(crate) fn service_state_label(state: CoreLifecycleState) -> &'static str {
    match state {
        CoreLifecycleState::Stopped => "已停止",
        CoreLifecycleState::Starting => "启动中",
        CoreLifecycleState::Running => "运行中",
        CoreLifecycleState::Restarting { .. } => "重启中",
        CoreLifecycleState::Stopping => "停止中",
        CoreLifecycleState::Crashed => "异常退出",
    }
}

pub(crate) fn service_connection_label(connection: ServiceConnectionState) -> &'static str {
    match connection {
        ServiceConnectionState::Disconnected => "未连接",
        ServiceConnectionState::Connecting => "连接中",
        ServiceConnectionState::Connected => "已连接",
        ServiceConnectionState::Reconnecting => "重连中",
    }
}

pub(crate) fn service_status_summary(snapshot: &AppSnapshot) -> String {
    let service = &snapshot.service;
    if !service.installed || service.install_required {
        return format!(
            "未安装（要求：{}）。首次启用 TUN 需通过 UAC 运行一次提权安装器。",
            service_install_requirement_label(service.install_requirement)
        );
    }
    let mut parts = vec![
        format!(
            "服务已安装 · IPC {}",
            service_connection_label(service.connection)
        ),
        format!("服务内核：{}", service_state_label(service.state)),
    ];
    if service.desired_running {
        parts.push("持久期望：运行".to_owned());
    }
    if let Some(pid) = service.pid {
        parts.push(format!("PID {pid}"));
    }
    let committed_tun = snapshot.tun.active
        && snapshot.active_host == HostKind::Service
        && snapshot.host_switch.is_none();
    if committed_tun && service.tun_active && service.connected {
        parts.push("服务 TUN 已提交并确认运行".to_owned());
    } else if service.tun_active && service.connected {
        parts.push("目标内核进程已启动，等待提交确认（TUN 尚未生效）".to_owned());
    } else if service.state == CoreLifecycleState::Running && !committed_tun {
        parts.push("服务进程运行中，TUN 提交状态待确认".to_owned());
    }
    if service.reconnecting {
        parts.push("正在自动重连".to_owned());
    }
    if let Some(op) = service.last_operation_status.as_deref() {
        parts.push(format!("最近操作：{op}"));
    }
    parts.join(" · ")
}

pub(crate) fn service_install_requirement_label(
    requirement: ServiceInstallRequirement,
) -> &'static str {
    match requirement {
        ServiceInstallRequirement::NotRequired => "已满足",
        ServiceInstallRequirement::NotInstalled => "未安装",
        ServiceInstallRequirement::FilesIncomplete => "文件不完整，需要修复",
    }
}

fn recoverable_kind_title(kind: AppErrorKind) -> &'static str {
    match kind {
        AppErrorKind::ServiceNotInstalled => "需要先安装特权服务",
        AppErrorKind::ServiceUnavailable => "特权服务连接不可用",
        AppErrorKind::ServiceReconnectFailed => "特权服务重连失败",
        AppErrorKind::HostSwitchFailed => "TUN 宿主切换失败（已尝试回退）",
        AppErrorKind::HostSwitchInProgress => "宿主切换尚未完成对账",
        AppErrorKind::TunSystemProxyConflict => "TUN 与系统代理互斥冲突",
        AppErrorKind::CoreConfigRejected => "TUN 候选配置被内核或服务拒绝",
        AppErrorKind::SettingsInvalid => "TUN 或网络设置未通过校验",
        _ => "TUN / 服务可恢复错误",
    }
}

pub(crate) fn error_kind_code(kind: AppErrorKind) -> &'static str {
    match kind {
        AppErrorKind::StartupFailed => "StartupFailed",
        AppErrorKind::ShuttingDown => "ShuttingDown",
        AppErrorKind::QueueFull => "QueueFull",
        AppErrorKind::ActorClosed => "ActorClosed",
        AppErrorKind::CoreNotFound => "CoreNotFound",
        AppErrorKind::CoreNotRunning => "CoreNotRunning",
        AppErrorKind::CoreAlreadyRunning => "CoreAlreadyRunning",
        AppErrorKind::CoreCrashed => "CoreCrashed",
        AppErrorKind::CoreLifecycle => "CoreLifecycle",
        AppErrorKind::CoreConfigRejected => "CoreConfigRejected",
        AppErrorKind::SelectionFailed => "SelectionFailed",
        AppErrorKind::DelayTestFailed => "DelayTestFailed",
        AppErrorKind::ProfileDownload => "ProfileDownload",
        AppErrorKind::ProfileParse => "ProfileParse",
        AppErrorKind::ProfileNotFound => "ProfileNotFound",
        AppErrorKind::StorageFailed => "StorageFailed",
        AppErrorKind::SettingsInvalid => "SettingsInvalid",
        AppErrorKind::SystemProxyExternalModified => "SystemProxyExternalModified",
        AppErrorKind::SystemProxyRecoveryRequired => "SystemProxyRecoveryRequired",
        AppErrorKind::SystemProxyFailed => "SystemProxyFailed",
        AppErrorKind::CoreQueryFailed => "CoreQueryFailed",
        AppErrorKind::ConnectionCloseFailed => "ConnectionCloseFailed",
        AppErrorKind::StreamFailed => "StreamFailed",
        AppErrorKind::DeepLinkInvalid => "DeepLinkInvalid",
        AppErrorKind::DeepLinkConfirmationMismatch => "DeepLinkConfirmationMismatch",
        AppErrorKind::AutoLaunchFailed => "AutoLaunchFailed",
        AppErrorKind::DeepLinkRegistrationFailed => "DeepLinkRegistrationFailed",
        AppErrorKind::HostSwitchFailed => "HostSwitchFailed",
        AppErrorKind::HostSwitchInProgress => "HostSwitchInProgress",
        AppErrorKind::TunSystemProxyConflict => "TunSystemProxyConflict",
        AppErrorKind::ServiceUnavailable => "ServiceUnavailable",
        AppErrorKind::ServiceNotInstalled => "ServiceNotInstalled",
        AppErrorKind::ServiceReconnectFailed => "ServiceReconnectFailed",
    }
}

pub(crate) fn tun_safety_summary(snapshot: &AppSnapshot) -> String {
    let host = host_kind_label(snapshot.active_host);
    let tun = if snapshot.tun.active && snapshot.active_host == HostKind::Service {
        "TUN 已确认活跃".to_owned()
    } else if snapshot.tun.active {
        "TUN 标记活跃但宿主非服务（异常组合，未视为已提交）".to_owned()
    } else {
        "TUN 未确认激活".to_owned()
    };
    let proxy = if snapshot.system_proxy.enabled {
        "系统代理当前为开启".to_owned()
    } else {
        "系统代理当前为关闭".to_owned()
    };
    let switch = if snapshot.host_switch.is_some() {
        "；仍有未完成 host_switch 记录，修复前普通内核/系统代理变更受后台保护"
    } else {
        ""
    };
    format!("当前宿主：{host}；{tun}；{proxy}{switch}。")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunIssuePresentation {
    pub(crate) tone: BannerTone,
    pub(crate) title: String,
    pub(crate) kind_code: String,
    pub(crate) message: String,
    pub(crate) safety_text: String,
    pub(crate) announcement: String,
    pub(crate) retry_switch: bool,
    pub(crate) reconnect_service: bool,
    pub(crate) refresh_service: bool,
    pub(crate) return_ordinary: bool,
    pub(crate) open_install_guide: bool,
    pub(crate) has_recoverable: bool,
    pub(crate) has_local_error: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct IssueBusyState {
    pub(crate) retry_switch: bool,
    pub(crate) reconnect_service: bool,
    pub(crate) refresh_service: bool,
}

pub(crate) fn issue_busy_state(local_busy: &std::collections::BTreeSet<String>) -> IssueBusyState {
    IssueBusyState {
        retry_switch: local_busy.contains(TUN_BUSY_KEY),
        reconnect_service: local_busy.contains(SERVICE_RECONNECT_BUSY_KEY),
        refresh_service: local_busy.contains(SERVICE_REFRESH_BUSY_KEY),
    }
}

pub(crate) fn host_switch_stalled(snapshot: &AppSnapshot) -> bool {
    snapshot.host_switch.is_some() && snapshot.recoverable_error.is_some()
}

pub(crate) fn tun_issue_presentation(
    snapshot: &AppSnapshot,
    local_error: Option<&str>,
    busy: IssueBusyState,
    disconnect_dismissed: bool,
) -> Option<TunIssuePresentation> {
    let recoverable: Option<&RecoverableErrorSnapshot> = snapshot
        .recoverable_error
        .as_ref()
        .or(snapshot.service.recoverable_error.as_ref());
    let disconnected_on_service = snapshot.active_host == HostKind::Service
        && (!snapshot.service.connected || snapshot.service.reconnecting);
    let show_disconnect_banner = disconnected_on_service && !disconnect_dismissed;
    if recoverable.is_none() && !show_disconnect_banner && local_error.is_none() {
        return None;
    }

    let (title, kind_code, message, has_recoverable, recoverable_kind, target_host, is_recoverable) =
        if let Some(rec) = recoverable {
            (
                recoverable_kind_title(rec.kind).to_owned(),
                error_kind_code(rec.kind).to_owned(),
                rec.message.clone(),
                true,
                Some(rec.kind),
                rec.target_host,
                rec.recoverable,
            )
        } else if show_disconnect_banner && local_error.is_none() {
            (
                "服务宿主连接中断或正在重连".to_owned(),
                "ServiceConnectionInterrupted".to_owned(),
                format!(
                    "当前控制面挂在特权服务宿主，但 IPC 连接状态为「{}」。界面不会假定 TUN 已恢复，也不会在未确认的情况下开启系统代理。",
                    service_connection_label(snapshot.service.connection)
                ),
                false,
                None,
                None,
                true,
            )
        } else {
            (
                "TUN / 系统代理操作未完成".to_owned(),
                "LocalTunUiAction".to_owned(),
                local_error.unwrap_or_default().to_owned(),
                false,
                None,
                None,
                true,
            )
        };

    let has_host_switch = snapshot.host_switch.is_some();
    let safety_text = tun_safety_summary(snapshot);
    let hint = if recoverable_kind == Some(AppErrorKind::ServiceNotInstalled) {
        "解决步骤：先点击下方「打开服务安装引导」以 UAC 安装特权服务，安装完成后点击「重试切换 / 对账」或重新开启 TUN。".to_owned()
    } else if has_host_switch {
        "解决步骤：后台存在未完成 host_switch，直切 TUN 开关暂受保护。请点击「重试切换 / 对账」让后台完成或回滚切换；若服务不可达可先点「重新连接服务」再对账。「关闭提示」仅隐藏文字，不会解除后台互斥保护。".to_owned()
    } else if snapshot.active_host == HostKind::Local
        && !snapshot.tun.enabled
        && !snapshot.tun.active
    {
        "解决步骤：当前已在普通本地宿主，TUN 未启用。可点击对应按钮重试切换、重新连接或刷新服务状态；系统代理需在本页手动开启。".to_owned()
    } else {
        "解决步骤：可点击对应修复按钮重试或重连；若需立即恢复普通可用网络，请点击「安全返回普通模式」回到普通本地内核（系统代理保持关闭，可随后在普通模式下手动开启）。".to_owned()
    };
    let announcement = format!("{title}（错误代码 {kind_code}）。{message} {safety_text} {hint}");
    let service_issue = matches!(
        recoverable_kind,
        Some(
            AppErrorKind::ServiceUnavailable
                | AppErrorKind::ServiceReconnectFailed
                | AppErrorKind::HostSwitchFailed
        )
    ) || snapshot.service.reconnecting
        || snapshot.service.connection != ServiceConnectionState::Connected;

    Some(TunIssuePresentation {
        tone: if (disconnected_on_service && !has_recoverable) || has_host_switch {
            BannerTone::Warning
        } else {
            BannerTone::Danger
        },
        title,
        kind_code,
        message,
        safety_text: format!("{safety_text} {hint}"),
        announcement,
        retry_switch: !busy.retry_switch
            && (has_host_switch || is_recoverable && target_host.is_some()),
        reconnect_service: snapshot.service.installed
            && (service_issue || disconnected_on_service || has_host_switch)
            && (!busy.reconnect_service),
        refresh_service: !busy.refresh_service,
        return_ordinary: !has_host_switch
            && (snapshot.active_host == HostKind::Service
                || snapshot.tun.enabled
                || snapshot.tun.active),
        open_install_guide: recoverable_kind == Some(AppErrorKind::ServiceNotInstalled)
            || !snapshot.service.installed,
        has_recoverable,
        has_local_error: local_error.is_some(),
    })
}

pub(crate) fn retry_or_return_guidance(snapshot: &AppSnapshot) -> String {
    if snapshot.tun.active {
        "当前 TUN 已提交运行。关闭 TUN 开关将执行「TUN 服务 → 普通本地」跨宿主切换，不需要 UAC。"
            .to_owned()
    } else {
        "开启 TUN 开关会切换到特权服务宿主并安全关闭系统代理；系统代理开关在 TUN 活跃或切换期间会被禁用。"
            .to_owned()
    }
}
