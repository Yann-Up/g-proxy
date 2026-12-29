use std::path::{Path, PathBuf};

use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::tun;
use crate::tun::ElevationUiState;
use crate::tun::guide::GuideFocusTarget;
use gpui_proxy_platform::privilege::ElevationError;
use gpui_proxy_platform::privilege::ServicePaths;
use gpui_proxy_platform::privilege::is_strict_sid_string;
use gpui_proxy_platform::privilege::sha256_file;
use gpui_proxy_platform::privilege::shell_error_description;
use std::ffi::OsString;

#[cfg(any(test, debug_assertions))]
pub(crate) const SERVICE_INSTALLER_ENV: &str = "GPUI_PROXY_SERVICE_INSTALLER";

pub(crate) const DEFAULT_SERVICE_INSTALLER_EXE: &str = "gpui-proxy-service-setup.exe";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ElevatedServiceAction {
    Install,
    Repair,
    Upgrade,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceElevationRequest {
    pub(crate) action: ElevatedServiceAction,
    pub(crate) exe: PathBuf,
    pub(crate) args: Vec<String>,
}

pub(crate) fn service_installer_env_override() -> Option<OsString> {
    #[cfg(any(test, debug_assertions))]
    {
        std::env::var_os(SERVICE_INSTALLER_ENV)
    }
    #[cfg(not(any(test, debug_assertions)))]
    {
        None
    }
}

pub(crate) fn resolve_service_installer_exe(
    env_override: Option<OsString>,
    current_exe: Option<&Path>,
) -> PathBuf {
    #[cfg(any(test, debug_assertions))]
    if let Some(raw) = env_override {
        let text = raw.to_string_lossy();
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(not(any(test, debug_assertions)))]
    drop(env_override);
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElevationPreviewData {
    pub(crate) action: ElevatedServiceAction,
    pub(crate) preview_text: String,
    pub(crate) sid_resolved: bool,
}

pub(crate) fn build_elevation_preview(
    action: ElevatedServiceAction,
    env_override: Option<OsString>,
    current_exe: Option<&Path>,
) -> ElevationPreviewData {
    build_elevation_preview_from_result(
        action,
        build_service_elevation_request(action, env_override, current_exe),
    )
}

pub(crate) fn build_elevation_preview_from_result(
    action: ElevatedServiceAction,
    request: Result<ServiceElevationRequest, ElevationError>,
) -> ElevationPreviewData {
    match request {
        Ok(request) => ElevationPreviewData {
            action: request.action,
            preview_text: format!(
                "将执行（管理员权限）：\"{}\" {}",
                request.exe.display(),
                request.args.join(" ")
            ),
            sid_resolved: true,
        },
        Err(_) => ElevationPreviewData {
            action,
            preview_text:
                "当前非提权用户 SID 解析失败：确认按钮已禁用，不会弹出 UAC 或启动安装器，避免将服务管道权限授予错误的用户。"
                    .to_owned(),
            sid_resolved: false,
        },
    }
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

pub(crate) fn elevation_error_detail(err: &ElevationError) -> String {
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
            if *shell_error == 0 && *os_error == ERROR_TIMEOUT {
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

pub(crate) const ERROR_TIMEOUT: u32 = 1460;

impl ElevationLauncher for WindowsElevationLauncher {
    #[cfg(windows)]
    fn run(&self, request: &ServiceElevationRequest) -> Result<u32, ElevationError> {
        use gpui_proxy_platform::privilege::{DEFAULT_ELEVATION_TIMEOUT, elevate_runas_and_wait};

        if crate::sandbox_mode_enabled() {
            return Err(ElevationError::InvalidTarget(
                "沙箱开发模式已禁用真实 UAC 提权与服务安装",
            ));
        }
        validate_service_installer_exe(&request.exe)?;
        if !request.exe.is_file() {
            return Err(ElevationError::InvalidTarget(
                "service installer executable was not found beside the application",
            ));
        }
        elevate_runas_and_wait(
            &request.exe,
            &request.args,
            None,
            None,
            DEFAULT_ELEVATION_TIMEOUT,
        )
        .map_err(ElevationError::from)
    }

    #[cfg(not(windows))]
    fn run(&self, _request: &ServiceElevationRequest) -> Result<u32, ElevationError> {
        Err(ElevationError::InvalidTarget(
            "service elevation is only supported on Windows",
        ))
    }
}

impl AppView {
    pub(crate) fn begin_elevation_confirm(
        &mut self,
        action: ElevatedServiceAction,
        cx: &mut Context<Self>,
    ) {
        self.tun.service_guide_open = true;
        self.tun.post_exit_refresh.cancel();
        self.tun.elevation_exe_path = std::env::current_exe().ok();
        self.tun.elevation_preview = Some(tun::build_elevation_preview(
            action,
            tun::service_installer_env_override(),
            self.tun.elevation_exe_path.as_deref(),
        ));
        self.tun.elevation_confirm = Some(action);
        self.apply_status(
            format!(
                "请确认{}：下一步将请求一次 Windows UAC 管理员授权，取消 UAC 不会修改服务。",
                action.label()
            ),
            NotificationLevel::Info,
            cx,
        );
        self.focus_handle_in_window(GuideFocusTarget::ElevationConfirm, cx);
        cx.notify();
    }

    pub(crate) fn cancel_elevation_confirm(&mut self, cx: &mut Context<Self>) {
        self.tun.elevation_preview = None;
        if self.tun.elevation_confirm.take().is_some() {
            self.apply_status(
                "已取消提权确认，未弹出 UAC，服务状态未改变".to_owned(),
                NotificationLevel::Info,
                cx,
            );
        }
    }

    pub(crate) fn dismiss_elevation_banner(&mut self, cx: &mut Context<Self>) {
        if !matches!(
            self.tun.elevation_state,
            ElevationUiState::Running(_) | ElevationUiState::Idle
        ) {
            self.tun.post_exit_refresh.cancel();
            self.tun.elevation_state = ElevationUiState::Idle;
            cx.notify();
        }
    }

    pub(crate) fn confirm_elevation_action(
        &mut self,
        action: ElevatedServiceAction,
        cx: &mut Context<Self>,
    ) {
        if self.busy.ops.contains(&BusyOp::Elevation) {
            return;
        }
        if crate::sandbox_mode_enabled() {
            self.tun.elevation_confirm = None;
            self.tun.service_guide_open = false;
            self.apply_status(
                "沙箱开发模式已禁用真实 UAC 提权与服务安装；真实服务联调请使用非沙箱安装版。"
                    .to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            cx.notify();
            return;
        }
        self.tun.elevation_confirm = None;
        self.tun.elevation_preview = None;
        self.tun.service_guide_open = false;
        self.busy.ops.insert(BusyOp::Elevation);
        self.tun.elevation_state = ElevationUiState::Running(action);
        self.apply_status(
            format!(
                "正在请求 Windows UAC 管理员授权以{}（请在系统授权对话框中确认）…",
                action.label()
            ),
            NotificationLevel::Info,
            cx,
        );
        self.push_log(
            "INFO",
            format!("请求提权{}（目标安装器参数不含用户输入）", action.label()),
        );

        let request = match tun::build_service_elevation_request(
            action,
            tun::service_installer_env_override(),
            self.tun.elevation_exe_path.as_deref(),
        ) {
            Ok(req) => req,
            Err(err) => {
                self.tun.post_exit_refresh.cancel();
                self.busy.ops.remove(&BusyOp::Elevation);
                let detail = format!(
                    "无法解析当前非提权用户的 SID，已在弹出 UAC 前终止提权操作（{err}）。未启动安装器，服务状态未改变。"
                );
                self.push_log("ERROR", format!("{}未启动：{detail}", action.label()));
                self.tun.elevation_state = ElevationUiState::LaunchFailed {
                    action,
                    detail: detail.clone(),
                };
                self.apply_status(detail, NotificationLevel::Error, cx);
                cx.notify();
                return;
            }
        };
        let launcher = self.tun.elevation_launcher.clone();
        let exe_display = request.exe.display().to_string();
        let before = tun::ServiceMaintenanceSnapshot::capture(
            &self.snapshot.service,
            self.snapshot.core.version.clone(),
        );
        let before_fallback = before.clone();

        type InstallerOutcome = (
            Result<u32, gpui_proxy_platform::privilege::ElevationError>,
            tun::MaintenanceContext,
        );
        let (tx, rx) = async_channel::bounded::<InstallerOutcome>(1);
        let worker = std::thread::Builder::new()
            .name("service-installer-wait".to_owned())
            .spawn(move || {
                let before_hashes = tun::capture_service_binary_hashes();
                let result = launcher.run(&request);
                let after_hashes = if result.is_ok() {
                    tun::capture_service_binary_hashes()
                } else {
                    tun::BinaryHashes::default()
                };
                let context = tun::MaintenanceContext {
                    before: before.with_hashes(&before_hashes),
                    after_hashes,
                };
                let _ = tx.send_blocking((result, context));
            });
        if let Err(err) = worker {
            self.tun.post_exit_refresh.cancel();
            self.busy.ops.remove(&BusyOp::Elevation);
            let msg = format!("{}安装器工作线程启动失败：{err}", action.label());
            self.tun.elevation_state = ElevationUiState::LaunchFailed {
                action,
                detail: msg.clone(),
            };
            self.apply_status(msg, NotificationLevel::Error, cx);
            return;
        }

        cx.spawn(async move |this, cx| {
            let received = rx.recv().await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::Elevation);
                let (result, context) = match received {
                    Ok(pair) => pair,
                    Err(_) => (
                        Err(gpui_proxy_platform::privilege::ElevationError::Failed {
                            shell_error: 0,
                            os_error: 0,
                        }),
                        tun::MaintenanceContext {
                            before: before_fallback,
                            after_hashes: tun::BinaryHashes::default(),
                        },
                    ),
                };
                let (next_state, next_floor) = tun::apply_launcher_result_at_query_seq(
                    action,
                    &result,
                    &context,
                    this.tun.service_status_query_seq,
                    this.tun.elevation_launch_query_floor,
                );
                this.tun.elevation_state = next_state;
                this.tun.elevation_launch_query_floor = next_floor;
                let start_post_exit_check = this.tun.post_exit_refresh.installer_finished(&result);
                match &result {
                    Ok(0) => {
                        this.push_log("INFO", format!("提权安装器已退出（退出码 0，{exe_display}），开始核对服务状态与版本/文件变化"));
                        this.apply_status(
                            format!("{}安装器已正常退出（退出码 0），正在查询服务状态核对结果…", action.label()),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                    Ok(code) => {
                        this.push_log("WARN", format!("提权{}安装器返回非零退出码 {code}", action.label()));
                        this.apply_status(
                            format!("{}安装器退出码为 {code}（非 0），本次{}未判定为成功。可查看日志后重试或刷新服务状态。", action.label(), action.label()),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                    Err(err) if gpui_proxy_platform::privilege::is_elevation_user_cancel(err) => {
                        this.push_log("WARN", format!("{}被取消：用户取消 UAC，未执行提权操作", action.label()));
                        this.apply_status(
                            format!("已取消 UAC 授权：{}未执行，服务与 TUN 状态保持不变。可重试或返回普通模式。", action.label()),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => {
                        let msg = format!("{}提权启动失败：{err}", action.label());
                        this.push_log("ERROR", msg.clone());
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
                cx.notify();
                if start_post_exit_check {
                    this.refresh_service_status_action(cx);
                }
            });
        })
        .detach();
    }
}
