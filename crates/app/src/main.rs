#![cfg_attr(not(test), windows_subsystem = "windows")]

mod bootstrap;
mod components;
mod i18n;
mod logging;
mod pages;
mod platform_window;
mod shell;
mod state;
mod terminal_proxy;
mod theme;
mod tray;
mod tun;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_merge;
#[cfg(test)]
mod tests_tun;
#[cfg(test)]
mod tests_tun_dns;
#[cfg(test)]
mod tests_uwp;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LaunchArgs {
    pub(crate) exit: bool,
    pub(crate) show_window: bool,
    pub(crate) silent_start_to_tray: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SecondaryAction {
    Exit,
    Import(String),
    ShowWindow,
    IgnoreSilentDuplicate,
}

pub(crate) fn parse_launch_args<'a, I>(args: I) -> LaunchArgs
where
    I: IntoIterator<Item = &'a str>,
{
    let mut parsed = LaunchArgs::default();
    for arg in args {
        match arg {
            "--exit" => parsed.exit = true,
            "--show-window" => parsed.show_window = true,
            gpui_proxy_platform::autolaunch::SILENT_START_ARG => {
                parsed.silent_start_to_tray = true;
            }
            _ => {}
        }
    }
    parsed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrimaryWindowVisibility {
    pub(crate) show: bool,
    pub(crate) focus: bool,
}

pub(crate) fn effective_silent_start(launch: LaunchArgs, initial_import_url: Option<&str>) -> bool {
    launch.silent_start_to_tray
        && !launch.exit
        && !launch.show_window
        && initial_import_url.is_none()
}

pub(crate) fn primary_window_visibility(
    launch: LaunchArgs,
    initial_import_url: Option<&str>,
) -> PrimaryWindowVisibility {
    let show = !effective_silent_start(launch, initial_import_url);
    PrimaryWindowVisibility { show, focus: show }
}

pub(crate) fn secondary_action(
    launch: LaunchArgs,
    initial_import_url: Option<&str>,
) -> SecondaryAction {
    if launch.exit {
        SecondaryAction::Exit
    } else if let Some(url) = initial_import_url {
        SecondaryAction::Import(url.to_owned())
    } else if effective_silent_start(launch, initial_import_url) {
        SecondaryAction::IgnoreSilentDuplicate
    } else {
        SecondaryAction::ShowWindow
    }
}

pub(crate) fn pipe_name_env_override() -> Option<String> {
    #[cfg(any(test, debug_assertions))]
    {
        std::env::var("GPUI_PROXY_PIPE_NAME")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(any(test, debug_assertions)))]
    {
        None
    }
}

pub(crate) fn service_pipe_env_override() -> Option<String> {
    #[cfg(any(test, debug_assertions))]
    {
        std::env::var("GPUI_PROXY_SERVICE_PIPE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(any(test, debug_assertions)))]
    {
        None
    }
}

pub(crate) fn sandbox_mode_enabled() -> bool {
    #[cfg(not(debug_assertions))]
    {
        false
    }
    #[cfg(test)]
    {
        std::env::var(gpui_proxy_platform::sandbox::GPUI_PROXY_SANDBOX_ENV)
            .ok()
            .and_then(|v| gpui_proxy_platform::sandbox::sandbox_flag_value(&v))
            .unwrap_or(false)
    }
    #[cfg(all(not(test), debug_assertions))]
    {
        std::env::var(gpui_proxy_platform::sandbox::GPUI_PROXY_SANDBOX_ENV)
            .ok()
            .and_then(|v| gpui_proxy_platform::sandbox::sandbox_flag_value(&v))
            .unwrap_or(true)
    }
}

pub(crate) fn app_data_root_for_mode(sandbox: bool) -> std::path::PathBuf {
    std::env::var_os(gpui_proxy_app_service::GPUI_PROXY_HOME_ENV)
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            if sandbox {
                gpui_proxy_app_service::default_sandbox_data_root()
            } else {
                gpui_proxy_app_service::default_app_root_dir()
            }
        })
}

fn main() -> anyhow::Result<()> {
    bootstrap::run()
}
