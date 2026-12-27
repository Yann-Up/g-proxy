#![cfg_attr(not(test), windows_subsystem = "windows")]

mod bootstrap;
mod components;
mod logging;
mod pages;
mod platform_window;
mod shell;
mod state;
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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LaunchArgs {
    pub(crate) exit: bool,
    pub(crate) show_window: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SecondaryAction {
    Exit,
    Import(String),
    ShowWindow,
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
            _ => {}
        }
    }
    parsed
}

pub(crate) fn secondary_action(
    launch: LaunchArgs,
    initial_import_url: Option<&str>,
) -> SecondaryAction {
    if launch.exit {
        SecondaryAction::Exit
    } else if let Some(url) = initial_import_url {
        SecondaryAction::Import(url.to_owned())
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

fn main() -> anyhow::Result<()> {
    bootstrap::run()
}
