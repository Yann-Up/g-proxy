//! Binary entry point for `gpui-proxy-service.exe`.
//!
//! With no arguments the process expects to be started by the Windows Service Control Manager.
//! `--console` only enables the controlled diagnostic path (`console::parse_service_main_args`):
//! it requires explicit `--data-dir`, `--core-exe` and a non-production `--pipe-name`, refuses the
//! production pipe name or production data directory, enforces core path/reparse boundary checks,
//! and never registers or modifies a Windows service.

use std::path::PathBuf;
use std::process::ExitCode;

use service_host::console::{ServiceMainMode, parse_service_main_args_with_env};
use service_host::{HostOptions, ServiceHost};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = match parse_service_main_args_with_env(&args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    match mode {
        ServiceMainMode::Scm => match service_host::scm::run_scm_dispatcher() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("gpui-proxy-service SCM error: {e}");
                ExitCode::from(1)
            }
        },
        ServiceMainMode::Diagnostic(cfg) => run_diagnostic_console(cfg),
    }
}

fn run_diagnostic_console(cfg: service_host::console::DiagnosticConsoleConfig) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tokio runtime init failed: {e}");
            return ExitCode::from(1);
        }
    };
    rt.block_on(async move {
        let sid = cfg
            .authorized_sid
            .clone()
            .or_else(|| {
                gpui_proxy_platform::current_user_sid()
                    .ok()
                    .map(|s| s.to_string())
            });
        let Some(authorized_sid) = sid else {
            eprintln!("could not determine authorized SID");
            return ExitCode::from(2);
        };
        let data_dir = PathBuf::from(&cfg.data_dir);
        let mut options = HostOptions::for_testing(
            &data_dir,
            &cfg.core_exe,
            &cfg.pipe_name,
            &authorized_sid,
        )
        .with_force_tun(cfg.force_tun)
        .with_enforce_binary_boundary(true)
        .with_expected_core_sha256(cfg.core_sha256.clone());
        options.read_idle_timeout = std::time::Duration::from_secs(120);
        let max_clients = options.max_clients;
        let host = match ServiceHost::open(options).await {
            Ok(h) => h,
            Err(e) => {
                eprintln!("service host init failed: {e}");
                return ExitCode::from(1);
            }
        };
        let pipe = match host
            .start_named_pipe_server(&cfg.pipe_name, max_clients)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("service pipe start failed: {e}");
                let _ = host.shutdown_for_service_stop().await;
                return ExitCode::from(1);
            }
        };
        eprintln!("gpui-proxy-service listening on {}", cfg.pipe_name);
        let _ = tokio::signal::ctrl_c().await;
        pipe.shutdown().await;
        match host.shutdown_for_service_stop().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("service stop failed: {e}");
                ExitCode::from(1)
            }
        }
    })
}
