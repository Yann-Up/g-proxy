//! Binary entry point for `gpui-proxy-service.exe`.
//!
//! With no arguments the process expects to be started by the Windows Service Control Manager.
//! `--console` is an explicit developer/test mode and never installs or registers a service.

use std::path::PathBuf;
use std::process::ExitCode;

use service_host::{HostOptions, ServiceHost};

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return match service_host::scm::run_scm_dispatcher() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("gpui-proxy-service SCM error: {e}");
                ExitCode::from(1)
            }
        };
    }
    if !args.iter().any(|a| a == "--console") {
        eprintln!(
            "usage: gpui-proxy-service.exe [--console --data-dir <dir> --core-exe <path> [--pipe-name <name>] [--authorized-sid <sid>] [--force-tun]]"
        );
        return ExitCode::from(2);
    }
    let (Some(data_dir), Some(core_exe)) = (
        arg_value(&args, "--data-dir").map(PathBuf::from),
        arg_value(&args, "--core-exe").map(PathBuf::from),
    ) else {
        eprintln!("--console requires explicit --data-dir and --core-exe");
        return ExitCode::from(2);
    };
    let pipe_name = arg_value(&args, "--pipe-name")
        .unwrap_or_else(|| r"\\.\pipe\gpui-proxy-service-dev".to_string());
    let sid = arg_value(&args, "--authorized-sid").or_else(|| {
        gpui_proxy_platform::current_user_sid()
            .ok()
            .map(|s| s.to_string())
    });
    let Some(authorized_sid) = sid else {
        eprintln!("could not determine authorized SID");
        return ExitCode::from(2);
    };
    let force_tun = args.iter().any(|a| a == "--force-tun");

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
        let mut options =
            HostOptions::for_testing(&data_dir, &core_exe, &pipe_name, &authorized_sid)
                .with_force_tun(force_tun);
        options.read_idle_timeout = std::time::Duration::from_secs(120);
        let max_clients = options.max_clients;
        let host = match ServiceHost::open(options).await {
            Ok(h) => h,
            Err(e) => {
                eprintln!("service host init failed: {e}");
                return ExitCode::from(1);
            }
        };
        let pipe = match host.start_named_pipe_server(&pipe_name, max_clients).await {
            Ok(p) => p,
            Err(e) => {
                eprintln!("service pipe start failed: {e}");
                let _ = host.shutdown_for_service_stop().await;
                return ExitCode::from(1);
            }
        };
        eprintln!("gpui-proxy-service listening on {pipe_name}");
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
