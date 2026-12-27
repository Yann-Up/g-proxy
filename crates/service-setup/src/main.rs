//! Native `gpui-proxy-service-setup.exe` CLI entry (non-interactive, script-callable).

use std::path::PathBuf;
use std::process;

use gpui_proxy_platform::privilege::{ServicePaths, WindowsScmBackend};
use service_setup::{
    EXIT_ELEVATION_LAUNCH_FAILED, EXIT_INVALID_ARGS, EXIT_NOT_ELEVATED, SETUP_USAGE, SetupContext,
    SetupOptions, elevate_self_and_wait, emit_report, emit_report_with_audit, is_process_elevated,
    parse_setup_args, run_setup,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_setup_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            if !e.contains("usage:") {
                eprintln!("{SETUP_USAGE}");
            }
            process::exit(EXIT_INVALID_ARGS as i32);
        }
    };

    if !is_process_elevated() {
        if opts.elevate {
            let code = elevate_self_and_wait(&args);
            process::exit(code as i32);
        }
        eprintln!(
            "gpui-proxy-service-setup: elevation required for {}; nothing was changed (pass --elevate to trigger UAC self-elevation).",
            action_verb(&opts)
        );
        let report = service_setup::SetupReport {
            exit_code: EXIT_NOT_ELEVATED,
            value: serde_json::json!({
                "action": opts.action.as_str(),
                "status": "not_elevated",
                "exitCode": EXIT_NOT_ELEVATED,
                "message": "Elevation required; nothing was changed.",
                "serviceInstalled": false,
                "serviceRunning": false,
            }),
        };
        match ServicePaths::discover() {
            Ok(paths) => emit_report_with_audit(&report, opts.result_path.as_deref(), &paths, true),
            Err(_) => emit_report(&report, opts.result_path.as_deref()),
        }
        process::exit(EXIT_NOT_ELEVATED as i32);
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let paths = match ServicePaths::discover() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("gpui-proxy-service-setup: failed to discover fixed service paths: {e}");
            process::exit(EXIT_ELEVATION_LAUNCH_FAILED as i32);
        }
    };
    let backend = WindowsScmBackend;
    let ctx = SetupContext::production(paths, &backend, exe_dir);
    let report = run_setup(&opts, &ctx);
    emit_report_with_audit(
        &report,
        opts.result_path.as_deref(),
        &ctx.paths,
        ctx.strict_acl,
    );
    process::exit(report.exit_code as i32);
}

fn action_verb(opts: &SetupOptions) -> &'static str {
    opts.action.as_str()
}
