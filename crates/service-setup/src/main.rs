//! Native `gpui-proxy-service-setup.exe` CLI entry (non-interactive, script-callable).

use std::path::{Path, PathBuf};
use std::process;

use gpui_proxy_platform::privilege::{ServicePaths, WindowsScmBackend};
use service_setup::{
    EXIT_ELEVATION_LAUNCH_FAILED, EXIT_INVALID_ARGS, EXIT_NOT_ELEVATED, SETUP_USAGE, SetupContext,
    SetupOptions, SetupReport, elevate_self_and_wait, emit_report, is_process_elevated,
    parse_setup_args, run_setup, write_audit_report,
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
        let report = SetupReport {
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
        // EXIT_NOT_ELEVATED has not established an installation context or elevated rights:
        // never touch ProgramData audit directories or ACLs from this refusal path.
        emit_report_dispatch(&report, opts.result_path.as_deref(), None, |_, _, _| {
            unreachable!("not-elevated exit-70 refusal must never invoke audit writer")
        });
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
    emit_report_dispatch(
        &report,
        opts.result_path.as_deref(),
        Some((&ctx.paths, ctx.strict_acl)),
        |rep, paths, strict_acl| {
            if let Err(e) = write_audit_report(rep, paths, strict_acl) {
                eprintln!(
                    "gpui-proxy-service-setup: audit log write failed: {}",
                    service_setup::clean_redacted(&e)
                );
            }
        },
    );
    process::exit(report.exit_code as i32);
}

fn emit_report_dispatch<A>(
    report: &SetupReport,
    result_path: Option<&Path>,
    audit_context: Option<(&ServicePaths, bool)>,
    audit_writer: A,
) where
    A: FnOnce(&SetupReport, &ServicePaths, bool),
{
    emit_report(report, result_path);
    if let Some((paths, strict_acl)) = audit_context {
        audit_writer(report, paths, strict_acl);
    }
}

fn action_verb(opts: &SetupOptions) -> &'static str {
    opts.action.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn exit70_report() -> SetupReport {
        SetupReport {
            exit_code: EXIT_NOT_ELEVATED,
            value: serde_json::json!({
                "action": "Install",
                "status": "not_elevated",
                "exitCode": EXIT_NOT_ELEVATED,
                "message": "Elevation required; nothing was changed.",
            }),
        }
    }

    #[test]
    fn exit_70_dispatch_with_result_path_never_invokes_audit_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let result_path = tmp.path().join("result.json");
        let audit_calls = Cell::new(0);
        let report = exit70_report();

        emit_report_dispatch(&report, Some(&result_path), None, |_, _, _| {
            audit_calls.set(audit_calls.get() + 1);
            panic!("exit-70 dispatch must not invoke audit writer");
        });

        assert_eq!(audit_calls.get(), 0);
        assert_eq!(
            std::fs::read(&result_path).unwrap(),
            report.json_compact().as_bytes()
        );
        let entries: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["result.json".to_string()]);
    }

    #[test]
    fn exit_70_dispatch_without_result_path_writes_nothing_to_disk() {
        let tmp = tempfile::tempdir().unwrap();
        emit_report_dispatch(&exit70_report(), None, None, |_, _, _| {
            unreachable!("exit-70 audit writer invoked");
        });
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());
    }

    #[test]
    fn elevated_context_dispatch_still_writes_audit() {
        let tmp = tempfile::tempdir().unwrap();
        let paths =
            ServicePaths::from_roots(&tmp.path().join("pf"), &tmp.path().join("pd")).unwrap();
        let result_path = tmp.path().join("result.json");
        let report = exit70_report();

        emit_report_dispatch(
            &report,
            Some(&result_path),
            Some((&paths, false)),
            |rep, paths, strict| {
                write_audit_report(rep, paths, strict).unwrap();
            },
        );

        assert!(result_path.is_file());
        assert!(service_setup::audit_report_path(&paths).unwrap().is_file());
    }
}
