use std::path::{Path, PathBuf};

use gpui_proxy_platform::privilege::{
    ServicePaths, is_strict_sid_string, is_valid_sha256_hex, paths_lexically_equal,
    validate_absolute_disk_path, verify_no_reparse_points,
};
use service_ipc::SERVICE_PIPE_NAME;

pub const CONSOLE_USAGE: &str = "usage: gpui-proxy-service.exe --console --data-dir <dir> --core-exe <path> --pipe-name <non-production-pipe> [--authorized-sid <sid>] [--core-sha256 <64-hex>] [--force-tun]\n       gpui-proxy-service.exe (no arguments: run under Windows Service Control Manager)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticConsoleConfig {
    pub data_dir: PathBuf,
    pub core_exe: PathBuf,
    pub pipe_name: String,
    pub authorized_sid: Option<String>,
    pub core_sha256: Option<String>,
    pub force_tun: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceMainMode {
    Scm,
    Diagnostic(DiagnosticConsoleConfig),
}

/// Parses `gpui-proxy-service.exe` arguments into SCM dispatcher mode or the controlled diagnostic
/// console path. Unprotected `--console` with default/production pipe names or production data roots
/// is rejected. `production_data_dir` and `production_pipe_name` default to the discovered service
/// installation; tests pass explicit values to avoid depending on host environment variables.
pub fn parse_service_main_args(
    args: &[String],
    production_data_dir: Option<&Path>,
    production_pipe_name: &str,
) -> Result<ServiceMainMode, String> {
    if args.is_empty() {
        return Ok(ServiceMainMode::Scm);
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Err(CONSOLE_USAGE.to_string());
    }

    let mut console = false;
    let mut data_dir: Option<String> = None;
    let mut core_exe: Option<String> = None;
    let mut pipe_name: Option<String> = None;
    let mut sid: Option<String> = None;
    let mut core_sha256: Option<String> = None;
    let mut force_tun = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--console" | "--diagnostic-console" => {
                console = true;
                i += 1;
            }
            "--force-tun" => {
                force_tun = true;
                i += 1;
            }
            "--data-dir" | "--core-exe" | "--pipe-name" | "--authorized-sid" | "--core-sha256" => {
                let val = args
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| format!("{arg} requires a value\n{CONSOLE_USAGE}"))?;
                match arg {
                    "--data-dir" => data_dir = Some(val.clone()),
                    "--core-exe" => core_exe = Some(val.clone()),
                    "--pipe-name" => pipe_name = Some(val.clone()),
                    "--authorized-sid" => sid = Some(val.clone()),
                    "--core-sha256" => core_sha256 = Some(val.clone()),
                    _ => unreachable!(),
                }
                i += 2;
            }
            _ => {
                return Err(format!("unsupported argument '{arg}'\n{CONSOLE_USAGE}"));
            }
        }
    }

    if !console {
        return Err(format!(
            "direct service start outside SCM is disabled; only --console diagnostic mode or SCM start is allowed\n{CONSOLE_USAGE}"
        ));
    }

    let (Some(data_dir), Some(core_exe), Some(pipe_name)) = (data_dir, core_exe, pipe_name) else {
        return Err(
            "--console diagnostic mode requires explicit --data-dir, --core-exe and non-production --pipe-name"
                .to_string(),
        );
    };

    let pipe_norm = normalize_pipe_name(&pipe_name);
    let prod_pipe_norm = normalize_pipe_name(production_pipe_name);
    if pipe_norm.is_empty() || !pipe_norm.starts_with(r"\\.\pipe\") {
        return Err(format!(
            "--pipe-name must be a local pipe path \\\\.\\pipe\\<name>: {pipe_name}"
        ));
    }
    if pipe_norm.eq_ignore_ascii_case(&prod_pipe_norm)
        || pipe_norm
            .rsplit('\\')
            .next()
            .is_some_and(|base| base.eq_ignore_ascii_case("gpui-proxy-service"))
    {
        return Err("diagnostic --console refuses the production service pipe name".to_string());
    }

    let data_path = PathBuf::from(&data_dir);
    let core_path = PathBuf::from(&core_exe);
    validate_absolute_disk_path(&data_path)
        .map_err(|e| format!("--data-dir is not a valid local disk path: {e}"))?;
    validate_absolute_disk_path(&core_path)
        .map_err(|e| format!("--core-exe is not a valid local disk path: {e}"))?;
    if let Some(prod_data) = production_data_dir
        && is_same_or_under(prod_data, &data_path)
    {
        return Err(format!(
            "diagnostic --data-dir must not overlap production service data directory {}",
            prod_data.display()
        ));
    }

    verify_no_reparse_points(&core_path)
        .map_err(|e| format!("--core-exe path/reparse validation failed: {e}"))?;
    if !core_path.is_file() {
        return Err(format!(
            "--core-exe is not an existing file: {}",
            core_path.display()
        ));
    }

    if let Some(ref s) = sid
        && !is_strict_sid_string(s)
    {
        return Err("--authorized-sid must be a strict numeric SID".to_string());
    }
    if let Some(ref h) = core_sha256
        && !is_valid_sha256_hex(h)
    {
        return Err("--core-sha256 must be 64 hex characters".to_string());
    }

    Ok(ServiceMainMode::Diagnostic(DiagnosticConsoleConfig {
        data_dir: data_path,
        core_exe: core_path,
        pipe_name: pipe_norm,
        authorized_sid: sid,
        core_sha256,
        force_tun,
    }))
}

pub fn parse_service_main_args_with_env(args: &[String]) -> Result<ServiceMainMode, String> {
    let prod_data = ServicePaths::discover().ok().map(|sp| sp.data_dir);
    parse_service_main_args(args, prod_data.as_deref(), SERVICE_PIPE_NAME)
}

fn normalize_pipe_name(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.starts_with(r"\\.\pipe\") {
        return t.to_string();
    }
    if t.starts_with(r"\\") {
        return format!(
            r"\\.\pipe\{}",
            t.trim_start_matches('\\').trim_start_matches("pipe\\")
        );
    }
    format!(r"\\.\pipe\{t}")
}

fn is_same_or_under(root: &Path, candidate: &Path) -> bool {
    if paths_lexically_equal(root, candidate) {
        return true;
    }
    let r = root.to_string_lossy().replace('/', "\\");
    let c = candidate.to_string_lossy().replace('/', "\\");
    let r_trim = r.trim_end_matches('\\');
    let prefix = format!("{r_trim}\\");
    c.len() > prefix.len() && c[..prefix.len()].eq_ignore_ascii_case(&prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn console_rejects_missing_pipe_and_production_pipe_or_data() {
        let prod_data = Path::new(r"C:\ProgramData\gpui-proxy\service");
        let prod_pipe = r"\\.\pipe\gpui-proxy-service";
        assert_eq!(
            parse_service_main_args(&[], Some(prod_data), prod_pipe).unwrap(),
            ServiceMainMode::Scm
        );
        // --console without explicit pipe name is unguarded -> rejected.
        assert!(
            parse_service_main_args(
                &args(&[
                    "--console",
                    "--data-dir",
                    r"D:\diag",
                    "--core-exe",
                    r"D:\core\mihomo.exe"
                ]),
                Some(prod_data),
                prod_pipe,
            )
            .is_err()
        );
        // Production pipe name is rejected even when explicitly supplied.
        assert!(
            parse_service_main_args(
                &args(&[
                    "--console",
                    "--data-dir",
                    r"D:\diag",
                    "--core-exe",
                    r"D:\core\mihomo.exe",
                    "--pipe-name",
                    prod_pipe
                ]),
                Some(prod_data),
                prod_pipe,
            )
            .is_err()
        );
        // Production data root overlap is rejected.
        assert!(
            parse_service_main_args(
                &args(&[
                    "--console",
                    "--data-dir",
                    r"C:\ProgramData\gpui-proxy\service\runtime",
                    "--core-exe",
                    r"D:\core\mihomo.exe",
                    "--pipe-name",
                    r"\\.\pipe\dev-only"
                ]),
                Some(prod_data),
                prod_pipe,
            )
            .is_err()
        );
    }
}
