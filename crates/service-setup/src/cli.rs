use crate::*;

pub const EXIT_OK: u32 = 0;
pub const EXIT_FAILED: u32 = 1;
pub const EXIT_HASH_MISMATCH: u32 = 20;
pub const EXIT_FOREIGN_SCM: u32 = 21;
pub const EXIT_PATH_MISMATCH: u32 = 22;
pub const EXIT_LOCK_TIMEOUT: u32 = 24;
pub const EXIT_STOP_FAILED: u32 = 30;
pub const EXIT_CORE_STILL_RUNNING: u32 = 31;
pub const EXIT_ABORT_BEFORE_COMMIT: u32 = 40;
pub const EXIT_ROLLED_BACK: u32 = 41;
pub const EXIT_ROLLBACK_FAILED: u32 = 42;
pub const EXIT_ABORT_RESTART_FAILED: u32 = 43;
pub const EXIT_UNINSTALL_STOP_FAILED: u32 = 50;
pub const EXIT_SCM_DELETE_FAILED: u32 = 53;
pub const EXIT_UNINSTALL_FILES_FAILED: u32 = 54;
pub const EXIT_INVALID_ARGS: u32 = 64;
pub const EXIT_NOT_ELEVATED: u32 = 70;
pub const EXIT_ELEVATION_LAUNCH_FAILED: u32 = 71;
pub const EXIT_UAC_CANCELLED: u32 = 1223;

pub const SETUP_USAGE: &str = "\
usage: gpui-proxy-service-setup.exe <--install-service|--repair-service|--upgrade-service|--uninstall-service> [options]
  or:  gpui-proxy-service-setup.exe --action <Install|Repair|Upgrade|Uninstall> [options]
options:
  --payload-dir <dir>           Directory containing gpui-proxy-service.exe (and mihomo.exe)
  --manifest-path <file>        service-manifest.json path (verified by SHA-256 and size when present)
  --core-source-dir <dir>       Additional directory searched for mihomo.exe
  --authorized-user-sid <sid>   Resolvable user-account SID for pipe ACL (LookupAccountSidW SidTypeUser verified)
  --result-path <file>          Write compact JSON result to this file as well as stdout
  --stop-timeout-sec <1..300>   SCM stop timeout (default 45)
  --start-timeout-sec <1..300>  SCM start timeout (default 45)
  --delete-timeout-sec <1..120> SCM delete timeout (default 20)
  --remove-service-data         Uninstall: also remove runtime/providers and settings.json
  --elevate                     Self-elevate via UAC runas if not already elevated (default: exit 70)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupAction {
    Install,
    Repair,
    Upgrade,
    Uninstall,
}

impl SetupAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Install => "Install",
            Self::Repair => "Repair",
            Self::Upgrade => "Upgrade",
            Self::Uninstall => "Uninstall",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupOptions {
    pub action: SetupAction,
    pub payload_dir: Option<PathBuf>,
    pub manifest_path: Option<PathBuf>,
    pub core_source_dir: Option<PathBuf>,
    pub authorized_user_sid: Option<String>,
    pub result_path: Option<PathBuf>,
    pub remove_service_data: bool,
    pub elevate: bool,
    pub stop_timeout_sec: u64,
    pub start_timeout_sec: u64,
    pub delete_timeout_sec: u64,
}

pub fn parse_setup_args(args: &[String]) -> Result<SetupOptions, String> {
    let mut action: Option<SetupAction> = None;
    let mut payload_dir = None;
    let mut manifest_path = None;
    let mut core_source_dir = None;
    let mut authorized_user_sid = None;
    let mut result_path = None;
    let mut remove_service_data = false;
    let mut elevate = false;
    let mut stop_timeout_sec = 45u64;
    let mut start_timeout_sec = 45u64;
    let mut delete_timeout_sec = 20u64;

    let set_action = |slot: &mut Option<SetupAction>, a: SetupAction| -> Result<(), String> {
        if let Some(prev) = slot
            && *prev != a
        {
            return Err("multiple conflicting service actions requested".to_string());
        }
        *slot = Some(a);
        Ok(())
    };

    let mut i = 0usize;
    while i < args.len() {
        let raw = &args[i];
        if raw == "--help" || raw == "-h" {
            return Err(SETUP_USAGE.to_string());
        }
        let (flag, inline_val): (&str, Option<&str>) = match raw.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (raw.as_str(), None),
        };
        let mut value_for = |name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                if v.is_empty() {
                    return Err(format!("{name} requires a non-empty value"));
                }
                return Ok(v.to_string());
            }
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("{name} requires a value"))?;
            if v.starts_with("--") {
                return Err(format!("{name} requires a value, got flag {v}"));
            }
            i += 1;
            Ok(v.clone())
        };
        match flag {
            "--install-service" => {
                if inline_val.is_some() {
                    return Err("--install-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Install)?;
                i += 1;
            }
            "--repair-service" => {
                if inline_val.is_some() {
                    return Err("--repair-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Repair)?;
                i += 1;
            }
            "--upgrade-service" => {
                if inline_val.is_some() {
                    return Err("--upgrade-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Upgrade)?;
                i += 1;
            }
            "--uninstall-service" => {
                if inline_val.is_some() {
                    return Err("--uninstall-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Uninstall)?;
                i += 1;
            }
            "--action" => {
                let v = value_for("--action")?;
                let a = match v.to_ascii_lowercase().as_str() {
                    "install" => SetupAction::Install,
                    "repair" => SetupAction::Repair,
                    "upgrade" => SetupAction::Upgrade,
                    "uninstall" => SetupAction::Uninstall,
                    _ => return Err(format!("invalid --action '{v}'")),
                };
                set_action(&mut action, a)?;
                i += 1;
            }
            "--payload-dir" => {
                payload_dir = Some(PathBuf::from(value_for("--payload-dir")?));
                i += 1;
            }
            "--manifest-path" => {
                manifest_path = Some(PathBuf::from(value_for("--manifest-path")?));
                i += 1;
            }
            "--core-source-dir" => {
                core_source_dir = Some(PathBuf::from(value_for("--core-source-dir")?));
                i += 1;
            }
            "--authorized-user-sid" => {
                authorized_user_sid = Some(value_for("--authorized-user-sid")?);
                i += 1;
            }
            "--result-path" => {
                result_path = Some(PathBuf::from(value_for("--result-path")?));
                i += 1;
            }
            "--remove-service-data" => {
                if inline_val.is_some() {
                    return Err("--remove-service-data takes no value".to_string());
                }
                remove_service_data = true;
                i += 1;
            }
            "--elevate" => {
                if inline_val.is_some() {
                    return Err("--elevate takes no value".to_string());
                }
                elevate = true;
                i += 1;
            }
            "--stop-timeout-sec" => {
                stop_timeout_sec = parse_range_u64(&value_for("--stop-timeout-sec")?, 1, 300)?;
                i += 1;
            }
            "--start-timeout-sec" => {
                start_timeout_sec = parse_range_u64(&value_for("--start-timeout-sec")?, 1, 300)?;
                i += 1;
            }
            "--delete-timeout-sec" => {
                delete_timeout_sec = parse_range_u64(&value_for("--delete-timeout-sec")?, 1, 120)?;
                i += 1;
            }
            _ => return Err(format!("unsupported setup argument '{raw}'\n{SETUP_USAGE}")),
        }
    }

    if let Some(ref rp) = result_path {
        validate_result_path(rp).map_err(|e| format!("invalid --result-path: {e}"))?;
    }
    let action = action.ok_or_else(|| {
        format!("exactly one action verb is required (--install-service, --repair-service, --upgrade-service, --uninstall-service)\n{SETUP_USAGE}")
    })?;
    if let Some(ref sid) = authorized_user_sid {
        validate_user_sid(sid)
            .map_err(|e| format!("--authorized-user-sid is not a valid user SID: {e}"))?;
    }
    Ok(SetupOptions {
        action,
        payload_dir,
        manifest_path,
        core_source_dir,
        authorized_user_sid,
        result_path,
        remove_service_data,
        elevate,
        stop_timeout_sec,
        start_timeout_sec,
        delete_timeout_sec,
    })
}

pub fn parse_range_u64(raw: &str, min: u64, max: u64) -> Result<u64, String> {
    let v: u64 = raw
        .parse()
        .map_err(|_| format!("expected integer in {min}..={max}, got '{raw}'"))?;
    if !(min..=max).contains(&v) {
        return Err(format!("value {v} outside {min}..={max}"));
    }
    Ok(v)
}
