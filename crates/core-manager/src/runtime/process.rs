use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use core_api::LocalTransport;
use core_api::types::{RuntimeConfigs, VersionInfo};
use tokio::process::{Child, ChildStderr, ChildStdout, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;

use crate::job::JobObject;
use crate::logs::{LogTasks, spawn_log_drain};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const PROBE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

pub fn mihomo_command(
    core_path: &Path,
    core_data_dir: &Path,
    config_path: &Path,
    safe_paths: &OsStr,
    current_dir: Option<&Path>,
    create_no_window: bool,
) -> Command {
    let mut cmd = Command::new(core_path);
    cmd.arg("-d")
        .arg(core_data_dir)
        .arg("-f")
        .arg(config_path)
        .env("SAFE_PATHS", safe_paths)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(false);
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    if create_no_window {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub fn create_kill_on_close_job() -> std::io::Result<JobObject> {
    JobObject::create_kill_on_close()
}

pub fn assign_child_to_job(job: &JobObject, child: &Child) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let raw = child
            .raw_handle()
            .ok_or_else(|| std::io::Error::other("child raw process handle missing"))?;
        job.assign_process(raw as usize)
    }
    #[cfg(not(windows))]
    {
        let _ = (job, child);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "job assignment unsupported",
        ))
    }
}

pub fn take_stdio_pipes(child: &mut Child) -> Option<(ChildStdout, ChildStderr)> {
    match (child.stdout.take(), child.stderr.take()) {
        (Some(stdout), Some(stderr)) => Some((stdout, stderr)),
        _ => None,
    }
}

pub fn start_core_log_drain(
    stdout: ChildStdout,
    stderr: ChildStderr,
    log_dir: PathBuf,
    secrets: Vec<String>,
    max_file_bytes: u64,
    max_backups: usize,
) -> LogTasks {
    spawn_log_drain(
        stdout,
        stderr,
        log_dir,
        secrets,
        max_file_bytes,
        max_backups,
    )
}

pub async fn probe_version(client: &LocalTransport) -> Option<VersionInfo> {
    client.version().await.ok()
}

pub fn runtime_config_matches(
    cfg: &RuntimeConfigs,
    expected_mode: &str,
    mixed_port: u16,
    allow_lan: bool,
    tun_enable: bool,
) -> bool {
    cfg.mixed_port == mixed_port
        && cfg.mode.eq_ignore_ascii_case(expected_mode)
        && cfg.allow_lan == allow_lan
        && cfg.tun.enable == tun_enable
}

pub fn looks_like_bind_conflict(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("bind")
        || lower.contains("address already in use")
        || lower.contains("listen tcp")
}

pub async fn kill_supervised_child(
    child: &mut Child,
    log_task: &mut JoinHandle<()>,
    stop_timeout: Duration,
) -> Result<(), String> {
    if let Ok(Some(_)) = child.try_wait() {
        let _ = child.wait().await;
        let _ = timeout(Duration::from_millis(300), &mut *log_task).await;
        return Ok(());
    }
    let _ = child.start_kill();
    match timeout(stop_timeout, child.wait()).await {
        Ok(Ok(_)) => {
            let _ = timeout(Duration::from_millis(300), &mut *log_task).await;
            Ok(())
        }
        Ok(Err(e)) => Err(format!("child wait failed: {e}")),
        Err(_) => Err(format!(
            "child did not exit within {stop_timeout:?} after kill"
        )),
    }
}

pub fn looks_like_port_conflict(logs: &str) -> bool {
    let lower = logs.to_ascii_lowercase();
    const MARKERS: [&str; 9] = [
        "address already in use",
        "only one usage of each socket",
        "bind:",
        "bind address",
        "failed to listen",
        "listen failed",
        "can't bind",
        "cannot assign requested address",
        "bind failed",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

pub async fn copy_geo_bundle_files(core_path: PathBuf, core_data_dir: PathBuf) {
    let _ = tokio::task::spawn_blocking(move || {
        let Some(bundle_dir) = core_path.parent() else {
            return;
        };
        for geo_file in ["geoip.metadb", "geosite.dat", "country.mmdb"] {
            let src = bundle_dir.join(geo_file);
            let dst = core_data_dir.join(geo_file);
            if !dst.exists() && src.is_file() {
                let tmp =
                    core_data_dir.join(format!(".{geo_file}.{}.tmp", Uuid::new_v4().simple()));
                if std::fs::copy(&src, &tmp).is_ok() {
                    let _ = std::fs::rename(&tmp, &dst);
                }
                let _ = std::fs::remove_file(&tmp);
            }
        }
    })
    .await;
}

pub async fn kill_and_wait_plain(child: &mut Child, timeout_dur: Duration) -> Result<(), String> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }
    let _ = child.start_kill();
    match timeout(timeout_dur, child.wait()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("child wait error: {e}")),
        Err(_) => {
            let _ = child.start_kill();
            Err("child did not exit within stop timeout".to_string())
        }
    }
}

pub async fn kill_and_wait_child(
    child: &mut Child,
    log_task: &mut tokio::task::JoinHandle<()>,
    timeout_dur: Duration,
) -> Result<(), String> {
    let res = kill_and_wait_plain(child, timeout_dur).await;
    if timeout(Duration::from_secs(1), &mut *log_task)
        .await
        .is_err()
    {
        log_task.abort();
    }
    res
}
