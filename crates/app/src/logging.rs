use std::path::{Path, PathBuf};

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

pub(crate) fn logs_dir_for_root(root: &Path) -> PathBuf {
    root.join("logs")
}

pub(crate) fn init_file_logging(logs_dir: &Path) -> Option<WorkerGuard> {
    if let Err(err) = std::fs::create_dir_all(logs_dir) {
        eprintln!("LOG_DIR_CREATE_FAILED dir={} err={err}", logs_dir.display());
        return None;
    }
    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("app.log")
        .max_log_files(14)
        .build(logs_dir);
    let Ok(appender) = appender else {
        eprintln!("LOG_APPENDER_BUILD_FAILED dir={}", logs_dir.display());
        return None;
    };
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .with_target(true);
    let registry = tracing_subscriber::registry().with(filter).with(fmt_layer);
    if let Err(err) = registry.try_init() {
        eprintln!("TRACING_INIT_SKIPPED: {err}");
        return None;
    }
    Some(guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_dir_is_under_root() {
        assert_eq!(
            logs_dir_for_root(Path::new("data")),
            PathBuf::from("data").join("logs")
        );
    }

    #[test]
    fn init_failure_returns_none_without_writer_thread_leak() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "gpui-proxy-log-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let file_path = dir.join("not-a-directory");
        std::fs::write(&file_path, b"occupied").expect("write blocker file");

        assert!(init_file_logging(&file_path).is_none());
        assert!(file_path.is_file());

        std::fs::remove_dir_all(&dir).expect("cleanup temp dir");
    }

    #[test]
    fn duplicate_global_subscriber_init_drops_worker_guard() {
        let dir = std::env::temp_dir().join(format!("gpui-proxy-log-dup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let first = init_file_logging(&dir);
        let second = init_file_logging(&dir);
        assert!(second.is_none());
        if first.is_some() {
            drop(first);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
