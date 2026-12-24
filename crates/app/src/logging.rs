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
    }
    Some(guard)
}
