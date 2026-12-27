//! Privileged P3 Windows service host (`gpui-proxy-service.exe`, lib crate `service_host`).
//!
//! Implements the SYSTEM-owned mihomo service boundary from design §10.4 and §11 without installing
//! or registering any real service:
//!
//! - Fixed service core binary and protected `runtime/`, `providers/`, `logs/` roots; service-owned
//!   32-byte mihomo secret in `runtime/secret` (never serialized onto IPC, UI files, or unredacted logs).
//! - Secured named-pipe server built on `platform::privilege::create_service_pipe_server` (protected
//!   DACL for authorized SID + Administrators, `PIPE_REJECT_REMOTE_CLIENTS`) plus client process token
//!   SID checks and bounded concurrent client connections. Uses `service-ipc` canonical framing,
//!   route/method/query/body whitelist and 64-entry persisted idempotency journal with high-water marks.
//! - Service-owned core supervisor with Job kill-on-close cleanup, `RuntimeStore` last-known-good
//!   candidate transactions (`Prepare`/`Applying`/`Commit`/`Reject`/`RolledBack` recovery), port retry
//!   and crash backoff recovery driven by persisted `desired_running`. SCM STOP/SHUTDOWN stops the
//!   core gracefully while preserving `desired_running` and recording `last_exit_clean=true`.
//! - TUN/DNS semantic candidates (`compile_service_candidate`) forcing `tun.enable=true`,
//!   `dns.enable=true` and non-empty `dns-hijack`, and rewriting `proxy-providers`/`rule-providers`
//!   `path` fields into isolated protected provider cache files keyed by canonical config hash.
//!
//! Downstream integration notes:
//! - M22 (`ServiceTransport` in `core-api`): connect a `tokio` Windows named-pipe client to
//!   `\\.\pipe\gpui-proxy-service` (or a test pipe returned by `ServiceHost::start_named_pipe_server`),
//!   write canonical `ServiceRequest` frames with `service_ipc::write_request`, read `ServerFrame`s with
//!   `service_ipc::read_server_frame` (timeout per operation, then reconcile via `operation_status` /
//!   `status`). In-flight duplicate `operation_id` returns `ServiceResult::OperationStatus` with state
//!   `InProgress`/`Interrupted`; completed duplicates return the recorded `ServiceResult` or error.
//!   Terminal journal states for `operation_status` are `Committed` (successful `start_core`/`apply_config`),
//!   `Completed` (other successes), `Rejected` (rejected `apply_config` candidate), `Failed`, `RolledBack`
//!   (startup/crash LKG recovery), `Interrupted` (non-pending op cut off by service restart), or `NotFound`.
//!   Rejected/failed commands also return an error envelope (`RouteDenied`/`MethodDenied`/`AlreadyRunning`/
//!   `StaleOperation`/`IdempotencyConflict`/`CoreGenerationMismatch`/`InvalidRequest`/`Internal` etc.); route
//!   or schema denials carry the matching `request_id` and leave the pipe connection open, while framing
//!   violations close it after an error frame. If terminal journal completion cannot be persisted,
//!   callers receive an `Internal` reconciliation error (never hidden success); a follow-up terminal
//!   `Failed` record is persisted when possible so `operation_status` reconciles deterministically;
//!   if both writes fail, the error envelope and `status.last_error` still surface the failure and a
//!   later restart marks the entry `Interrupted`. Manual `restart_core` that exhausts LKG attempts
//!   publishes `Crashed` + `last_error` and persists `desired_running=false` (no lingering
//!   `Restarting` or background loop). Recovery launches only verified active final YAML bytes
//!   (rehosted for loopback port/secret) and never recompiles unverified semantic candidates.
//!   Production ACL validation requires trusted owner (Administrators/SYSTEM) and protected DACL.
//!   `UnsubscribeEventsResult` carries `removed: bool`. `core_request` returns `CoreResponseResult` with
//!   HTTP `status` (including non-2xx) and JSON/text `body`. `core_api::LocalTransport` and `StreamOptions`
//!   are used internally by the service; `ServiceTransport` never receives the secret or `reload_configs`.
//! - M23 (`app-service` host switching): generate semantic candidates with the current profile/source/
//!   Merge/settings and force `tun.enable=true` intent by calling `start_core` on the service (service
//!   also applies TUN/DNS defaults and forced TUN fields itself). On UI exit decide via
//!   `desired_running`/`stop_core` (`service_keep_running_on_ui_exit`). Service status exposes
//!   `core_generation`, `active_config_generation`, actual ports, `pid`, `committed`, `pending`,
//!   `last_operation` and watermarks.
//! - Elevated installer (`gpui-proxy-service-setup.exe`, separate `gpui-proxy-service-setup` crate): install/repair/upgrade/
//!   uninstall writes `ServiceConfigFile` (with pinned `core_sha256` — never null in production) to
//!   `<ProgramData>/gpui-proxy/service/settings.json` with `service_runtime_dacl_sddl` DACL, stages and
//!   places `mihomo.exe` and `gpui-proxy-service.exe` in `<ProgramFiles>/gpui-proxy/service/` with
//!   protected binary ACLs, and registers the quoted OWN_PROCESS service binary path. In production
//!   (`enforce_protected_acl`) the host fails closed when `core_sha256` is unconfigured, always checks
//!   binary ancestor ACLs, and re-verifies binary path/reparse/ACL/SHA-256 immediately before every
//!   core spawn (initial start, restart, crash backoff and LKG recovery).

mod boundary;
pub mod candidate;
pub mod config;
pub mod console;
mod convert;
mod core;
pub mod error;
mod faults;
pub mod geo_update;
pub mod host;
pub mod pipe;
pub mod scm;
mod secret;
pub mod state;
mod streams;
pub mod uwp;

pub use candidate::{
    CandidateCompileInput, CompiledCandidate, DNS_DEFAULT_YAML, TUN_DEFAULT_YAML,
    canonical_provider_cache_hash, compile_service_candidate,
};
pub use config::{
    HostOptions, HostPaths, SERVICE_CONFIG_VERSION, SERVICE_SCM_NAME, ServiceConfigFile,
    load_service_config, save_service_config, service_runtime_acl_policy,
};
pub use error::HostError;
pub use faults::ServiceFaultHooks;
pub use host::ServiceHost;
pub use pipe::{PipeServerConfig, PipeServerHandle, evaluate_client_access, start_pipe_server};
pub use secret::ServiceSecret;
pub use state::PersistedServiceState;

#[cfg(test)]
pub(crate) mod test_uwp_helpers {
    use crate::config::HostOptions;
    use crate::host::ServiceHost;
    use service_ipc::SetUwpLoopbackCommand;
    use uuid::Uuid;

    pub(crate) async fn open_uwp_test_host(tag: &str) -> (tempfile::TempDir, ServiceHost) {
        let tmp = tempfile::tempdir().unwrap();
        let pipe_name = format!(r"\\.\pipe\gpui-proxy-uwp-{tag}-{}", Uuid::new_v4().simple());
        let opts = HostOptions::for_testing(
            tmp.path(),
            std::env::current_exe().unwrap(),
            pipe_name,
            gpui_proxy_platform::current_user_sid().unwrap_or_else(|_| "S-1-5-18".to_string()),
        );
        let host = ServiceHost::open(opts).await.unwrap();
        (tmp, host)
    }

    pub(crate) fn sample_set_cmd(op_seq: u64, sid: &str, enabled: bool) -> SetUwpLoopbackCommand {
        SetUwpLoopbackCommand {
            operation_id: Uuid::new_v4(),
            op_seq,
            app_container_sid: sid.to_string(),
            enabled,
        }
    }
}
