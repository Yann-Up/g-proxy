// Test-only integration crate: fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use core_manager::geo::{
    BundleRollbackOutcome, CoreRecoveryOutcome, GEO_FILE_NAMES, GeoCommitHooks, GeoError,
    GeoFailureStage, GeoFileDigest, GeoProvenance, NoopGeoHooks, read_verified_provenance,
    validate_geo_bytes,
};
use service_host::geo_update::{
    GeoQuiesceControl, apply_verified_files_transaction, geo_status_from_dir,
    read_and_verify_user_staging,
};
use service_host::{HostOptions, ServiceHost};
use service_ipc::{
    ApplyGeoUpdateCommand, ApplyGeoUpdateResult, GeoStatusResult, GeoUpdateFileSpec,
    ServiceCommand, ServiceErrorCode, ServiceRequest, ServiceResult,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn make_geo_bytes(name: &str, seed: u8) -> Vec<u8> {
    let len = 16 * 1024usize;
    let mut out = Vec::with_capacity(len);
    let mut state = u32::from(seed).wrapping_add(99);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    if name == "geosite.dat" {
        out[0] = 0x0A;
        out[1] = 0x20;
        out[2] = 0x08;
        out[3] = 0x01;
    } else {
        let marker = b"\xab\xcd\xefMaxMind.com";
        let at = len - 512;
        out[at..at + marker.len()].copy_from_slice(marker);
    }
    out
}

fn make_bundle(seed: u8) -> [(String, Vec<u8>); 3] {
    GEO_FILE_NAMES.map(|name| (name.to_owned(), make_geo_bytes(name, seed)))
}

fn make_prov(bundle: &[(String, Vec<u8>); 3], commit_char: char) -> GeoProvenance {
    GeoProvenance {
        schema_version: 1,
        commit_sha: commit_char.to_string().repeat(40),
        source_label: "github-meta-rules-dat".to_owned(),
        release_id: Some(700),
        asset_ids: vec![1000, 1001, 1002],
        applied_at_unix: 1_800_000_000,
        files: bundle
            .iter()
            .map(|(n, b)| GeoFileDigest::from_bytes(n, b))
            .collect(),
    }
}

fn write_staging_dir(
    root: &Path,
    op_id: Uuid,
    bundle: &[(String, Vec<u8>); 3],
) -> (PathBuf, String) {
    let staging = root
        .join("user-staging")
        .join("geo-update-staging")
        .join(op_id.simple().to_string());
    fs::create_dir_all(&staging).unwrap();
    for (name, bytes) in bundle {
        fs::write(staging.join(name), bytes).unwrap();
    }
    (staging.clone(), staging.to_string_lossy().into_owned())
}

fn make_cmd(
    op_id: Uuid,
    op_seq: u64,
    staging_dir: &str,
    bundle: &[(String, Vec<u8>); 3],
    commit_char: char,
) -> ApplyGeoUpdateCommand {
    ApplyGeoUpdateCommand {
        operation_id: op_id,
        op_seq,
        expected_core_generation: None,
        staging_dir: staging_dir.to_owned(),
        commit_sha: commit_char.to_string().repeat(40),
        release_id: 700,
        asset_ids: vec![1000, 1001, 1002],
        files: bundle
            .iter()
            .map(|(name, bytes)| GeoUpdateFileSpec {
                name: name.clone(),
                sha256: core_manager::geo::sha256_hex(bytes),
                size: bytes.len() as u64,
            })
            .collect(),
    }
}

#[test]
fn staging_reverification_blocks_tamper_size_format_and_junction() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle = make_bundle(1);
    let op_id = Uuid::new_v4();
    let (_dir, path_str) = write_staging_dir(tmp.path(), op_id, &bundle);
    let cmd = make_cmd(op_id, 1, &path_str, &bundle, 'a');
    let verified = read_and_verify_user_staging(&cmd).unwrap();
    assert_eq!(verified[0].1, bundle[0].1);

    // Tamper content with identical length after UI computed hash.
    let mut tampered = bundle[0].1.clone();
    tampered[77] ^= 0xFF;
    fs::write(Path::new(&path_str).join("geoip.metadb"), &tampered).unwrap();
    let err = read_and_verify_user_staging(&cmd).unwrap_err();
    assert_eq!(err.code, ServiceErrorCode::InvalidRequest);

    // Mismatched size on disk.
    fs::write(Path::new(&path_str).join("geoip.metadb"), b"short").unwrap();
    assert!(read_and_verify_user_staging(&cmd).is_err());

    // Valid sha256+size for invalid format bytes in spec -> format check catches it.
    let mut bad_format = make_geo_bytes("country.mmdb", 5);
    let at = bad_format.len() - 512;
    for b in &mut bad_format[at..at + 14] {
        *b = 0;
    }
    assert!(validate_geo_bytes("country.mmdb", &bad_format).is_err());
    let mut bundle_bad_fmt = make_bundle(1);
    bundle_bad_fmt[2].1 = bad_format;
    let op_bad = Uuid::new_v4();
    let (_d2, p2) = write_staging_dir(tmp.path(), op_bad, &bundle_bad_fmt);
    let cmd_bad = make_cmd(op_bad, 1, &p2, &bundle_bad_fmt, 'a');
    assert!(read_and_verify_user_staging(&cmd_bad).is_err());

    // Directory junction reparse point in staging path is rejected.
    let real_target = tmp.path().join("real-staging-target");
    fs::create_dir_all(real_target.join("sub")).unwrap();
    let jroot = tmp.path().join("jroot");
    fs::create_dir_all(&jroot).unwrap();
    let link_parent = jroot.join("geo-update-staging");
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link_parent)
        .arg(&real_target)
        .output()
        .expect("mklink spawn")
        .status;
    assert!(status.success(), "mklink /J failed");

    let op_j = Uuid::new_v4();
    let leaf_dir = real_target.join(op_j.simple().to_string());
    fs::create_dir_all(&leaf_dir).unwrap();
    for (name, bytes) in &bundle {
        fs::write(leaf_dir.join(name), bytes).unwrap();
    }
    let junction_staging = jroot
        .join("geo-update-staging")
        .join(op_j.simple().to_string());
    let j_str = junction_staging.to_string_lossy().into_owned();
    let j_cmd = make_cmd(op_j, 1, &j_str, &bundle, 'a');
    let err = read_and_verify_user_staging(&j_cmd).unwrap_err();
    assert_eq!(err.code, ServiceErrorCode::InvalidPath);
}

#[tokio::test]
async fn transaction_quiesces_core_and_commits_then_restarts_only_after_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core-home");
    fs::create_dir_all(&dir).unwrap();
    let v1 = make_bundle(10);
    let p1 = make_prov(&v1, '1');
    service_host::geo_update::apply_verified_files_transaction(
        &dir,
        false,
        p1,
        v1.clone(),
        GeoQuiesceControl {
            was_running: false,
            stop_core: || async { panic!("must not stop stopped core") },
            restart_core: || async { panic!("must not restart stopped core") },
        },
        Arc::new(NoopGeoHooks),
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let v2 = make_bundle(20);
    let p2 = make_prov(&v2, '2');
    let stop_ev = events.clone();
    let restart_ev = events.clone();
    let dir_check = dir.clone();
    let v2_expected = v2.clone();
    let out = apply_verified_files_transaction(
        &dir,
        false,
        p2.clone(),
        v2,
        GeoQuiesceControl {
            was_running: true,
            stop_core: move || async move {
                stop_ev.lock().unwrap().push("stop");
                true
            },
            restart_core: move || {
                let ev = restart_ev.clone();
                let check_dir = dir_check.clone();
                let expected = v2_expected.clone();
                async move {
                    for (name, bytes) in &expected {
                        if fs::read(check_dir.join(name)).unwrap() != *bytes {
                            return false;
                        }
                    }
                    ev.lock().unwrap().push("restart");
                    true
                }
            },
        },
        Arc::new(NoopGeoHooks),
        CancellationToken::new(),
    )
    .await
    .expect("new version should apply and reload");
    assert!(out.updated && out.reloaded);
    assert_eq!(events.lock().unwrap().as_slice(), ["stop", "restart"]);
    assert_eq!(read_verified_provenance(&dir), Some(p2));
}

#[tokio::test]
async fn reload_failure_rolls_back_prior_bundle_and_recovers_core() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core-home");
    let v1 = make_bundle(30);
    let p1 = make_prov(&v1, '3');
    commit_v1(&dir, &v1, &p1);

    let v2 = make_bundle(40);
    let p2 = make_prov(&v2, '4');
    let restart_calls = Arc::new(AtomicUsize::new(0));
    let rc = restart_calls.clone();
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let sc = stop_calls.clone();

    let err = apply_verified_files_transaction(
        &dir,
        false,
        p2,
        v2,
        GeoQuiesceControl {
            was_running: true,
            stop_core: move || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                true
            },
            restart_core: move || {
                let n = rc.fetch_add(1, Ordering::SeqCst) + 1;
                async move { n != 1 }
            },
        },
        Arc::new(NoopGeoHooks),
        CancellationToken::new(),
    )
    .await
    .unwrap_err();

    assert_eq!(err.stage, GeoFailureStage::Reload);
    assert_eq!(err.rollback, BundleRollbackOutcome::RestoredVerified);
    assert_eq!(err.recovery, CoreRecoveryOutcome::RestartVerified);
    assert!(err.user_message().contains("逐字节校验通过"), "{err}");
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(restart_calls.load(Ordering::SeqCst), 2);
    assert_eq!(read_verified_provenance(&dir), Some(p1.clone()));
    for (name, bytes) in &v1 {
        assert_eq!(fs::read(dir.join(name)).unwrap(), *bytes);
    }
    let status = geo_status_from_dir(&dir);
    status.validate().unwrap();
    assert_eq!(status.commit_sha.as_deref(), Some(p1.commit_sha.as_str()));
}

struct FailRename(usize);
impl GeoCommitHooks for FailRename {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == self.0 {
            Err(GeoError::Io {
                operation: "injected rename failure",
                kind: std::io::ErrorKind::PermissionDenied,
            })
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn partial_write_failure_rolls_back_and_recovers_previous_core() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core-home");
    let v1 = make_bundle(50);
    let p1 = make_prov(&v1, '5');
    commit_v1(&dir, &v1, &p1);
    let v2 = make_bundle(60);
    let p2 = make_prov(&v2, '6');

    let restarts = Arc::new(AtomicUsize::new(0));
    let r2 = restarts.clone();
    let err = apply_verified_files_transaction(
        &dir,
        false,
        p2,
        v2,
        GeoQuiesceControl {
            was_running: true,
            stop_core: || async { true },
            restart_core: move || {
                r2.fetch_add(1, Ordering::SeqCst);
                async { true }
            },
        },
        Arc::new(FailRename(2)),
        CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.stage, GeoFailureStage::Commit);
    assert_eq!(err.rollback, BundleRollbackOutcome::RestoredVerified);
    assert_eq!(err.recovery, CoreRecoveryOutcome::RestartVerified);
    assert_eq!(
        restarts.load(Ordering::SeqCst),
        1,
        "recovery restart after commit failure"
    );
    assert_eq!(read_verified_provenance(&dir), Some(p1));
    for (name, bytes) in &v1 {
        assert_eq!(fs::read(dir.join(name)).unwrap(), *bytes);
    }
    assert!(
        fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .all(|n| !n.ends_with(".tmp"))
    );
}

struct FailCommitAndRollback;

impl GeoCommitHooks for FailCommitAndRollback {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 1 {
            return Err(GeoError::Io {
                operation: "injected partial commit failure",
                kind: std::io::ErrorKind::PermissionDenied,
            });
        }
        Ok(())
    }

    fn before_rollback(&self) -> Result<(), GeoError> {
        Err(GeoError::Io {
            operation: "injected rollback failure",
            kind: std::io::ErrorKind::PermissionDenied,
        })
    }
}

#[tokio::test]
async fn service_rollback_failure_never_claims_restored_and_distinguishes_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core-home");
    let v1 = make_bundle(61);
    let p1 = make_prov(&v1, '7');
    commit_v1(&dir, &v1, &p1);
    let v2 = make_bundle(62);
    let p2 = make_prov(&v2, '8');

    let err = apply_verified_files_transaction(
        &dir,
        false,
        p2,
        v2.clone(),
        GeoQuiesceControl {
            was_running: true,
            stop_core: || async { true },
            restart_core: || async { true },
        },
        Arc::new(FailCommitAndRollback),
        CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.stage, GeoFailureStage::Commit);
    match err.rollback {
        BundleRollbackOutcome::RestoreFailed {
            remaining_mismatches,
        } => {
            assert!(remaining_mismatches >= 1);
        }
        other => panic!("expected RestoreFailed, got {other:?}"),
    }
    assert_eq!(err.recovery, CoreRecoveryOutcome::RestartVerified);
    let msg = err.user_message();
    assert!(
        !msg.contains("已恢复原 Geo 文件"),
        "false restored claim: {msg}"
    );
    assert!(msg.contains("回滚未完成"), "{msg}");
    assert!(msg.contains("内核已重启"), "{msg}");
    assert_eq!(fs::read(dir.join("geoip.metadb")).unwrap(), v2[0].1);

    // Reload failure with BOTH rollback failure and recovery restart failure -> both surfaced distinctly.
    let err2 = apply_verified_files_transaction(
        &dir,
        false,
        make_prov(&v2, '9'),
        v2.clone(),
        GeoQuiesceControl {
            was_running: true,
            stop_core: || async { true },
            restart_core: || async { false },
        },
        Arc::new(FailRollbackOnly),
        CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err2.stage, GeoFailureStage::Reload);
    assert!(matches!(
        err2.rollback,
        BundleRollbackOutcome::RestoreFailed { .. }
    ));
    assert_eq!(err2.recovery, CoreRecoveryOutcome::RestartFailed);
    let msg2 = err2.user_message();
    assert!(!msg2.contains("已恢复原 Geo 文件"), "{msg2}");
    assert!(msg2.contains("回滚未完成"), "{msg2}");
    assert!(msg2.contains("内核恢复重启失败"), "{msg2}");
}

struct FailRollbackOnly;
impl GeoCommitHooks for FailRollbackOnly {
    fn before_rollback(&self) -> Result<(), GeoError> {
        Err(GeoError::Io {
            operation: "injected rollback failure during reload failure",
            kind: std::io::ErrorKind::PermissionDenied,
        })
    }
}

struct CancelMidCommitHook {
    token: CancellationToken,
}
impl GeoCommitHooks for CancelMidCommitHook {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 2 {
            self.token.cancel();
        }
        Ok(())
    }
}

#[tokio::test]
async fn service_cancellation_rollback_and_recovery_outcomes_are_structured() {
    // Case A: cancel mid-commit -> files restored byte-verified, recovery restart fails.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core-home");
    let v1 = make_bundle(71);
    let p1 = make_prov(&v1, 'c');
    commit_v1(&dir, &v1, &p1);
    let v2 = make_bundle(72);
    let p2 = make_prov(&v2, 'd');
    let token = CancellationToken::new();
    let hook = Arc::new(CancelMidCommitHook {
        token: token.clone(),
    });
    let err = apply_verified_files_transaction(
        &dir,
        false,
        p2,
        v2,
        GeoQuiesceControl {
            was_running: true,
            stop_core: || async { true },
            restart_core: || async { false },
        },
        hook,
        token,
    )
    .await
    .unwrap_err();
    assert_eq!(err.stage, GeoFailureStage::Cancelled);
    assert_eq!(err.rollback, BundleRollbackOutcome::RestoredVerified);
    assert_eq!(err.recovery, CoreRecoveryOutcome::RestartFailed);
    for (name, bytes) in &v1 {
        assert_eq!(fs::read(dir.join(name)).unwrap(), *bytes);
    }
    let msg = err.user_message();
    assert!(
        msg.contains("逐字节校验通过") && msg.contains("内核恢复重启失败"),
        "{msg}"
    );

    // Case B: pre-cancelled token -> Cancelled + Untouched + NotAttempted, core never stopped.
    let tmp2 = tempfile::tempdir().unwrap();
    let dir2 = tmp2.path().join("core-home");
    commit_v1(&dir2, &v1, &p1);
    let token2 = CancellationToken::new();
    token2.cancel();
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let sc = stop_calls.clone();
    let err2 = apply_verified_files_transaction(
        &dir2,
        false,
        make_prov(&make_bundle(73), 'e'),
        make_bundle(73),
        GeoQuiesceControl {
            was_running: true,
            stop_core: move || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                true
            },
            restart_core: || async { true },
        },
        Arc::new(NoopGeoHooks),
        token2,
    )
    .await
    .unwrap_err();
    assert_eq!(err2.stage, GeoFailureStage::Cancelled);
    assert_eq!(err2.rollback, BundleRollbackOutcome::Untouched);
    assert_eq!(err2.recovery, CoreRecoveryOutcome::NotAttempted);
    assert_eq!(
        stop_calls.load(Ordering::SeqCst),
        0,
        "pre-cancelled op must not quiesce core"
    );
    assert_eq!(read_verified_provenance(&dir2), Some(p1));
}

fn commit_v1(dir: &Path, bundle: &[(String, Vec<u8>); 3], prov: &GeoProvenance) {
    core_manager::geo::commit_geo_bundle(dir, bundle, prov, &NoopGeoHooks).unwrap();
}

async fn open_test_host(tmp: &Path) -> ServiceHost {
    let core = tmp.join("absent-mihomo.exe");
    let opts = HostOptions::for_testing(
        tmp.join("service-data"),
        core,
        format!(r"\\.\pipe\gpui-geo-test-{}", Uuid::new_v4().simple()),
        "S-1-5-21-1000-2000-3000-1001",
    )
    .with_force_tun(false);
    ServiceHost::open(opts).await.unwrap()
}

#[tokio::test]
async fn service_host_ipc_applies_status_noop_and_rejects_stale_generation_and_tamper() {
    let tmp = tempfile::tempdir().unwrap();
    let host = open_test_host(tmp.path()).await;

    let bundle = make_bundle(70);
    let stale_op_id = Uuid::new_v4();
    let (_sd0, sdir0) = write_staging_dir(tmp.path(), stale_op_id, &bundle);
    let mut stale_cmd = make_cmd(stale_op_id, 1, &sdir0, &bundle, '7');
    stale_cmd.expected_core_generation = Some(Uuid::new_v4());
    let stale_resp = host
        .handle_request(ServiceRequest::new(ServiceCommand::ApplyGeoUpdate(
            stale_cmd.clone(),
        )))
        .await;
    let stale_err = stale_resp.into_result().unwrap_err();
    assert_eq!(stale_err.code, ServiceErrorCode::CoreGenerationMismatch);
    assert!(!host.paths().core_home_dir.join(GEO_FILE_NAMES[0]).exists());

    // Valid stopped-core apply: updates files, no restart.
    let op_id = Uuid::new_v4();
    let (_sdir, sdir_str) = write_staging_dir(tmp.path(), op_id, &bundle);
    let mut cmd = make_cmd(op_id, 2, &sdir_str, &bundle, '7');
    cmd.expected_core_generation = None;
    let req = ServiceRequest::new(ServiceCommand::ApplyGeoUpdate(cmd.clone()));
    let resp = host.handle_request(req.clone()).await;
    let result = match resp.into_result().unwrap() {
        ServiceResult::ApplyGeoUpdate(r) => r,
        other => panic!("unexpected result: {other:?}"),
    };
    let expected: ApplyGeoUpdateResult = result.clone();
    expected.validate().unwrap();
    assert!(result.updated && !result.reloaded && !result.core_running);
    for (name, bytes) in &bundle {
        assert_eq!(
            fs::read(host.paths().core_home_dir.join(name)).unwrap(),
            *bytes
        );
    }

    // Replay of identical request_id returns stored result without re-applying.
    let replay = host.handle_request(req).await.into_result().unwrap();
    assert_eq!(replay, ServiceResult::ApplyGeoUpdate(expected));

    // Same-version no-op with new operation_id/op_seq reports updated=false without restart.
    let op2 = Uuid::new_v4();
    let (_d2, p2) = write_staging_dir(tmp.path(), op2, &bundle);
    let cmd2 = make_cmd(op2, 10, &p2, &bundle, '7');
    let res2 = match host
        .handle_request(ServiceRequest::new(ServiceCommand::ApplyGeoUpdate(cmd2)))
        .await
        .into_result()
        .unwrap()
    {
        ServiceResult::ApplyGeoUpdate(r) => r,
        other => panic!("unexpected result: {other:?}"),
    };
    assert!(!res2.updated && !res2.reloaded);

    // Tamper a staged file relative to command spec -> rejected, target bundle intact.
    let op3 = Uuid::new_v4();
    let (d3, p3) = write_staging_dir(tmp.path(), op3, &bundle);
    let cmd3 = make_cmd(op3, 20, &p3, &bundle, '8');
    fs::write(d3.join("geosite.dat"), vec![0x5Au8; 16 * 1024]).unwrap();
    let err = host
        .handle_request(ServiceRequest::new(ServiceCommand::ApplyGeoUpdate(cmd3)))
        .await
        .into_result()
        .unwrap_err();
    assert_eq!(err.code, ServiceErrorCode::InvalidRequest);
    assert_eq!(
        read_verified_provenance(&host.paths().core_home_dir)
            .unwrap()
            .commit_sha,
        '7'.to_string().repeat(40)
    );

    // Query GetGeoStatus through host IPC.
    let gs = match host
        .handle_request(ServiceRequest::new(ServiceCommand::GetGeoStatus {}))
        .await
        .into_result()
        .unwrap()
    {
        ServiceResult::GetGeoStatus(r) => r,
        other => panic!("unexpected result: {other:?}"),
    };
    let gs_expected: GeoStatusResult = gs.clone();
    gs_expected.validate().unwrap();
    let expected_c7 = "7".repeat(40);
    assert_eq!(gs.commit_sha.as_deref(), Some(expected_c7.as_str()));
    assert!(gs.files.iter().all(|f| f.present));

    host.shutdown_for_service_stop().await.unwrap();
}
