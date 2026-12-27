// Test-only integration crate: fixture helpers outside #[test] use unwrap.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use core_manager::geo::{
    GEO_FILE_NAMES, GEO_PROVENANCE_FILE, GeoCommitHooks, GeoError, GeoFileDigest, GeoProvenance,
    NoopGeoHooks, baseline_geo_pins, commit_geo_bundle, read_current_verified_geo_provenance,
    read_verified_provenance, restore_geo_bundle, validate_geo_bytes,
};

fn make_geo_bytes(name: &str, seed: u8) -> Vec<u8> {
    let len = 16 * 1024usize;
    let mut out = Vec::with_capacity(len);
    let mut state = u32::from(seed).wrapping_add(17);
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

fn make_prov(bundle: &[(String, Vec<u8>); 3], commit_hex: &str) -> GeoProvenance {
    GeoProvenance {
        schema_version: 1,
        commit_sha: commit_hex.to_owned(),
        source_label: "test-fixture".to_owned(),
        release_id: Some(42),
        asset_ids: vec![11, 12, 13],
        applied_at_unix: 1_700_000_000,
        files: bundle
            .iter()
            .map(|(n, b)| GeoFileDigest::from_bytes(n, b))
            .collect(),
    }
}

fn assert_no_tmp_files(dir: &Path) {
    let leftovers: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
}

#[test]
fn format_checks_match_protobuf_and_mmdb_rules() {
    for name in GEO_FILE_NAMES {
        let bytes = make_geo_bytes(name, 1);
        validate_geo_bytes(name, &bytes).unwrap();
    }
    assert!(core_manager::geo::validate_geo_leaf_name("evil.txt").is_err());
    assert!(validate_geo_bytes("geoip.metadb", &[0u8; 10]).is_err());

    let mut bad_geosite = make_geo_bytes("geosite.dat", 2);
    bad_geosite[0] = 0x08;
    assert!(matches!(
        validate_geo_bytes("geosite.dat", &bad_geosite),
        Err(GeoError::InvalidFormat { .. })
    ));
    let mut overlong_varint = make_geo_bytes("geosite.dat", 2);
    overlong_varint[1] = 0xFF;
    overlong_varint[2] = 0xFF;
    overlong_varint[3] = 0x7F;
    assert!(validate_geo_bytes("geosite.dat", &overlong_varint).is_err());

    let mut no_marker = make_geo_bytes("country.mmdb", 3);
    let m = b"\xab\xcd\xefMaxMind.com";
    let base = no_marker.len() - 512;
    for i in 0..m.len() {
        no_marker[base + i] = 0;
    }
    assert!(validate_geo_bytes("country.mmdb", &no_marker).is_err());
}

#[test]
fn baseline_pins_embed_packaged_core_pins_immutably() {
    let pins = baseline_geo_pins().expect("valid pins");
    assert_eq!(
        pins.release_commit_sha,
        "4f81db400b04d08fc61fe1c525f1cc432fc00fb7"
    );
    assert_eq!(pins.release_branch, "release");
    assert_eq!(pins.files.len(), 3);
    assert_eq!(pins.files[0].name, "geoip.metadb");
}

#[test]
fn commit_and_snapshot_restore_roundtrip_preserves_verified_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core");
    fs::create_dir_all(&dir).unwrap();
    let v1 = make_bundle(1);
    let p1 = make_prov(&v1, &"1".repeat(40));
    commit_geo_bundle(&dir, &v1, &p1, &NoopGeoHooks).unwrap();
    assert_eq!(read_verified_provenance(&dir), Some(p1.clone()));

    let v2 = make_bundle(2);
    let p2 = make_prov(&v2, &"2".repeat(40));
    let snap1 = core_manager::geo::GeoBundleSnapshot::capture(&dir).unwrap();
    commit_geo_bundle(&dir, &v2, &p2, &NoopGeoHooks).unwrap();
    assert_eq!(read_verified_provenance(&dir), Some(p2));
    assert_no_tmp_files(&dir);

    restore_geo_bundle(&dir, &snap1, &NoopGeoHooks).unwrap();
    assert_eq!(read_verified_provenance(&dir), Some(p1));
    assert_no_tmp_files(&dir);
}

struct FailAtRename(usize);

impl GeoCommitHooks for FailAtRename {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == self.0 {
            Err(GeoError::Io {
                operation: "injected failure",
                kind: std::io::ErrorKind::PermissionDenied,
            })
        } else {
            Ok(())
        }
    }
}

#[test]
fn partial_rename_and_provenance_failures_roll_back_prior_bundle() {
    for fail_index in [0usize, 1, 2, 3] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("core");
        let v1 = make_bundle(10);
        let p1 = make_prov(&v1, &"a".repeat(40));
        commit_geo_bundle(&dir, &v1, &p1, &NoopGeoHooks).unwrap();

        let v2 = make_bundle(20);
        let p2 = make_prov(&v2, &"b".repeat(40));
        let err = commit_geo_bundle(&dir, &v2, &p2, &FailAtRename(fail_index));
        assert!(err.is_err(), "expected failure at {fail_index}");

        for (name, expected) in v1.iter().map(|(n, b)| (n, b)) {
            assert_eq!(
                fs::read(dir.join(name)).unwrap(),
                *expected,
                "mismatch {name}"
            );
        }
        assert_eq!(read_verified_provenance(&dir), Some(p1.clone()));
        assert_no_tmp_files(&dir);
    }
}

#[test]
fn rollback_removes_partially_created_files_when_targets_were_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core");
    let v2 = make_bundle(30);
    let p2 = make_prov(&v2, &"c".repeat(40));
    assert!(commit_geo_bundle(&dir, &v2, &p2, &FailAtRename(2)).is_err());
    for name in GEO_FILE_NAMES {
        assert!(
            !dir.join(name).exists(),
            "{name} should be removed on rollback"
        );
    }
    assert!(!dir.join(GEO_PROVENANCE_FILE).exists());
    assert_no_tmp_files(&dir);
}

#[test]
fn mismatched_provenance_and_tampered_disk_files_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let v1 = make_bundle(40);
    let mut p_wrong = make_prov(&v1, &"d".repeat(40));
    p_wrong.files[0].sha256 = "e".repeat(64);
    assert!(commit_geo_bundle(&dir, &v1, &p_wrong, &NoopGeoHooks).is_err());
    assert!(!dir.join(GEO_FILE_NAMES[0]).exists());

    let p1 = make_prov(&v1, &"d".repeat(40));
    commit_geo_bundle(&dir, &v1, &p1, &NoopGeoHooks).unwrap();
    assert!(read_current_verified_geo_provenance(&dir).is_some());
    let mut tampered = fs::read(dir.join(GEO_FILE_NAMES[1])).unwrap();
    tampered[100] ^= 0xFF;
    fs::write(dir.join(GEO_FILE_NAMES[1]), &tampered).unwrap();
    assert!(read_verified_provenance(&dir).is_none());
    assert!(read_current_verified_geo_provenance(&dir).is_none());
}

#[test]
fn geo_bundle_failure_messages_are_bounded_and_never_lie_about_restoration() {
    use core_manager::geo::{
        BundleRollbackOutcome, CoreRecoveryOutcome, GeoBundleFailure, GeoFailureStage,
    };
    let stages = [
        GeoFailureStage::Precondition,
        GeoFailureStage::Validation,
        GeoFailureStage::QuiesceStop,
        GeoFailureStage::Commit,
        GeoFailureStage::Reload,
        GeoFailureStage::Cancelled,
        GeoFailureStage::CommitTask,
        GeoFailureStage::Unsupported,
    ];
    let rollbacks = [
        BundleRollbackOutcome::Untouched,
        BundleRollbackOutcome::RestoredVerified,
        BundleRollbackOutcome::RestoreFailed {
            remaining_mismatches: 4,
        },
    ];
    let recoveries = [
        CoreRecoveryOutcome::NotAttempted,
        CoreRecoveryOutcome::NotRequired,
        CoreRecoveryOutcome::RestartVerified,
        CoreRecoveryOutcome::RestartFailed,
    ];
    for stage in stages {
        for rollback in rollbacks {
            for recovery in recoveries {
                let f = GeoBundleFailure {
                    stage,
                    rollback,
                    recovery,
                };
                let msg = f.user_message();
                assert!(msg.chars().count() <= 200, "unbounded message: {msg}");
                assert!(
                    !msg.contains("://") && !msg.contains("C:\\"),
                    "leaked path/url: {msg}"
                );
                match rollback {
                    BundleRollbackOutcome::RestoreFailed { .. } => {
                        assert!(!msg.contains("已恢复原"), "false restored claim: {msg}");
                        assert!(msg.contains("回滚未完成"), "{msg}");
                    }
                    BundleRollbackOutcome::RestoredVerified => {
                        assert!(msg.contains("逐字节校验通过"), "{msg}");
                    }
                    BundleRollbackOutcome::Untouched => {
                        assert!(msg.contains("未改动"), "{msg}");
                        assert!(!msg.contains("已恢复原"), "{msg}");
                    }
                }
            }
        }
    }
}

#[test]
fn commit_failure_exposes_structured_rollback_outcome() {
    use core_manager::geo::{BundleRollbackOutcome, GeoCommitHooks};
    struct BadRb;
    impl GeoCommitHooks for BadRb {
        fn before_rename(&self, i: usize) -> Result<(), core_manager::geo::GeoError> {
            if i == 1 {
                Err(core_manager::geo::GeoError::InvalidProvenance(
                    "injected commit stop",
                ))
            } else {
                Ok(())
            }
        }
        fn before_rollback(&self) -> Result<(), core_manager::geo::GeoError> {
            Err(core_manager::geo::GeoError::InvalidProvenance(
                "injected rollback stop",
            ))
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("core");
    let v1 = make_bundle(91);
    let p1 = make_prov(&v1, &"9".repeat(40));
    commit_geo_bundle(&dir, &v1, &p1, &NoopGeoHooks).unwrap();
    let v2 = make_bundle(92);
    let p2 = make_prov(&v2, &"8".repeat(40));
    let cf = commit_geo_bundle(&dir, &v2, &p2, &BadRb).unwrap_err();
    assert!(
        matches!(cf.rollback, BundleRollbackOutcome::RestoreFailed { .. }),
        "got {:?}",
        cf.rollback
    );
    assert_eq!(std::fs::read(dir.join(GEO_FILE_NAMES[0])).unwrap(), v2[0].1);
}
