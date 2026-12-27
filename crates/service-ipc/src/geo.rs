//! Strict, bounded IPC DTOs for manual Geo bundle apply and status queries.
//!
//! File bytes never cross IPC frames: callers stage verified files under
//! `<user staging root>/geo-update-staging/<operation_id simple hex>/` and the service
//! re-validates the fixed directory suffix, leaf allowlist and content digests itself.

use std::fmt;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ServiceError, ServiceErrorCode};

pub const GEO_FILE_NAMES: [&str; 3] = ["geoip.metadb", "geosite.dat", "country.mmdb"];
pub const GEO_FILE_MIN_BYTES: u64 = 4096;
pub const GEO_FILE_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_GEO_STAGING_PATH_LEN: usize = 512;
pub const GEO_STAGING_ROOT_LEAF: &str = "geo-update-staging";
pub const MAX_GEO_SOURCE_LABEL_LEN: usize = 128;

pub fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_valid_geo_commit_sha(value: &str) -> bool {
    is_lower_hex(value, 40)
}

pub fn is_valid_geo_sha256(value: &str) -> bool {
    is_lower_hex(value, 64)
}

fn invalid(msg: &'static str) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidRequest, msg)
}

pub fn validate_geo_staging_leaf_shape(
    staging_dir: &str,
    operation_id: Uuid,
) -> Result<(), ServiceError> {
    if staging_dir.is_empty()
        || staging_dir.len() > MAX_GEO_STAGING_PATH_LEN
        || staging_dir.contains('/')
        || staging_dir.ends_with('\\')
        || staging_dir.starts_with("\\\\")
        || staging_dir.starts_with("\\\\?\\")
        || staging_dir.chars().any(char::is_control)
        || staging_dir
            .as_bytes()
            .get(2..)
            .is_some_and(|tail| tail.contains(&b':'))
    {
        return Err(invalid("staging_dir is not a bounded Windows disk path"));
    }
    let path = Path::new(staging_dir);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || !matches!(
            path.components().next(),
            Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_))
        )
    {
        return Err(invalid(
            "staging_dir must be an absolute drive-letter disk path",
        ));
    }
    let leaf_ok = path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|leaf| leaf == operation_id.simple().to_string());
    let parent_ok = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case(GEO_STAGING_ROOT_LEAF));
    if !leaf_ok || !parent_ok {
        return Err(invalid(
            "staging_dir must end with geo-update-staging/<operation_id hex>",
        ));
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoUpdateFileSpec {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

impl fmt::Debug for GeoUpdateFileSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeoUpdateFileSpec")
            .field("name", &self.name)
            .field("sha256", &self.sha256)
            .field("size", &self.size)
            .finish()
    }
}

impl GeoUpdateFileSpec {
    pub fn validate(&self, expected_name: &str) -> Result<(), ServiceError> {
        if self.name != expected_name {
            return Err(invalid("Geo file leaf name is not in canonical allowlist"));
        }
        if !is_valid_geo_sha256(&self.sha256) {
            return Err(invalid(
                "Geo file sha256 must be 64 lowercase hex characters",
            ));
        }
        if !(GEO_FILE_MIN_BYTES..=GEO_FILE_MAX_BYTES).contains(&self.size) {
            return Err(invalid("Geo file size is outside the bounded range"));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyGeoUpdateCommand {
    pub operation_id: Uuid,
    pub op_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_core_generation: Option<Uuid>,
    pub staging_dir: String,
    pub commit_sha: String,
    pub release_id: u64,
    pub asset_ids: Vec<u64>,
    pub files: Vec<GeoUpdateFileSpec>,
}

impl ApplyGeoUpdateCommand {
    pub fn validate(&self) -> Result<(), ServiceError> {
        validate_geo_staging_leaf_shape(&self.staging_dir, self.operation_id)?;
        if !is_valid_geo_commit_sha(&self.commit_sha) {
            return Err(invalid("commit_sha must be a 40-character hex commit SHA"));
        }
        if self.release_id == 0 {
            return Err(invalid("release_id must be > 0"));
        }
        if self.asset_ids.len() != GEO_FILE_NAMES.len() || self.asset_ids.contains(&0) {
            return Err(invalid("asset_ids must contain exactly three non-zero ids"));
        }
        if self.files.len() != GEO_FILE_NAMES.len() {
            return Err(invalid("apply_geo_update requires exactly three Geo files"));
        }
        for (spec, expected) in self.files.iter().zip(GEO_FILE_NAMES.iter()) {
            spec.validate(expected)?;
        }
        Ok(())
    }
}

impl fmt::Debug for ApplyGeoUpdateCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyGeoUpdateCommand")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("expected_core_generation", &self.expected_core_generation)
            .field("staging_dir_len", &self.staging_dir.len())
            .field("commit_sha", &self.commit_sha)
            .field("files", &self.files)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyGeoUpdateResult {
    pub commit_sha: String,
    pub updated: bool,
    pub reloaded: bool,
    pub core_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_generation: Option<Uuid>,
}

impl ApplyGeoUpdateResult {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if !is_valid_geo_commit_sha(&self.commit_sha) {
            return Err(invalid(
                "result commit_sha must be 40 lowercase hex characters",
            ));
        }
        if self.reloaded && !self.updated {
            return Err(invalid("result reloaded=true requires updated=true"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoFileStatusEntry {
    pub name: String,
    pub present: bool,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoStatusResult {
    pub commit_sha: Option<String>,
    pub source_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_at_unix: Option<u64>,
    pub files: Vec<GeoFileStatusEntry>,
}

impl GeoStatusResult {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.files.len() != GEO_FILE_NAMES.len() {
            return Err(invalid("geo status must report exactly three files"));
        }
        for (entry, expected) in self.files.iter().zip(GEO_FILE_NAMES.iter()) {
            if entry.name != *expected {
                return Err(invalid(
                    "geo status file leaf is not in canonical allowlist",
                ));
            }
            if !entry.present && entry.bytes != 0 {
                return Err(invalid("missing geo file must report zero bytes"));
            }
        }
        if let Some(commit) = &self.commit_sha
            && !is_valid_geo_commit_sha(commit)
        {
            return Err(invalid("geo status commit_sha is invalid"));
        }
        if self.source_label.is_empty()
            || self.source_label.len() > MAX_GEO_SOURCE_LABEL_LEN
            || self.source_label.chars().any(char::is_control)
            || self.source_label.contains("://")
        {
            return Err(invalid("geo status source_label is invalid"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServiceCommand, ServiceRequest, decode_request_payload, encode_request_payload};

    fn valid_cmd(op_id: Uuid) -> ApplyGeoUpdateCommand {
        ApplyGeoUpdateCommand {
            operation_id: op_id,
            op_seq: 3,
            expected_core_generation: None,
            staging_dir: format!(
                r"C:\Users\alice\AppData\Local\gpui-proxy\geo-update-staging\{}",
                op_id.simple()
            ),
            commit_sha: "4f81db400b04d08fc61fe1c525f1cc432fc00fb7".to_string(),
            release_id: 700,
            asset_ids: vec![1000, 1001, 1002],
            files: GEO_FILE_NAMES
                .iter()
                .map(|name| GeoUpdateFileSpec {
                    name: (*name).to_owned(),
                    sha256: "b".repeat(64),
                    size: 8192,
                })
                .collect(),
        }
    }

    #[test]
    fn apply_geo_update_validates_path_leaf_hashes_and_order() {
        let op_id = Uuid::new_v4();
        let good = valid_cmd(op_id);
        good.validate().unwrap();
        let encoded = serde_json::to_string(&good).unwrap();
        assert!(encoded.contains("geo-update-staging"));

        let mut bad_leaf = good.clone();
        bad_leaf.files[0].name = "../evil".to_owned();
        assert!(bad_leaf.validate().is_err());

        let mut bad_order = good.clone();
        bad_order.files.swap(0, 1);
        assert!(bad_order.validate().is_err());

        let mut bad_unc = good.clone();
        bad_unc.staging_dir = format!(
            "{}geo-update-staging\\{}",
            r"\\server\share\",
            op_id.simple()
        );
        assert!(bad_unc.validate().is_err());

        let mut bad_leaf_dir = good.clone();
        bad_leaf_dir.staging_dir = r"C:\geo-update-staging\..\escape".to_owned();
        assert!(bad_leaf_dir.validate().is_err());

        let mut wrong_op_dir = good.clone();
        wrong_op_dir.staging_dir = format!(r"C:\geo-update-staging\{}", Uuid::new_v4().simple());
        assert!(wrong_op_dir.validate().is_err());

        let mut upper_sha = good.clone();
        upper_sha.files[0].sha256 = "A".repeat(64);
        assert!(upper_sha.validate().is_err());

        let mut big_size = good.clone();
        big_size.files[0].size = GEO_FILE_MAX_BYTES + 1;
        assert!(big_size.validate().is_err());
    }

    #[test]
    fn debug_redacts_full_user_staging_path_and_frame_roundtrips_canonically() {
        let op_id = Uuid::new_v4();
        let cmd = valid_cmd(op_id);
        let dbg = format!("{cmd:?}");
        assert!(!dbg.contains(r"Users\alice"), "leaked user path: {dbg}");
        assert!(dbg.contains("staging_dir_len"));

        let req = ServiceRequest::new(ServiceCommand::ApplyGeoUpdate(cmd));
        let payload = encode_request_payload(&req).unwrap();
        assert!(payload.len() < crate::MAX_NORMAL_FRAME_BYTES);
        let decoded = decode_request_payload(&payload).unwrap();
        assert_eq!(decoded, req);

        let query = ServiceRequest::new(ServiceCommand::GetGeoStatus {});
        let qp = encode_request_payload(&query).unwrap();
        assert_eq!(decode_request_payload(&qp).unwrap(), query);
    }
}
