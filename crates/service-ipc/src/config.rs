use serde::{Deserialize, Serialize};

pub const SERVICE_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceConfigFile {
    pub version: u32,
    pub authorized_user_sid: String,
    pub service_version: String,
    pub core_sha256: Option<String>,
}

impl Default for ServiceConfigFile {
    fn default() -> Self {
        Self {
            version: SERVICE_CONFIG_VERSION,
            authorized_user_sid: String::new(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            core_sha256: None,
        }
    }
}

impl ServiceConfigFile {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SERVICE_CONFIG_VERSION {
            return Err("unsupported service settings.json version".to_string());
        }
        if !is_strict_sid_string(&self.authorized_user_sid) {
            return Err("authorized_user_sid must be a strict numeric S-1-... SID".to_string());
        }
        if let Some(hash) = self.core_sha256.as_deref()
            && !is_valid_sha256_hex(hash)
        {
            return Err("core_sha256 must be 64 hex characters".to_string());
        }
        Ok(())
    }
}

fn is_strict_sid_string(sid: &str) -> bool {
    if sid.len() > 128 {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(authority) = parts.next() else {
        return false;
    };
    if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let subauths: Vec<&str> = parts.collect();
    if subauths.is_empty() {
        return false;
    }
    subauths.iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
            && part.parse::<u32>().is_ok()
    })
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
