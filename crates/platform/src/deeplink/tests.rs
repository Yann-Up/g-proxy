use std::collections::{BTreeMap, BTreeSet};
use windows_sys::Win32::System::Registry::REG_SZ;

use super::*;

#[test]
fn parses_valid_clash_install_config_link() {
    let link = "clash://install-config?url=https%3A%2F%2Fsub.example.test%2Fapi%2Fv1%2Fclient%3Ftoken%3Dabc123";
    let parsed = parse_clash_deep_link(link).unwrap();
    assert_eq!(
        parsed,
        "https://sub.example.test/api/v1/client?token=abc123"
    );
    assert!(
        parse_clash_deep_link("CLASH://install-config?url=https%3A%2F%2Fexample.invalid%2Fsub")
            .is_ok()
    );
}

#[test]
fn rejects_non_clash_or_non_install_config_targets() {
    for bad in [
        "https://install-config?url=https%3A%2F%2Fexample.invalid",
        "clash://other?url=https%3A%2F%2Fexample.invalid",
        "clash://install-config/extra?url=https%3A%2F%2Fexample.invalid",
        "clash://install-config/?url=https%3A%2F%2Fexample.invalid",
        "clash://user@install-config?url=https%3A%2F%2Fexample.invalid",
        "clash://install-config:8080?url=https%3A%2F%2Fexample.invalid",
        "clash://install-config?url=https%3A%2F%2Fexample.invalid#frag",
    ] {
        assert!(
            parse_clash_deep_link(bad).is_err(),
            "expected rejection for {bad}"
        );
    }
}

#[test]
fn rejects_duplicate_unknown_or_missing_query_params() {
    for bad in [
        "clash://install-config",
        "clash://install-config?foo=1",
        "clash://install-config?url=https%3A%2F%2Fexample.invalid&url=https%3A%2F%2Fexample.invalid",
        "clash://install-config?url=https%3A%2F%2Fexample.invalid&extra=1",
        "clash://install-config?url=",
    ] {
        assert_eq!(
            parse_clash_deep_link(bad),
            Err(DeepLinkError::InvalidQuery),
            "unexpected error for {bad}"
        );
    }
}

#[test]
fn enforces_subscription_scheme_credentials_and_length_limits() {
    for bad in [
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
        "ftp://example.invalid/sub",
        "http://user:pass@example.invalid/sub",
        "https://example.invalid/has space",
        "https://example.invalid\\@evil.test",
    ] {
        let encoded = url::form_urlencoded::byte_serialize(bad.as_bytes()).collect::<String>();
        let link = format!("clash://install-config?url={encoded}");
        assert!(
            parse_clash_deep_link(&link).is_err(),
            "expected rejection for {bad}"
        );
    }

    let exact_len_url = format!(
        "https://example.invalid/{}",
        "a".repeat(MAX_SUBSCRIPTION_URL_LEN - "https://example.invalid/".len())
    );
    assert_eq!(exact_len_url.len(), MAX_SUBSCRIPTION_URL_LEN);
    assert_eq!(validate_subscription_url(&exact_len_url), Ok(()));
    let too_long_url = format!("{exact_len_url}a");
    assert!(matches!(
        validate_subscription_url(&too_long_url),
        Err(DeepLinkError::UrlTooLong { .. })
    ));
    let encoded_too_long =
        url::form_urlencoded::byte_serialize(too_long_url.as_bytes()).collect::<String>();
    let link = format!("clash://install-config?url={encoded_too_long}");
    assert!(matches!(
        parse_clash_deep_link(&link),
        Err(DeepLinkError::UrlTooLong { .. })
    ));

    let huge = "a".repeat(MAX_DEEP_LINK_LEN + 1);
    assert!(matches!(
        parse_clash_deep_link(&huge),
        Err(DeepLinkError::DeepLinkTooLong { .. })
    ));
}

#[test]
fn rejects_control_chars_even_if_url_parser_would_strip_them() {
    assert_eq!(
        parse_clash_deep_link("clash://install-config?url=https%3A%2F%2Fexample.invalid%0D%0A"),
        Err(DeepLinkError::ForbiddenCharacters)
    );
    assert_eq!(
        parse_clash_deep_link(" clash://install-config?url=https%3A%2F%2Fexample.invalid"),
        Err(DeepLinkError::ForbiddenCharacters)
    );
}

#[test]
fn extracts_single_deep_link_from_args() {
    let args = vec![
        "--flag".to_string(),
        "clash://install-config?url=https%3A%2F%2Fexample.invalid%2Fsub".to_string(),
    ];
    assert_eq!(
        extract_deep_link_from_args(&args).unwrap(),
        Some("https://example.invalid/sub".to_string())
    );
    assert_eq!(
        extract_deep_link_from_args(["--other".to_string()]).unwrap(),
        None
    );
    assert!(
        extract_deep_link_from_args([
            "clash://install-config?url=https%3A%2F%2Fexample.invalid%2Fa",
            "clash://install-config?url=https%3A%2F%2Fexample.invalid%2Fb",
        ])
        .is_err()
    );
}

#[test]
fn protocol_command_quotes_exe_and_placeholder() {
    let cmd = format_protocol_command(Path::new(r"C:\My Apps\gpui-proxy\gpui-proxy.exe")).unwrap();
    assert_eq!(cmd, r#""C:\My Apps\gpui-proxy\gpui-proxy.exe" "%1""#);
    assert_eq!(
        redacted_url_summary("https://example.invalid:8443/secret/path?token=abc"),
        "https://example.invalid:8443 (redacted)"
    );
}

#[derive(Default)]
struct MemoryDeepLinkBackend {
    keys: BTreeSet<String>,
    values: BTreeMap<(String, String), DeepLinkValue>,
}

impl MemoryDeepLinkBackend {
    fn norm_key(subkey: &str) -> String {
        subkey.to_ascii_lowercase()
    }

    fn insert_hierarchy(&mut self, subkey: &str) {
        let parts: Vec<&str> = subkey.split('\\').collect();
        let mut prefix = String::new();
        for part in parts {
            if !prefix.is_empty() {
                prefix.push('\\');
            }
            prefix.push_str(part);
            self.keys.insert(Self::norm_key(&prefix));
        }
    }

    fn put_sz(&mut self, subkey: &str, name: &str, data: &str) {
        self.insert_hierarchy(subkey);
        self.values.insert(
            (Self::norm_key(subkey), name.to_ascii_lowercase()),
            DeepLinkValue {
                reg_type: REG_SZ,
                data: data.to_string(),
            },
        );
    }

    fn has_subkeys(&self, key: &str) -> bool {
        let prefix = format!("{key}\\");
        self.keys
            .iter()
            .any(|other| other != key && other.starts_with(&prefix))
    }

    fn raw_reg_delete_key_w(&mut self, subkey: &str) -> bool {
        let key = Self::norm_key(subkey);
        if !self.keys.contains(&key) || self.has_subkeys(&key) {
            return false;
        }
        self.values.retain(|(k, _), _| k != &key);
        self.keys.remove(&key);
        true
    }

    fn key_exists(&self, subkey: &str) -> bool {
        self.keys.contains(&Self::norm_key(subkey))
    }
}

impl DeepLinkBackend for MemoryDeepLinkBackend {
    fn read_value(&mut self, subkey: &str, value_name: &str) -> Result<Option<DeepLinkValue>> {
        Ok(self
            .values
            .get(&(Self::norm_key(subkey), value_name.to_ascii_lowercase()))
            .cloned())
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> Result<()> {
        self.put_sz(subkey, value_name, data);
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> Result<()> {
        self.values
            .remove(&(Self::norm_key(subkey), value_name.to_ascii_lowercase()));
        Ok(())
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> Result<()> {
        let key = Self::norm_key(subkey);
        if !self.keys.contains(&key) || self.has_subkeys(&key) {
            return Ok(());
        }
        let has_values = self.values.keys().any(|(k, _)| k == &key);
        if !has_values {
            self.keys.remove(&key);
        }
        Ok(())
    }
}

#[test]
fn mock_models_win32_reg_delete_key_deleting_values() {
    let mut backend = MemoryDeepLinkBackend::default();
    let command = r"Software\Classes\clash\shell\open\command";
    backend.put_sz(command, "Foreign", "keep-me");
    assert!(backend.raw_reg_delete_key_w(command));
    assert!(!backend.key_exists(command));
    assert!(backend.values.is_empty());

    let shell = r"Software\Classes\clash\shell";
    backend.put_sz(command, "", r#""C:\App\gpui-proxy.exe" "%1""#);
    backend.put_sz(shell, "ForeignOnShell", "shell-data");
    assert!(!backend.raw_reg_delete_key_w(shell));
    assert!(backend.key_exists(shell));
    assert_eq!(
        backend
            .read_value(shell, "ForeignOnShell")
            .unwrap()
            .unwrap()
            .data,
        "shell-data"
    );

    let mut backend2 = MemoryDeepLinkBackend::default();
    backend2.put_sz(command, "Foreign", "leaf-value");
    backend2.delete_key_if_empty(command).unwrap();
    assert!(backend2.key_exists(command));
    assert_eq!(
        backend2
            .read_value(command, "Foreign")
            .unwrap()
            .unwrap()
            .data,
        "leaf-value"
    );
}

#[test]
fn registration_is_explicit_opt_in_and_unregister_removes_only_owned_values() {
    let mut backend = MemoryDeepLinkBackend::default();
    backend.put_sz(r"Software\Classes\clash", "Foreign", "keep-me");
    let mut registrar = DeepLinkRegistrar::for_scheme(
        backend,
        "clash",
        PathBuf::from(r"C:\Apps\gpui-proxy\gpui-proxy.exe"),
    )
    .unwrap();
    assert!(!registrar.status().unwrap().registered);

    registrar.register().unwrap();
    let status = registrar.status().unwrap();
    assert!(status.registered && status.matches_current_exe);

    registrar.unregister().unwrap();
    assert!(!registrar.status().unwrap().registered);
    assert_eq!(
        registrar
            .backend
            .read_value(r"Software\Classes\clash", "Foreign")
            .unwrap()
            .map(|v| v.data),
        Some("keep-me".to_string())
    );
}

#[test]
fn unregister_preserves_foreign_values_in_all_keys_under_win32_semantics() {
    let backend = MemoryDeepLinkBackend::default();
    let mut registrar = DeepLinkRegistrar::for_scheme(
        backend,
        "clash",
        PathBuf::from(r"C:\Apps\gpui-proxy\gpui-proxy.exe"),
    )
    .unwrap();
    assert!(!registrar.status().unwrap().registered);

    registrar.register().unwrap();
    assert!(registrar.status().unwrap().registered);

    let open_subkey = format!(r"{}\shell\open", registrar.root_subkey());
    let shell_subkey = format!(r"{}\shell", registrar.root_subkey());
    let root = registrar.root_subkey().to_string();
    let command = registrar.command_subkey().to_string();
    registrar
        .backend
        .put_sz(&command, "ForeignCmd", "leaf-foreign");
    registrar
        .backend
        .put_sz(&open_subkey, "ForeignOpen", "open-foreign");
    registrar
        .backend
        .put_sz(&shell_subkey, "ForeignShell", "shell-foreign");
    registrar.backend.put_sz(&root, "Foreign", "root-foreign");

    registrar.unregister().unwrap();
    assert!(!registrar.status().unwrap().registered);

    for (sub, name, expected) in [
        (&command, "ForeignCmd", "leaf-foreign"),
        (&open_subkey, "ForeignOpen", "open-foreign"),
        (&shell_subkey, "ForeignShell", "shell-foreign"),
        (&root, "Foreign", "root-foreign"),
    ] {
        assert!(
            registrar.backend.key_exists(sub),
            "non-empty key {sub} must be retained"
        );
        assert_eq!(
            registrar
                .backend
                .read_value(sub, name)
                .unwrap()
                .expect("foreign value must survive unregister")
                .data,
            expected,
            "mismatch on {sub}"
        );
    }

    registrar
        .backend
        .delete_value(&command, "ForeignCmd")
        .unwrap();
    registrar
        .backend
        .delete_value(&open_subkey, "ForeignOpen")
        .unwrap();
    registrar
        .backend
        .delete_value(&shell_subkey, "ForeignShell")
        .unwrap();
    registrar.backend.delete_value(&root, "Foreign").unwrap();
    registrar.unregister().unwrap();
    for sub in [&command, &open_subkey, &shell_subkey, &root] {
        assert!(
            !registrar.backend.key_exists(sub),
            "genuinely empty key {sub} should be removed"
        );
    }
}

#[test]
fn live_roundtrip_refuses_real_clash_scheme_without_opt_in() {
    assert!(run_live_deeplink_roundtrip("gpui-proxy-test").is_err());
    for bad in ["clash", "CLASH", "Clash", "", "  "] {
        assert!(ensure_live_deeplink_scheme_safe(bad).is_err());
    }
    assert!(ensure_live_deeplink_scheme_safe("gpui-proxy-test-clash").is_ok());
}
