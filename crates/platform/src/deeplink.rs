//! Opt-in `clash://install-config` registration and strict deep-link parsing.
//! Parsing only validates and extracts a subscription URL; it never downloads it.

use std::env;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use url::Url;
use windows_sys::Win32::System::Registry::{KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ};

use crate::autolaunch::quote_windows_arg;
use crate::win_reg;

pub const CLASH_SCHEME: &str = "clash";
pub const INSTALL_CONFIG_HOST: &str = "install-config";
pub const MAX_SUBSCRIPTION_URL_LEN: usize = 4096;
pub const MAX_DEEP_LINK_LEN: usize = 16 * 1024;
pub const LIVE_DEEPLINK_TEST_ENV: &str = "GPUI_PROXY_LIVE_DEEPLINK_TEST";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepLinkError {
    EmptyInput,
    DeepLinkTooLong { actual: usize, limit: usize },
    UrlTooLong { actual: usize, limit: usize },
    ForbiddenCharacters,
    InvalidUrlSyntax,
    UnsupportedScheme,
    UnexpectedTarget,
    InvalidQuery,
    InvalidSubscriptionUrl(&'static str),
}

impl fmt::Display for DeepLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "deep link is empty"),
            Self::DeepLinkTooLong { actual, limit } => {
                write!(
                    f,
                    "deep link is {actual} bytes, exceeding limit of {limit} bytes"
                )
            }
            Self::UrlTooLong { actual, limit } => write!(
                f,
                "subscription URL is {actual} bytes, exceeding limit of {limit} bytes"
            ),
            Self::ForbiddenCharacters => {
                write!(f, "URL contains whitespace or control characters")
            }
            Self::InvalidUrlSyntax => write!(f, "URL could not be parsed"),
            Self::UnsupportedScheme => write!(f, "scheme is not supported"),
            Self::UnexpectedTarget => write!(
                f,
                "deep link target is not clash://install-config or contains userinfo, port, path, or fragment"
            ),
            Self::InvalidQuery => {
                write!(
                    f,
                    "deep link query must contain exactly one 'url' parameter"
                )
            }
            Self::InvalidSubscriptionUrl(reason) => {
                write!(f, "invalid subscription URL: {reason}")
            }
        }
    }
}

impl std::error::Error for DeepLinkError {}

pub fn validate_subscription_url(raw: &str) -> Result<(), DeepLinkError> {
    if raw.is_empty() {
        return Err(DeepLinkError::InvalidSubscriptionUrl("URL is empty"));
    }
    if raw.len() > MAX_SUBSCRIPTION_URL_LEN {
        return Err(DeepLinkError::UrlTooLong {
            actual: raw.len(),
            limit: MAX_SUBSCRIPTION_URL_LEN,
        });
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '"' | '`' | '<' | '>'))
    {
        return Err(DeepLinkError::ForbiddenCharacters);
    }
    let parsed = Url::parse(raw).map_err(|_| DeepLinkError::InvalidUrlSyntax)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(DeepLinkError::UnsupportedScheme);
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(DeepLinkError::InvalidSubscriptionUrl("URL host is missing"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DeepLinkError::InvalidSubscriptionUrl(
            "embedded credentials are not allowed",
        ));
    }
    Ok(())
}

pub fn parse_clash_deep_link(raw: &str) -> Result<String, DeepLinkError> {
    if raw.is_empty() {
        return Err(DeepLinkError::EmptyInput);
    }
    if raw.len() > MAX_DEEP_LINK_LEN {
        return Err(DeepLinkError::DeepLinkTooLong {
            actual: raw.len(),
            limit: MAX_DEEP_LINK_LEN,
        });
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DeepLinkError::ForbiddenCharacters);
    }

    let url = Url::parse(raw).map_err(|_| DeepLinkError::InvalidUrlSyntax)?;
    if !url.scheme().eq_ignore_ascii_case(CLASH_SCHEME) {
        return Err(DeepLinkError::UnsupportedScheme);
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return Err(DeepLinkError::UnexpectedTarget);
    }
    let host_matches = url
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case(INSTALL_CONFIG_HOST));
    if !host_matches || !url.path().is_empty() {
        return Err(DeepLinkError::UnexpectedTarget);
    }

    let _ = url.query().ok_or(DeepLinkError::InvalidQuery)?;
    let mut values = Vec::new();
    for (key, value) in url.query_pairs() {
        if key != "url" {
            return Err(DeepLinkError::InvalidQuery);
        }
        values.push(value.into_owned());
        if values.len() > 1 {
            return Err(DeepLinkError::InvalidQuery);
        }
    }
    let mut values = values.into_iter();
    let subscription_url = values.next().ok_or(DeepLinkError::InvalidQuery)?;
    if subscription_url.is_empty() {
        return Err(DeepLinkError::InvalidQuery);
    }
    validate_subscription_url(&subscription_url)?;
    Ok(subscription_url)
}

pub fn extract_deep_link_from_args<I, S>(args: I) -> Result<Option<String>, DeepLinkError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut found: Option<String> = None;
    for arg in args {
        let text = arg.as_ref();
        if text
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("clash:"))
        {
            if found.is_some() {
                return Err(DeepLinkError::InvalidQuery);
            }
            found = Some(parse_clash_deep_link(text)?);
        }
    }
    Ok(found)
}

pub fn redacted_url_summary(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(url) => {
            let host = url.host_str().unwrap_or("<no-host>");
            match url.port() {
                Some(port) => format!("{}://{}:{} (redacted)", url.scheme(), host, port),
                None => format!("{}://{} (redacted)", url.scheme(), host),
            }
        }
        Err(_) => "<unparseable-url>".to_string(),
    }
}

pub fn format_protocol_command(exe_path: &Path) -> Result<String> {
    if exe_path.as_os_str().is_empty() {
        bail!("executable path must not be empty");
    }
    let exe_text = exe_path
        .to_str()
        .context("executable path is not valid UTF-8")?;
    let quoted_exe = quote_windows_arg(exe_text)?;
    Ok(format!("{quoted_exe} \"%1\""))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLinkValue {
    pub reg_type: u32,
    pub data: String,
}

pub trait DeepLinkBackend {
    fn read_value(&mut self, subkey: &str, value_name: &str) -> Result<Option<DeepLinkValue>>;
    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> Result<()>;
    fn delete_value(&mut self, subkey: &str, value_name: &str) -> Result<()>;
    /// Removes `subkey` only when it has zero child subkeys AND zero values. Implementations
    /// must never delete a value through key removal (unlike raw Win32 `RegDeleteKeyW`).
    fn delete_key_if_empty(&mut self, subkey: &str) -> Result<()>;
}

impl<T: DeepLinkBackend + ?Sized> DeepLinkBackend for Box<T> {
    fn read_value(&mut self, subkey: &str, value_name: &str) -> Result<Option<DeepLinkValue>> {
        (**self).read_value(subkey, value_name)
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> Result<()> {
        (**self).write_sz_value(subkey, value_name, data)
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> Result<()> {
        (**self).delete_value(subkey, value_name)
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> Result<()> {
        (**self).delete_key_if_empty(subkey)
    }
}

#[derive(Debug, Default)]
pub struct WindowsDeepLinkBackend;

impl DeepLinkBackend for WindowsDeepLinkBackend {
    fn read_value(&mut self, subkey: &str, value_name: &str) -> Result<Option<DeepLinkValue>> {
        let Some(key) = win_reg::open_hkcu(subkey, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        Ok(win_reg::read_sz_value(key.as_raw(), value_name)?
            .map(|(reg_type, data)| DeepLinkValue { reg_type, data }))
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> Result<()> {
        let key = win_reg::open_or_create_hkcu(subkey, KEY_SET_VALUE | KEY_QUERY_VALUE)?;
        win_reg::write_sz_value(key.as_raw(), value_name, data)
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> Result<()> {
        let Some(key) = win_reg::open_hkcu(subkey, KEY_SET_VALUE)? else {
            return Ok(());
        };
        win_reg::delete_value(key.as_raw(), value_name)
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> Result<()> {
        win_reg::delete_hkcu_key_if_empty(subkey)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLinkStatus {
    pub registered: bool,
    pub matches_current_exe: bool,
    pub command: Option<String>,
    pub expected_command: String,
}

pub struct DeepLinkRegistrar<B: DeepLinkBackend> {
    backend: B,
    scheme: String,
    root_subkey: String,
    command_subkey: String,
    exe_path: PathBuf,
}

impl DeepLinkRegistrar<WindowsDeepLinkBackend> {
    pub fn for_current_user() -> Result<Self> {
        Self::clash_for_current_user_with_exe(env::current_exe()?)
    }

    pub fn clash_for_current_user_with_exe(exe_path: impl Into<PathBuf>) -> Result<Self> {
        Self::for_scheme(WindowsDeepLinkBackend, CLASH_SCHEME, exe_path)
    }
}

impl<B: DeepLinkBackend> DeepLinkRegistrar<B> {
    pub fn for_scheme(backend: B, scheme: &str, exe_path: impl Into<PathBuf>) -> Result<Self> {
        if scheme.is_empty()
            || scheme.len() > 64
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            bail!("invalid URL scheme name for registration");
        }
        let root_subkey = format!(r"Software\Classes\{scheme}");
        let command_subkey = format!(r"{root_subkey}\shell\open\command");
        let exe_path = exe_path.into();
        format_protocol_command(&exe_path)?;
        Ok(Self {
            backend,
            scheme: scheme.to_ascii_lowercase(),
            root_subkey,
            command_subkey,
            exe_path,
        })
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn root_subkey(&self) -> &str {
        &self.root_subkey
    }

    pub fn command_subkey(&self) -> &str {
        &self.command_subkey
    }

    pub fn status(&mut self) -> Result<DeepLinkStatus> {
        let expected_command = format_protocol_command(&self.exe_path)?;
        let command_entry = self.backend.read_value(&self.command_subkey, "")?;
        let url_protocol_entry = self.backend.read_value(&self.root_subkey, "URL Protocol")?;
        let command = command_entry.and_then(|entry| {
            if entry.reg_type == REG_SZ {
                Some(entry.data)
            } else {
                None
            }
        });
        let registered = command.is_some() && url_protocol_entry.is_some();
        let matches_current_exe = command
            .as_deref()
            .is_some_and(|cmd| cmd.trim().eq_ignore_ascii_case(&expected_command));
        Ok(DeepLinkStatus {
            registered,
            matches_current_exe,
            command,
            expected_command,
        })
    }

    pub fn register(&mut self) -> Result<()> {
        let command = format_protocol_command(&self.exe_path)?;
        let friendly_name = format!("URL:{} subscription protocol", self.scheme);
        self.backend
            .write_sz_value(&self.root_subkey, "", &friendly_name)
            .context("failed to write URL protocol friendly name")?;
        self.backend
            .write_sz_value(&self.root_subkey, "URL Protocol", "")
            .context("failed to write URL Protocol marker")?;
        self.backend
            .write_sz_value(&self.command_subkey, "", &command)
            .context("failed to write URL protocol open command")?;

        let status = self.status()?;
        if !status.registered || !status.matches_current_exe {
            bail!("deep-link registration readback did not match expected command");
        }
        Ok(())
    }

    pub fn unregister(&mut self) -> Result<()> {
        self.backend.delete_value(&self.command_subkey, "")?;
        self.backend
            .delete_value(&self.root_subkey, "URL Protocol")?;
        self.backend.delete_value(&self.root_subkey, "")?;

        let open_subkey = format!(r"{}\shell\open", self.root_subkey);
        let shell_subkey = format!(r"{}\shell", self.root_subkey);
        self.backend.delete_key_if_empty(&self.command_subkey)?;
        self.backend.delete_key_if_empty(&open_subkey)?;
        self.backend.delete_key_if_empty(&shell_subkey)?;
        self.backend.delete_key_if_empty(&self.root_subkey)?;
        Ok(())
    }
}

pub fn ensure_live_deeplink_opt_in() -> Result<()> {
    if !env::var(LIVE_DEEPLINK_TEST_ENV)
        .map(|value| value.trim() == "1")
        .unwrap_or(false)
    {
        bail!("live deep-link test not opted in; set {LIVE_DEEPLINK_TEST_ENV}=1 explicitly");
    }
    Ok(())
}

pub fn ensure_live_deeplink_scheme_safe(scheme: &str) -> Result<()> {
    if scheme.trim().is_empty() || scheme.eq_ignore_ascii_case(CLASH_SCHEME) {
        bail!("live test refuses to touch the real clash:// handler; use a synthetic test scheme");
    }
    Ok(())
}

const LIVE_FOREIGN_MARKER_VALUE: &str = "ForeignMarker";

struct LiveSchemeCleanup {
    scheme: String,
}

impl Drop for LiveSchemeCleanup {
    fn drop(&mut self) {
        if let Ok(exe) = env::current_exe()
            && let Ok(mut reg) =
                DeepLinkRegistrar::for_scheme(WindowsDeepLinkBackend, &self.scheme, exe)
        {
            for sub in [&reg.command_subkey, &reg.root_subkey] {
                let _ = reg.backend.delete_value(sub, LIVE_FOREIGN_MARKER_VALUE);
            }
            let _ = reg.unregister();
        }
    }
}

pub fn run_live_deeplink_roundtrip(scheme: &str) -> Result<DeepLinkStatus> {
    ensure_live_deeplink_opt_in()?;
    ensure_live_deeplink_scheme_safe(scheme)?;
    let exe_path = env::current_exe().context("failed to resolve current executable")?;
    let mut registrar = DeepLinkRegistrar::for_scheme(WindowsDeepLinkBackend, scheme, exe_path)?;
    let before = registrar.status()?;
    if before.registered {
        bail!("synthetic test scheme already registered; refusing to overwrite");
    }

    let _cleanup = LiveSchemeCleanup {
        scheme: scheme.to_string(),
    };

    registrar.register()?;
    let registered = registrar.status()?;
    registrar.backend.write_sz_value(
        &registrar.command_subkey,
        LIVE_FOREIGN_MARKER_VALUE,
        "keep-leaf",
    )?;
    registrar.backend.write_sz_value(
        &registrar.root_subkey,
        LIVE_FOREIGN_MARKER_VALUE,
        "keep-root",
    )?;
    registrar.unregister()?;

    let after = registrar.status()?;
    let leaf_kept = registrar
        .backend
        .read_value(&registrar.command_subkey, LIVE_FOREIGN_MARKER_VALUE)?
        .is_some_and(|v| v.data == "keep-leaf");
    let root_kept = registrar
        .backend
        .read_value(&registrar.root_subkey, LIVE_FOREIGN_MARKER_VALUE)?
        .is_some_and(|v| v.data == "keep-root");
    if !registered.matches_current_exe || after.registered || !leaf_kept || !root_kept {
        bail!("live deep-link roundtrip failed verification or foreign-value preservation");
    }
    Ok(registered)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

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
        let cmd =
            format_protocol_command(Path::new(r"C:\My Apps\gpui-proxy\gpui-proxy.exe")).unwrap();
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
}
