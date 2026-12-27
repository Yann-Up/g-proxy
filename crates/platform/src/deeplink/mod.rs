//! Opt-in `clash://install-config` registration and strict deep-link parsing.
//! Parsing only validates and extracts a subscription URL; it never downloads it.

#[cfg(test)]
mod tests;
mod windows;

pub use crate::autolaunch::RegistryValueKind;
use crate::autolaunch::quote_windows_arg;
use anyhow::{Context, Result, bail};
use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use url::Url;

pub const CLASH_SCHEME: &str = "clash";
pub const INSTALL_CONFIG_HOST: &str = "install-config";
pub const MAX_SUBSCRIPTION_URL_LEN: usize = 4096;
pub const MAX_DEEP_LINK_LEN: usize = 16 * 1024;
pub const LIVE_DEEPLINK_TEST_ENV: &str = "GPUI_PROXY_LIVE_DEEPLINK_TEST";
const LIVE_FOREIGN_MARKER_VALUE: &str = "ForeignMarker";

pub use windows::WindowsDeepLinkBackend;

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
    pub kind: RegistryValueKind,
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
            if entry.kind == RegistryValueKind::Sz {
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
