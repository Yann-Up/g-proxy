use std::fmt;

use serde_norway::{Mapping, Value};

use crate::error::ParseError;
use crate::link_parse::{
    SkippedEntry, decode_base64_flexible, is_share_link_line, parse_share_links,
    share_links_to_config,
};
use crate::yaml_bounds::parse_yaml_value_bounded;

pub const DEFAULT_MAX_INPUT_BYTES: usize = 5 * 1024 * 1024;
pub const DEFAULT_MAX_YAML_DEPTH: usize = 32;
pub const DEFAULT_MAX_YAML_NODES: usize = 100_000;
pub const DEFAULT_MAX_NORMALIZED_BYTES: usize = 5 * 1024 * 1024;

const MIHOMO_PROFILE_KEYS: [&str; 4] = ["proxies", "proxy-providers", "proxy-groups", "rules"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    pub max_input_bytes: usize,
    pub max_yaml_depth: usize,
    pub max_yaml_nodes: usize,
    pub max_normalized_bytes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_yaml_depth: DEFAULT_MAX_YAML_DEPTH,
            max_yaml_nodes: DEFAULT_MAX_YAML_NODES,
            max_normalized_bytes: DEFAULT_MAX_NORMALIZED_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    MihomoYaml,
    ShareLinks,
}

pub struct NormalizedSubscription {
    yaml: String,
    value: Value,
    format: SourceFormat,
    proxy_count: usize,
    skipped: Vec<SkippedEntry>,
}

impl fmt::Debug for NormalizedSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedSubscription")
            .field("format", &self.format)
            .field("proxy_count", &self.proxy_count)
            .field("skipped_count", &self.skipped.len())
            .field("yaml_bytes", &self.yaml.len())
            .finish()
    }
}

impl Clone for NormalizedSubscription {
    fn clone(&self) -> Self {
        Self {
            yaml: self.yaml.clone(),
            value: self.value.clone(),
            format: self.format,
            proxy_count: self.proxy_count,
            skipped: self.skipped.clone(),
        }
    }
}

impl NormalizedSubscription {
    pub fn yaml(&self) -> &str {
        &self.yaml
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn format(&self) -> SourceFormat {
        self.format
    }

    pub fn imported_count(&self) -> usize {
        self.proxy_count
    }

    pub fn proxy_count(&self) -> usize {
        self.proxy_count
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    pub fn skipped(&self) -> &[SkippedEntry] {
        &self.skipped
    }

    pub fn into_yaml(self) -> String {
        self.yaml
    }
}

pub fn parse_subscription(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(ParseError::InputTooLarge {
            limit: limits.max_input_bytes,
        });
    }
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(ParseError::EmptyResponse);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ParseError::EmptyResponse);
    }

    if looks_like_share_link_text(trimmed) {
        return try_share_links_text(trimmed, limits);
    }

    let mut yaml_error: Option<ParseError> = None;
    match parse_yaml_value_bounded(text, limits) {
        Ok(Value::Mapping(map)) if has_mihomo_keys(&map) => {
            return normalize_yaml_map(Value::Mapping(map), SourceFormat::MihomoYaml, limits);
        }
        Ok(Value::Mapping(_)) => {
            yaml_error = Some(ParseError::InvalidStructure {
                reason: "top-level YAML mapping lacks mihomo keys (proxies, proxy-providers, proxy-groups, rules)",
                entry_index: None,
            });
        }
        Ok(Value::Sequence(_)) => {
            yaml_error = Some(ParseError::InvalidStructure {
                reason: "top-level YAML sequence is not a mihomo profile mapping",
                entry_index: None,
            });
        }
        Ok(Value::String(s)) => {
            return try_non_yaml_text(&s, text, limits);
        }
        Ok(_) => {}
        Err(err @ ParseError::InvalidYaml { .. }) => {
            yaml_error = Some(err);
        }
        Err(err) => return Err(err),
    }

    if is_share_link_line(trimmed) || looks_like_share_link_text(trimmed) {
        return try_share_links_text(trimmed, limits);
    }

    if let Some(bytes) = decode_base64_flexible(trimmed) {
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(ParseError::EmptyResponse);
        }
        let decoded = std::str::from_utf8(&bytes).map_err(|_| ParseError::InvalidSubscription)?;
        return try_decoded_text(decoded, limits);
    }

    if let Some(err) = yaml_error {
        return Err(err);
    }
    Err(ParseError::InvalidSubscription)
}

fn looks_like_share_link_text(text: &str) -> bool {
    let mut saw_link = false;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !is_share_link_line(line) {
            return false;
        }
        saw_link = true;
    }
    saw_link
}

fn try_non_yaml_text(
    scalar: &str,
    raw_text: &str,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    let scalar_trimmed = scalar.trim();
    if scalar_trimmed.is_empty() {
        return Err(ParseError::EmptyResponse);
    }

    let raw_trimmed = raw_text.trim();
    if raw_trimmed != scalar_trimmed
        && (is_share_link_line(raw_trimmed)
            || raw_trimmed.lines().any(|l| is_share_link_line(l.trim())))
    {
        return try_share_links_text(raw_trimmed, limits);
    }

    if is_share_link_line(scalar_trimmed)
        || scalar_trimmed.lines().any(|l| is_share_link_line(l.trim()))
    {
        return try_share_links_text(scalar_trimmed, limits);
    }

    for candidate in [scalar_trimmed, raw_trimmed] {
        if let Some(bytes) = decode_base64_flexible(candidate) {
            if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return Err(ParseError::EmptyResponse);
            }
            let decoded =
                std::str::from_utf8(&bytes).map_err(|_| ParseError::InvalidSubscription)?;
            return try_decoded_text(decoded, limits);
        }
    }

    Err(ParseError::InvalidSubscription)
}

fn try_decoded_text(
    decoded: &str,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    match parse_yaml_value_bounded(decoded, limits) {
        Ok(Value::Mapping(map)) if has_mihomo_keys(&map) => {
            return normalize_yaml_map(Value::Mapping(map), SourceFormat::MihomoYaml, limits);
        }
        Err(err) if !matches!(err, ParseError::InvalidYaml { .. }) => return Err(err),
        _ => {}
    }
    try_share_links_text(decoded, limits)
}

fn try_share_links_text(
    text: &str,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    let batch = parse_share_links(text);
    if batch.imported_count() == 0 {
        return Err(ParseError::NoUsableNodes {
            skipped_count: batch.skipped_count(),
            skipped: batch.skipped,
        });
    }
    let skipped = batch.skipped.clone();
    let value = share_links_to_config(batch.proxies);
    normalize_yaml_map(value, SourceFormat::ShareLinks, limits).map(|mut normalized| {
        normalized.skipped = skipped;
        normalized
    })
}

fn has_mihomo_keys(map: &Mapping) -> bool {
    MIHOMO_PROFILE_KEYS.iter().any(|key| map.contains_key(*key))
}

fn normalize_yaml_map(
    value: Value,
    format: SourceFormat,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    let map = value.as_mapping().ok_or(ParseError::InvalidStructure {
        reason: "mihomo profile root must be a mapping",
        entry_index: None,
    })?;
    validate_mihomo_fields(map)?;
    check_value_bounds(&value, limits.max_yaml_depth, limits.max_yaml_nodes)?;

    let proxy_count = map
        .get("proxies")
        .and_then(Value::as_sequence)
        .map(Vec::len)
        .unwrap_or(0);

    let yaml = serde_norway::to_string(&value).map_err(|err| ParseError::InvalidYaml {
        line: err.location().map(|l| l.line()),
        column: err.location().map(|l| l.column()),
    })?;
    if yaml.len() > limits.max_normalized_bytes {
        return Err(ParseError::NormalizedTooLarge {
            limit: limits.max_normalized_bytes,
        });
    }

    Ok(NormalizedSubscription {
        yaml,
        value,
        format,
        proxy_count,
        skipped: Vec::new(),
    })
}

fn validate_mihomo_fields(map: &Mapping) -> Result<(), ParseError> {
    if let Some(proxies) = map.get("proxies") {
        let seq = proxies.as_sequence().ok_or(ParseError::InvalidStructure {
            reason: "'proxies' must be a sequence",
            entry_index: None,
        })?;
        for (idx, item) in seq.iter().enumerate() {
            let valid = item
                .as_mapping()
                .map(|m| {
                    let name_ok = m
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    let type_ok = m
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    name_ok && type_ok
                })
                .unwrap_or(false);
            if !valid {
                return Err(ParseError::InvalidStructure {
                    reason: "each 'proxies' item must be a mapping with non-empty string 'name' and 'type'",
                    entry_index: Some(idx),
                });
            }
        }
    }
    if let Some(providers) = map.get("proxy-providers")
        && !providers.is_mapping()
    {
        return Err(ParseError::InvalidStructure {
            reason: "'proxy-providers' must be a mapping",
            entry_index: None,
        });
    }
    for key in ["proxy-groups", "rules"] {
        if let Some(field) = map.get(key)
            && !field.is_sequence()
        {
            return Err(ParseError::InvalidStructure {
                reason: "'proxy-groups' and 'rules' must be sequences when present",
                entry_index: None,
            });
        }
    }
    Ok(())
}

pub fn check_value_bounds(
    value: &Value,
    max_depth: usize,
    max_nodes: usize,
) -> Result<(), ParseError> {
    let mut stack = vec![(value, 1usize)];
    let mut count = 0usize;
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(ParseError::YamlTooDeep { max_depth });
        }
        count += 1;
        if count > max_nodes {
            return Err(ParseError::YamlTooManyNodes { max_nodes });
        }
        match node {
            Value::Sequence(seq) => {
                for child in seq.iter() {
                    stack.push((child, depth + 1));
                }
            }
            Value::Mapping(map) => {
                for (k, v) in map.iter() {
                    stack.push((k, depth + 1));
                    stack.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn direct_only_template() -> Value {
    let mut group = Mapping::new();
    group.insert(Value::String("name".into()), Value::String("Proxy".into()));
    group.insert(Value::String("type".into()), Value::String("select".into()));
    group.insert(
        Value::String("proxies".into()),
        Value::Sequence(vec![Value::String("DIRECT".into())]),
    );

    let mut root = Mapping::new();
    root.insert(Value::String("proxies".into()), Value::Sequence(Vec::new()));
    root.insert(
        Value::String("proxy-groups".into()),
        Value::Sequence(vec![Value::Mapping(group)]),
    );
    root.insert(
        Value::String("rules".into()),
        Value::Sequence(vec![Value::String("MATCH,Proxy".into())]),
    );
    Value::Mapping(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    const SAMPLE_YAML: &str = "proxies:\n  - name: NodeA\n    type: ss\n    server: example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: secret-pw\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeA]\nrules:\n  - MATCH,Proxy\n";

    #[test]
    fn parses_valid_mihomo_yaml_without_dropping_fields() {
        let norm = parse_subscription(SAMPLE_YAML.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm.format(), SourceFormat::MihomoYaml);
        assert_eq!(norm.proxy_count(), 1);
        assert_eq!(norm.skipped_count(), 0);
        assert_eq!(
            norm.value().get("rules").unwrap()[0].as_str(),
            Some("MATCH,Proxy")
        );
        assert!(norm.yaml().contains("secret-pw"));
        let dbg = format!("{:?}", norm);
        assert!(!dbg.contains("secret-pw"));

        let err =
            parse_subscription(b"proxies:\n  - name: ok\n", &ParseLimits::default()).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidStructure {
                entry_index: Some(0),
                ..
            }
        ));
    }

    #[test]
    fn provider_only_yaml_is_valid() {
        let yaml = "proxy-providers:\n  airport:\n    type: http\n    url: https://provider.example/sub\n    interval: 3600\n    path: ./providers/airport.yaml\n";
        let norm = parse_subscription(yaml.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm.format(), SourceFormat::MihomoYaml);
        assert_eq!(norm.proxy_count(), 0);
        assert_eq!(norm.skipped_count(), 0);
        assert!(
            norm.value()
                .get("proxy-providers")
                .unwrap()
                .get("airport")
                .is_some()
        );
    }

    #[test]
    fn base64_and_base64url_subscriptions_and_partial_skips() {
        let links = "ss://YWVzLTI1Ni1nY206cDE=@h1.example.com:8388#N1\nnot-a-link-line\nhysteria2://secretpw@h2:443#H\n";
        let b64 = STANDARD.encode(links.as_bytes());
        let norm = parse_subscription(b64.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm.format(), SourceFormat::ShareLinks);
        assert_eq!(norm.imported_count(), 1);
        assert_eq!(norm.skipped_count(), 2);
        assert_eq!(norm.skipped()[0].line, 2);
        assert_eq!(norm.skipped()[1].line, 3);

        let b64url = URL_SAFE_NO_PAD.encode(links.as_bytes());
        let norm2 = parse_subscription(b64url.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm2.imported_count(), 1);

        let b64_of_yaml = STANDARD.encode(SAMPLE_YAML.as_bytes());
        let norm3 = parse_subscription(b64_of_yaml.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm3.format(), SourceFormat::MihomoYaml);
        assert_eq!(norm3.proxy_count(), 1);

        let raw_links = parse_subscription(links.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(raw_links.imported_count(), 1);
        assert_eq!(raw_links.skipped_count(), 2);
    }

    #[test]
    fn all_unsupported_links_fail_without_producing_config() {
        let links = "hysteria2://secretpw@h:443#1\ntuic://u:p@h2:443#2\n";
        let err = parse_subscription(links.as_bytes(), &ParseLimits::default()).unwrap_err();
        match err {
            ParseError::NoUsableNodes {
                skipped_count,
                skipped,
            } => {
                assert_eq!(skipped_count, 2);
                assert_eq!(skipped.len(), 2);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn empty_and_malformed_inputs_have_clear_errors() {
        assert_eq!(
            parse_subscription(b"", &ParseLimits::default()).unwrap_err(),
            ParseError::EmptyResponse
        );
        assert_eq!(
            parse_subscription(b"  \n\t \r\n", &ParseLimits::default()).unwrap_err(),
            ParseError::EmptyResponse
        );
        assert_eq!(
            parse_subscription(&[0xff, 0xfe, 0x80], &ParseLimits::default()).unwrap_err(),
            ParseError::InvalidUtf8
        );
        assert!(parse_subscription(b"proxies: [unclosed\n  bad", &ParseLimits::default()).is_err());
        let garbage_b64 = STANDARD.encode(b"hello world this is not a link");
        let err = parse_subscription(garbage_b64.as_bytes(), &ParseLimits::default()).unwrap_err();
        assert!(matches!(err, ParseError::NoUsableNodes { .. }));
        let err2 =
            parse_subscription(b"{ definitely : [broken", &ParseLimits::default()).unwrap_err();
        assert!(matches!(
            err2,
            ParseError::InvalidYaml { .. } | ParseError::InvalidSubscription
        ));
    }

    #[test]
    fn yaml_depth_node_and_size_limits() {
        let deep_yaml = format!("{}leaf{}", "[".repeat(40), "]".repeat(40));
        let limits = ParseLimits {
            max_yaml_depth: 16,
            ..ParseLimits::default()
        };
        let doc = format!("proxies: []\nextra: {deep_yaml}\n");
        assert_eq!(
            parse_subscription(doc.as_bytes(), &limits).unwrap_err(),
            ParseError::YamlTooDeep { max_depth: 16 }
        );

        let many_nodes = format!("proxies: []\nlist: [{}]\n", vec!["1"; 500].join(", "));
        let limits2 = ParseLimits {
            max_yaml_nodes: 100,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_subscription(many_nodes.as_bytes(), &limits2).unwrap_err(),
            ParseError::YamlTooManyNodes { max_nodes: 100 }
        );

        let limits3 = ParseLimits {
            max_input_bytes: 16,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_subscription(SAMPLE_YAML.as_bytes(), &limits3).unwrap_err(),
            ParseError::InputTooLarge { limit: 16 }
        );

        let very_deep = format!(
            "proxies: []\nextra: {}x{}\n",
            "[".repeat(500),
            "]".repeat(500)
        );
        assert!(parse_subscription(very_deep.as_bytes(), &ParseLimits::default()).is_err());
    }

    #[test]
    fn vless_fields_in_subscription_yaml_and_skips_are_explicit() {
        let links = [
            "vless://u1@v.example.com:443?type=tcp&security=tls&encryption=none&allowInsecure=1#Keep",
            "vless://u2@v.example.com:443?type=tcp&security=tls&encryption=nonstandard-superkey-xyz#SkipEnc",
        ]
        .join("\n");
        let b64 = base64::engine::general_purpose::STANDARD.encode(links.as_bytes());
        let norm = parse_subscription(b64.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm.imported_count(), 1);
        assert_eq!(norm.skipped_count(), 1);
        assert!(norm.yaml().contains("skip-cert-verify: true"));
        let reparsed: Value = serde_norway::from_str(norm.yaml()).unwrap();
        assert_eq!(
            reparsed
                .get("proxies")
                .and_then(Value::as_sequence)
                .and_then(|seq| seq.first())
                .and_then(|p| p.get("skip-cert-verify"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(norm.skipped()[0].reason.contains("encryption"));
        assert!(!norm.skipped()[0].reason.contains("superkey"));
    }

    #[test]
    fn yaml_alias_expansion_hits_node_budget() {
        let mut doc = String::from("n0: &n0 [x]\n");
        for i in 1..9 {
            doc.push_str(&format!("n{i}: &n{i} [*n{}, *n{}]\n", i - 1, i - 1));
        }
        doc.push_str("proxies: []\n");
        let limits = ParseLimits {
            max_yaml_nodes: 500,
            ..ParseLimits::default()
        };
        let err = parse_subscription(doc.as_bytes(), &limits).unwrap_err();
        assert_eq!(err, ParseError::YamlTooManyNodes { max_nodes: 500 });
    }

    #[test]
    fn large_anchor_alias_bomb_rejected_via_subscription_parser() {
        let big = "B".repeat(500 * 1024);
        let mut doc = format!("proxies: []\nanchor: &big {big}\nrefs:\n");
        for _ in 0..2000 {
            doc.push_str("  - *big\n");
        }
        let start = std::time::Instant::now();
        let err = parse_subscription(doc.as_bytes(), &ParseLimits::default()).unwrap_err();
        assert!(
            matches!(err, ParseError::NormalizedTooLarge { .. }),
            "unexpected error: {err:?}"
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn plain_share_links_with_colon_space_fragments_are_not_misparsed_as_yaml() {
        let links = [
            "trojan://pw@a.example.com:443#香港: 专线01",
            "TROJAN://pw2@b.example.com:443#香港: 备用02",
            "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@c.example.com:8388#节点C: 普通",
        ]
        .join("\n");
        let norm = parse_subscription(links.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm.format(), SourceFormat::ShareLinks);
        assert_eq!(norm.imported_count(), 3, "skipped: {:?}", norm.skipped());
        assert_eq!(norm.skipped_count(), 0);
        let names: Vec<&str> = norm
            .value()
            .get("proxies")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(|p| p.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(names, vec!["香港: 专线01", "香港: 备用02", "节点C: 普通"]);

        let b64 = STANDARD.encode(links.as_bytes());
        let norm_b64 = parse_subscription(b64.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(norm_b64.imported_count(), 3);
        assert_eq!(norm_b64.format(), SourceFormat::ShareLinks);

        let non_mihomo_map = b"foo: bar\nbaz: qux\n";
        let err = parse_subscription(non_mihomo_map, &ParseLimits::default()).unwrap_err();
        assert!(
            matches!(err, ParseError::InvalidStructure { .. }),
            "{err:?}"
        );
    }
}
