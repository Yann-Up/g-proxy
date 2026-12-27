// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::path::Path;

use serde_norway::Value;
use service_host::{
    CandidateCompileInput, TUN_DEFAULT_YAML, canonical_provider_cache_hash,
    compile_service_candidate,
};
use service_ipc::ServiceErrorCode;

mod common;
use common::{basic_semantic_yaml, core_snapshot};

fn compile(
    yaml: &str,
    profile: Option<&str>,
    providers_root: &Path,
) -> Result<service_host::CompiledCandidate, service_ipc::ServiceError> {
    let snap = core_snapshot(7890, 19090);
    compile_service_candidate(&CandidateCompileInput {
        input_yaml: yaml,
        profile_id: profile,
        snapshot: &snap,
        providers_root,
        secret: "deadbeef".repeat(8).as_str(),
        actual_controller_port: 19091,
        actual_mixed_port: 7891,
        force_tun: true,
    })
}

#[test]
fn tun_and_dns_defaults_applied_and_forced() {
    let tmp = tempfile::tempdir().unwrap();
    let input = format!(
        "{}\ntun:\n  enable: false\n  stack: gvisor\n  dns-hijack: []\nexternal-controller: 0.0.0.0:9999\nsecret: attacker-chosen-secret\nexternal-controller-pipe: \\\\.\\pipe\\evil\nexternal-ui: C:\\evil-ui\n",
        basic_semantic_yaml()
    );
    let secret = "ab".repeat(32);
    let snap = core_snapshot(7890, 19090);
    let compiled = compile_service_candidate(&CandidateCompileInput {
        input_yaml: &input,
        profile_id: Some("profile-1"),
        snapshot: &snap,
        providers_root: tmp.path(),
        secret: &secret,
        actual_controller_port: 19091,
        actual_mixed_port: 7891,
        force_tun: true,
    })
    .unwrap();

    let sem: Value = serde_norway::from_str(&compiled.semantic_yaml).unwrap();
    assert_eq!(
        sem.get("tun").unwrap().get("enable").unwrap().as_bool(),
        Some(true)
    );
    assert_eq!(
        sem.get("tun").unwrap().get("stack").unwrap().as_str(),
        Some("gvisor")
    );
    assert_eq!(
        sem.get("tun").unwrap().get("device").unwrap().as_str(),
        Some("gpui-proxy-tun")
    );
    let hijack = sem
        .get("tun")
        .unwrap()
        .get("dns-hijack")
        .unwrap()
        .as_sequence()
        .unwrap();
    assert!(!hijack.is_empty());
    assert_eq!(hijack[0].as_str(), Some("any:53"));
    assert_eq!(
        sem.get("dns").unwrap().get("enable").unwrap().as_bool(),
        Some(true)
    );
    assert_eq!(
        sem.get("dns")
            .unwrap()
            .get("enhanced-mode")
            .unwrap()
            .as_str(),
        Some("fake-ip")
    );
    assert!(sem.get("external-controller").is_none());
    assert!(sem.get("secret").is_none());
    assert!(sem.get("external-controller-pipe").is_none());
    assert_eq!(sem.get("external-ui").unwrap().as_str(), Some(""));

    let final_text = String::from_utf8(compiled.final_yaml).unwrap();
    assert!(final_text.contains("127.0.0.1:19091"));
    assert!(final_text.contains(&secret));
    assert!(!final_text.contains("attacker-chosen-secret"));
    assert!(!final_text.contains("0.0.0.0:9999"));
    assert!(
        compiled.semantic_yaml.contains("mixed-port: 7891")
            || sem.get("mixed-port").unwrap().as_u64() == Some(7891)
    );

    // Template reference sanity.
    assert!(TUN_DEFAULT_YAML.contains("any:53"));
}

#[test]
fn provider_paths_rewritten_to_isolated_protected_hash_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let providers_root = tmp.path().join("providers");
    let yaml_a = r#"
proxy-providers:
  sub:
    type: http
    url: https://example.invalid/a.yaml?token=secret
    interval: 3600
    path: C:\Users\attacker\AppData\Roaming\evil.yaml
    override:
      additional-prefix: "x"
rule-providers:
  rules1:
    type: http
    behavior: domain
    url: https://example.invalid/rules.yaml
    path: ../../escape.dat
"#;
    let a = compile(yaml_a, Some("profile-alpha"), &providers_root).unwrap();
    let a_val: Value = serde_norway::from_str(&a.semantic_yaml).unwrap();
    let a_path = a_val
        .get("proxy-providers")
        .unwrap()
        .get("sub")
        .unwrap()
        .get("path")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(a_path.contains("providers/profile-alpha/"));
    assert!(a_path.ends_with(".dat"));
    assert!(!a_path.contains("attacker"));
    assert!(!a_path.contains(".."));

    let rule_path = a_val
        .get("rule-providers")
        .unwrap()
        .get("rules1")
        .unwrap()
        .get("path")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(rule_path.contains("providers/profile-alpha/"));

    // Different profile_id isolates cache paths even for identical provider config and name.
    let b = compile(yaml_a, Some("profile-beta"), &providers_root).unwrap();
    let b_val: Value = serde_norway::from_str(&b.semantic_yaml).unwrap();
    let b_path = b_val
        .get("proxy-providers")
        .unwrap()
        .get("sub")
        .unwrap()
        .get("path")
        .unwrap()
        .as_str()
        .unwrap();
    assert_ne!(a_path, b_path);
    assert!(b_path.contains("providers/profile-beta/"));

    // Original `path` and YAML key ordering do not affect provider cache hash.
    let yaml_alt_order = r#"
proxy-providers:
  sub:
    override:
      additional-prefix: "x"
    path: "D:/somewhere/else/cache.yaml"
    url: https://example.invalid/a.yaml?token=secret
    interval: 3600
    type: http
"#;
    let c = compile(yaml_alt_order, Some("profile-alpha"), &providers_root).unwrap();
    let c_val: Value = serde_norway::from_str(&c.semantic_yaml).unwrap();
    let c_path = c_val
        .get("proxy-providers")
        .unwrap()
        .get("sub")
        .unwrap()
        .get("path")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(a_path, c_path);

    // Different canonical config produces a distinct cache file (no cross-subscription overwrite).
    let yaml_diff_url = yaml_a.replace("a.yaml?token=secret", "b.yaml?token=other");
    let d = compile(&yaml_diff_url, Some("profile-alpha"), &providers_root).unwrap();
    let d_val: Value = serde_norway::from_str(&d.semantic_yaml).unwrap();
    let d_path = d_val
        .get("proxy-providers")
        .unwrap()
        .get("sub")
        .unwrap()
        .get("path")
        .unwrap()
        .as_str()
        .unwrap();
    assert_ne!(a_path, d_path);

    // Canonical hash helper matches sha256 of canonical JSON without path.
    let yaml_val: Value = serde_norway::from_str(yaml_a).unwrap();
    let prov_map = yaml_val
        .get("proxy-providers")
        .unwrap()
        .get("sub")
        .unwrap()
        .as_mapping()
        .unwrap();
    let hash = canonical_provider_cache_hash(prov_map).unwrap();
    assert_eq!(hash.len(), 64);
    assert!(a_path.ends_with(&format!("{hash}.dat")));
}

#[test]
fn rejects_unsupported_file_semantics_and_arbitrary_listeners() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let cases = [
        (
            "listeners:\n  - name: l1\n    type: http\n    port: 8080\n",
            "listeners",
        ),
        ("script: C:\\scripts\\evil.lua\n", "script"),
        ("dns:\n  enable: true\n  listen: 0.0.0.0:53\n", "dns.listen"),
        (
            "proxies:\n  - name: P\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: pw\n    plugin: C:\\plugins\\obfs.exe\n",
            "plugin",
        ),
        (
            "proxy-providers:\n  p:\n    type: http\n    url: https://example.invalid/p\n    override:\n      plugin: evil-plugin\n",
            "override plugin",
        ),
        (
            "proxies:\n  - name: P\n    type: vmess\n    server: 127.0.0.1\n    port: 443\n    certificate: C:\\certs\\ca.pem\n",
            "certificate path",
        ),
        (
            "proxies:\n  - name: P\n    type: trojan\n    server: 127.0.0.1\n    port: 443\n    password: x\n    private-key: /etc/ssl/key.pem\n",
            "private-key path",
        ),
        (
            "proxy-providers:\n  p:\n    type: http\n    url: https://example.invalid/p\n    path: 12345\n",
            "non-string path",
        ),
        ("proxy-providers:\n  p: not-a-mapping\n", "non-map provider"),
        ("tun: [not, a, map]\n", "non-map tun"),
    ];

    for (snippet, label) in cases {
        let tail = if snippet.starts_with("proxies:") {
            "proxy-groups:\n  - name: G\n    type: select\n    proxies: [DIRECT]\nrules:
  - MATCH,G
\n"
            .to_string()
        } else {
            basic_semantic_yaml()
        };
        let yaml = format!("{snippet}\n{tail}\n");
        let err = compile(&yaml, Some("prof-1"), root).expect_err(label);
        assert!(
            matches!(
                err.code,
                ServiceErrorCode::InvalidRequest | ServiceErrorCode::InvalidPath
            ),
            "{label} gave {:?}: {}",
            err.code,
            err.message
        );
        assert!(!err.message.contains("C:\\certs"), "error echoed path");
    }

    // Inline PEM certificate content is supported.
    let inline_pem = "proxies:\n  - name: P\n    type: vmess\n    server: 127.0.0.1\n    port: 443\n    certificate: |\n      -----BEGIN CERTIFICATE-----\n      MIIBszCCAVygAwIBAgIUBM\n      -----END CERTIFICATE-----\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [DIRECT]\nrules:
  - MATCH,G
\n";
    let yaml = inline_pem.to_string();
    compile(&yaml, Some("prof-1"), root).expect("inline pem accepted");

    // Invalid profile_id cannot traverse directories.
    let err = compile(&basic_semantic_yaml(), Some("../escape"), root).unwrap_err();
    assert_eq!(err.code, ServiceErrorCode::InvalidRequest);

    // Oversize YAML rejected at 5 MiB raw UTF-8 boundary.
    let big = format!(
        "{}padding: {}\n",
        basic_semantic_yaml(),
        "x".repeat(5 * 1024 * 1024)
    );
    let err = compile(&big, Some("prof-1"), root).unwrap_err();
    assert_eq!(err.code, ServiceErrorCode::SemanticYamlTooLarge);

    // Excessive nesting depth is rejected by bounded YAML parser.
    let mut deep = String::from("tun:\n");
    for i in 0..200 {
        deep.push_str(&format!("{}x:\n", "  ".repeat(i + 1)));
    }
    deep.push_str("  k: v\n");
    assert!(compile(&deep, Some("prof-1"), root).is_err());
}

#[test]
fn rejects_reparse_point_provider_profile_dir() {
    use std::process::Command;
    let tmp = tempfile::tempdir().unwrap();
    let providers_root = tmp.path().join("providers");
    std::fs::create_dir_all(&providers_root).unwrap();
    let target_dir = tmp.path().join("outside-cache");
    std::fs::create_dir_all(&target_dir).unwrap();
    let link_dir = providers_root.join("linked-prof");
    let status = Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(&link_dir)
        .arg(&target_dir)
        .output();
    let Ok(out) = status else { return };
    if !out.status.success() {
        return;
    }
    let yaml = format!(
        "proxy-providers:\n  p1:\n    type: http\n    url: https://example.invalid/p.yaml\n    path: providers/p1.dat\n{}",
        basic_semantic_yaml()
    );
    let err = compile(&yaml, Some("linked-prof"), &providers_root).unwrap_err();
    assert_eq!(err.code, service_ipc::ServiceErrorCode::InvalidPath);
}
