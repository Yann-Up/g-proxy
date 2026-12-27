use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::error::LocalImportError;
use crate::normalize::{ParseLimits, SourceFormat, parse_subscription};

pub const DEFAULT_MAX_LOCAL_PROXIES: usize = 10_000;

pub fn read_local_yaml_subscription(
    path: &Path,
    limits: &ParseLimits,
    max_proxies: usize,
) -> Result<crate::normalize::NormalizedSubscription, LocalImportError> {
    validate_local_yaml_path(path)?;

    let meta = fs::symlink_metadata(path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => LocalImportError::NotRegularFile,
        kind => LocalImportError::OpenFailed { kind },
    })?;
    if !meta.file_type().is_file() {
        return Err(LocalImportError::NotRegularFile);
    }
    check_file_size(meta.len(), limits.max_input_bytes)?;

    let file = File::open(path).map_err(|err| LocalImportError::OpenFailed { kind: err.kind() })?;
    let opened_meta = file
        .metadata()
        .map_err(|err| LocalImportError::OpenFailed { kind: err.kind() })?;
    if !opened_meta.file_type().is_file() {
        return Err(LocalImportError::NotRegularFile);
    }
    check_file_size(opened_meta.len(), limits.max_input_bytes)?;

    let mut bytes = Vec::new();
    file.take((limits.max_input_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| LocalImportError::ReadFailed { kind: err.kind() })?;
    check_file_size(bytes.len() as u64, limits.max_input_bytes)?;

    let body = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(bytes.as_slice());
    let text = std::str::from_utf8(body)
        .map_err(|_| LocalImportError::Parse(crate::error::ParseError::InvalidUtf8))?;
    if text.trim().is_empty() {
        return Err(LocalImportError::Parse(
            crate::error::ParseError::EmptyResponse,
        ));
    }
    let raw_value = core_manager::yaml_bounds::parse_yaml_value_bounded(text, limits)
        .map_err(LocalImportError::Parse)?;
    if !raw_value.is_mapping() {
        return Err(LocalImportError::NotYamlProfile);
    }
    let normalized = parse_subscription(body, limits)?;
    if normalized.format() != SourceFormat::MihomoYaml {
        return Err(LocalImportError::NotYamlProfile);
    }
    let proxy_count = normalized.proxy_count();
    if proxy_count > max_proxies {
        return Err(LocalImportError::TooManyProxies {
            count: proxy_count,
            limit: max_proxies,
        });
    }
    Ok(normalized)
}

fn validate_local_yaml_path(path: &Path) -> Result<(), LocalImportError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(LocalImportError::InvalidPath);
    }
    let lossy = path.to_string_lossy();
    if lossy.contains("://") || lossy.trim() != lossy {
        return Err(LocalImportError::InvalidPath);
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("yaml") | Some("yml") => Ok(()),
        _ => Err(LocalImportError::InvalidExtension),
    }
}

fn check_file_size(size: u64, limit: usize) -> Result<(), LocalImportError> {
    if size > limit as u64 {
        return Err(LocalImportError::FileTooLarge { limit });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{ParseError, SubscriptionError};
    use crate::service::ProfileService;

    fn sample_yaml(nodes: usize) -> String {
        let mut out = String::from("proxies:\n");
        for i in 0..nodes {
            out.push_str(&format!(
                "  - name: N{i}\n    type: socks5\n    server: 127.0.0.1\n    port: {port}\n",
                port = 1000 + (i % 1000)
            ));
        }
        out
    }

    #[test]
    fn local_yaml_valid_extensions_bom_and_limits() {
        let dir = tempfile::tempdir().unwrap();
        let yaml_path = dir.path().join("my-sub.yaml");
        fs::write(&yaml_path, sample_yaml(3)).unwrap();
        let norm = read_local_yaml_subscription(&yaml_path, &ParseLimits::default(), 10).unwrap();
        assert_eq!(norm.proxy_count(), 3);
        assert_eq!(norm.format(), SourceFormat::MihomoYaml);

        let yml_upper = dir.path().join("UPPER.YML");
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(sample_yaml(2).as_bytes());
        fs::write(&yml_upper, bom).unwrap();
        let norm2 = read_local_yaml_subscription(&yml_upper, &ParseLimits::default(), 10).unwrap();
        assert_eq!(norm2.proxy_count(), 2);

        let small_limits = ParseLimits {
            max_input_bytes: 64,
            ..ParseLimits::default()
        };
        assert!(matches!(
            read_local_yaml_subscription(&yaml_path, &small_limits, 10),
            Err(LocalImportError::FileTooLarge { limit: 64 })
        ));

        let deep_doc = "a:\n  b:\n    c:\n      d:\n        e:\n          f: v\nproxies: []\n";
        let deep_path = dir.path().join("deep.yaml");
        fs::write(&deep_path, deep_doc).unwrap();
        let depth_limits = ParseLimits {
            max_yaml_depth: 4,
            ..ParseLimits::default()
        };
        assert!(matches!(
            read_local_yaml_subscription(&deep_path, &depth_limits, 10),
            Err(LocalImportError::Parse(ParseError::YamlTooDeep { .. }))
        ));

        let node_limits = ParseLimits {
            max_yaml_nodes: 4,
            ..ParseLimits::default()
        };
        assert!(matches!(
            read_local_yaml_subscription(&yaml_path, &node_limits, 10),
            Err(LocalImportError::Parse(
                ParseError::YamlTooManyNodes { .. } | ParseError::InputTooLarge { .. }
            ))
        ));

        assert!(matches!(
            read_local_yaml_subscription(&yaml_path, &ParseLimits::default(), 2),
            Err(LocalImportError::TooManyProxies { count: 3, limit: 2 })
        ));
    }

    #[test]
    fn local_yaml_rejects_urls_extensions_directories_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let txt_path = dir.path().join("profile.txt");
        fs::write(&txt_path, sample_yaml(1)).unwrap();
        assert!(matches!(
            read_local_yaml_subscription(&txt_path, &ParseLimits::default(), 10),
            Err(LocalImportError::InvalidExtension)
        ));

        let target_yaml = dir.path().join("secret-target.yaml");
        fs::write(&target_yaml, sample_yaml(1)).unwrap();
        let file_url = format!(
            "file:///{}",
            target_yaml.display().to_string().replace('\\', "/")
        );
        assert!(matches!(
            read_local_yaml_subscription(Path::new(&file_url), &ParseLimits::default(), 10),
            Err(LocalImportError::InvalidPath)
        ));
        assert!(matches!(
            read_local_yaml_subscription(
                Path::new("https://example.com/sub.yaml"),
                &ParseLimits::default(),
                10
            ),
            Err(LocalImportError::InvalidPath)
        ));

        let missing = dir.path().join("missing.yaml");
        assert!(matches!(
            read_local_yaml_subscription(&missing, &ParseLimits::default(), 10),
            Err(LocalImportError::NotRegularFile)
        ));

        let dir_named_yaml = dir.path().join("folder.yaml");
        fs::create_dir(&dir_named_yaml).unwrap();
        assert!(matches!(
            read_local_yaml_subscription(&dir_named_yaml, &ParseLimits::default(), 10),
            Err(LocalImportError::NotRegularFile)
        ));

        let link_path = dir.path().join("link.yaml");
        let link_result = {
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&target_yaml, &link_path)
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&target_yaml, &link_path)
            }
        };
        if link_result.is_ok() {
            assert!(matches!(
                read_local_yaml_subscription(&link_path, &ParseLimits::default(), 10),
                Err(LocalImportError::NotRegularFile)
            ));
        }
    }

    #[test]
    fn local_yaml_malformed_inputs_and_secrets_never_leak() {
        let dir = tempfile::tempdir().unwrap();
        let cases: Vec<(&str, &[u8], &str)> = vec![
            ("bad-utf8.yaml", b"proxies:\n  - name: \xff\xfe", "utf-8"),
            (
                "dup-key.yaml",
                b"proxies:\n  - name: A\n    name: B\n    type: ss\n",
                "dup-key",
            ),
            (
                "bad-struct.yaml",
                b"proxies:\n  - name: OnlyNameSecretPassword\n",
                "struct",
            ),
            ("links.yaml", b"socks5://u:pw@socks.host:1080\n", "links"),
        ];
        for (file_name, bytes, tag) in cases {
            let p = dir.path().join(file_name);
            fs::write(&p, bytes).unwrap();
            let err = read_local_yaml_subscription(&p, &ParseLimits::default(), 10).unwrap_err();
            match tag {
                "utf-8" => assert!(matches!(
                    err,
                    LocalImportError::Parse(ParseError::InvalidUtf8)
                )),
                "dup-key" => assert!(matches!(
                    err,
                    LocalImportError::Parse(ParseError::InvalidYaml { .. })
                )),
                "struct" => {
                    assert!(matches!(
                        err,
                        LocalImportError::Parse(ParseError::InvalidStructure { .. })
                    ));
                    let dbg = format!("{err:?}");
                    let disp = err.to_string();
                    assert!(!disp.contains("OnlyNameSecretPassword"));
                    assert!(!dbg.contains("OnlyNameSecretPassword"));
                    assert!(!disp.contains("bad-struct"));
                    assert!(!disp.contains(file_name));
                }
                "links" => assert!(matches!(err, LocalImportError::NotYamlProfile)),
                _ => unreachable!(),
            }
        }

        let service = ProfileService::new(
            crate::profile::ProfileStore::new(dir.path().join("home")),
            crate::download::SubscriptionDownloader::new(
                crate::download::DownloadOptions::default(),
            )
            .unwrap(),
        );
        let missing_yaml = dir.path().join("very-secret-dir-name").join("missing.yaml");
        let err = service
            .import_local_yaml_file(&missing_yaml, None)
            .unwrap_err();
        assert!(matches!(err, SubscriptionError::LocalFile(_)));
        assert!(!err.to_string().contains("very-secret-dir-name"));
        assert!(!format!("{err:?}").contains("very-secret-dir-name"));

        let txt = dir.path().join("nope.txt");
        fs::write(&txt, sample_yaml(1)).unwrap();
        let err2 = service.import_local_yaml_file(&txt, None).unwrap_err();
        assert!(matches!(
            err2,
            SubscriptionError::LocalFile(LocalImportError::InvalidExtension)
        ));
    }

    #[test]
    fn local_yaml_rejects_base64_and_non_mapping_top_level() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let secret_yaml = sample_yaml(2);
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret_yaml.as_bytes());
        let wrapped_b64 = b64
            .as_bytes()
            .chunks(40)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");

        for (name, content, expect_empty) in [
            ("b64.yaml", b64.as_str(), false),
            ("b64-wrapped.yml", wrapped_b64.as_str(), false),
            (
                "seq.yaml",
                "- {name: TopSeqNodeSecret, type: direct}\n",
                false,
            ),
            (
                "scalar.yaml",
                "just a plain scalar SecretScalarToken\n",
                false,
            ),
            ("null.yaml", "null\n", false),
            ("empty.yaml", "   \n\t\n", true),
        ] {
            let p = dir.path().join(name);
            fs::write(&p, content).unwrap();
            let err = read_local_yaml_subscription(&p, &ParseLimits::default(), 10).unwrap_err();
            if expect_empty {
                assert!(matches!(
                    err,
                    LocalImportError::Parse(ParseError::EmptyResponse)
                ));
            } else {
                assert!(
                    matches!(err, LocalImportError::NotYamlProfile),
                    "{name} should be NotYamlProfile, got {err:?}"
                );
            }
            let disp = err.to_string();
            let dbg = format!("{err:?}");
            for forbidden in [
                name,
                "b64",
                "TopSeqNodeSecret",
                "SecretScalarToken",
                b64.get(..24).unwrap_or(""),
            ] {
                if !forbidden.is_empty() {
                    assert!(!disp.contains(forbidden), "{name} error leaked {forbidden}");
                    assert!(!dbg.contains(forbidden), "{name} Debug leaked {forbidden}");
                }
            }
        }

        let valid = dir.path().join("plain-mapping.yaml");
        fs::write(&valid, secret_yaml).unwrap();
        let norm = read_local_yaml_subscription(&valid, &ParseLimits::default(), 10).unwrap();
        assert_eq!(norm.proxy_count(), 2);
        assert_eq!(norm.format(), SourceFormat::MihomoYaml);
    }

    #[test]
    fn service_import_local_yaml_persists_as_local_profile_with_stable_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let yaml_path = dir.path().join("我的配置.yaml");
        fs::write(&yaml_path, sample_yaml(4)).unwrap();
        let service = ProfileService::new(
            crate::profile::ProfileStore::new(&home),
            crate::download::SubscriptionDownloader::new(
                crate::download::DownloadOptions::default(),
            )
            .unwrap(),
        );
        let out = service
            .import_local_yaml_file(&yaml_path, None)
            .expect("import succeeds");
        assert_eq!(out.imported_count, 4);
        assert!(out.active_revision.is_none());
        let store = crate::profile::ProfileStore::new(&home);
        let entry = store.find_profile(&out.profile_id).unwrap().unwrap();
        assert_eq!(entry.kind, crate::profile::ProfileKind::Local);
        assert_eq!(entry.name, "我的配置");
        assert!(entry.url.is_none());
        assert_eq!(
            entry.update_policy,
            crate::profile::SubscriptionUpdatePolicy::Auto
        );
        assert!(entry.user_agent.is_none());
    }
}
