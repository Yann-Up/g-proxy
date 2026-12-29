use super::*;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::json;

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap()
}

fn port_field(v: &Value) -> u64 {
    v.get("port")
        .and_then(Value::as_u64)
        .expect("port must be u64")
}

#[test]
fn ss_sip002_plain_percent_and_base64url_userinfo() {
    let uinfo = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:p@ss:w0rd");
    let plain = format!("ss://{uinfo}@example.com:8388#%E8%8A%82%E7%82%B9A");
    let plain2 = format!(
        "ss://{}@1.2.3.4:9000#name2",
        percent_encoding::utf8_percent_encode(
            "chacha20-ietf-poly1305:p@ss:1",
            percent_encoding::NON_ALPHANUMERIC
        )
    );
    let batch = parse_share_links(&format!("{plain}\n{plain2}"));
    assert_eq!(batch.imported_count(), 2, "skipped: {:?}", batch.skipped);
    assert_eq!(batch.skipped_count(), 0);
    let p0 = &batch.proxies[0];
    assert_eq!(str_field(p0, "name"), "节点A");
    assert_eq!(str_field(p0, "type"), "ss");
    assert_eq!(str_field(p0, "cipher"), "aes-256-gcm");
    assert_eq!(str_field(p0, "password"), "p@ss:w0rd");
    assert_eq!(port_field(p0), 8388);
    let p1 = &batch.proxies[1];
    assert_eq!(str_field(p1, "cipher"), "chacha20-ietf-poly1305");
    assert_eq!(str_field(p1, "password"), "p@ss:1");
    assert_eq!(port_field(p1), 9000);
}

#[test]
fn ss_legacy_base64_with_special_alphabet_and_plugin_skip() {
    let raw = "aes-256-gcm:p?ass~/word+123@10.0.0.2:8388";
    let b64 = STANDARD.encode(raw);
    assert!(b64.contains('+') || b64.contains('/'));
    let link = format!("ss://{b64}#legacy");
    let batch = parse_share_links(&link);
    assert_eq!(batch.imported_count(), 1, "skipped: {:?}", batch.skipped);
    assert_eq!(str_field(&batch.proxies[0], "password"), "p?ass~/word+123");
    assert_eq!(str_field(&batch.proxies[0], "server"), "10.0.0.2");

    let plugin_link = format!("ss://{b64}/?plugin=v2ray-plugin;mode=websocket#plug");
    let batch2 = parse_share_links(&plugin_link);
    assert_eq!(batch2.imported_count(), 0);
    assert_eq!(batch2.skipped_count(), 1);
    assert!(batch2.skipped[0].reason.contains("v2ray-plugin"));

    let plugin_sip002 =
        "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@example.com:8388?plugin=obfs-local;obfs=http#x";
    let batch3 = parse_share_links(plugin_sip002);
    assert_eq!(batch3.imported_count(), 0);
    assert!(batch3.skipped[0].reason.contains("obfs-local"));
}

#[test]
fn trojan_defaults_sni_ws_and_unsupported_transport() {
    let links = [
        "trojan://secretpass@example.com#T1",
        "trojan://p2@example.com:8443?sni=edge.example.com&allowInsecure=1&type=ws&path=%2Fws%2Fpath&host=cdn.example.com#T2",
        "trojan://p3@example.com:443?type=quic&peer=peer.example#T3",
    ];
    let batch = parse_share_links(&links.join("\n"));
    assert_eq!(batch.imported_count(), 2);
    assert_eq!(batch.skipped_count(), 1);
    assert!(batch.skipped[0].reason.contains("quic"));
    let p0 = &batch.proxies[0];
    assert_eq!(port_field(p0), 443);
    assert_eq!(str_field(p0, "password"), "secretpass");
    assert_eq!(p0.get("skip-cert-verify"), None);
    let p1 = &batch.proxies[1];
    assert_eq!(port_field(p1), 8443);
    assert_eq!(str_field(p1, "sni"), "edge.example.com");
    assert_eq!(str_field(p1, "network"), "ws");
    assert_eq!(
        p1.get("skip-cert-verify").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        p1.get("ws-opts")
            .and_then(|w| w.get("path"))
            .and_then(Value::as_str),
        Some("/ws/path")
    );
}

#[test]
fn vmess_string_and_number_fields_ws_tls_and_bad_values() {
    let v1 = json!({
        "ps": "vmess-1", "add": "vm.example.com", "port": "443", "id": "uuid-1",
        "aid": "0", "scy": "aes-128-gcm", "net": "ws", "type": "none",
        "host": "cdn.example.com", "path": "/vmess", "tls": "tls", "sni": "sni.example.com"
    });
    let v2 = json!({
        "ps": "vmess-2", "add": "10.0.0.3", "port": 8388, "id": "uuid-2",
        "aid": 64, "net": "tcp", "tls": ""
    });
    let v3 = json!({
        "ps": "bad-transport", "add": "h", "port": 80, "id": "u", "net": "xhttp"
    });
    let v4 = json!({
        "ps": "bad-tls", "add": "h", "port": 80, "id": "u", "net": "tcp", "tls": "reality"
    });
    let b1 = STANDARD.encode(v1.to_string());
    let b2 = STANDARD.encode(v2.to_string());
    let b3 = STANDARD.encode(v3.to_string());
    let b4 = STANDARD.encode(v4.to_string());
    let text = format!("vmess://{b1}\nvmess://{b2}\nvmess://{b3}\nvmess://{b4}\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 2);
    assert_eq!(batch.skipped_count(), 2);
    assert!(batch.skipped[0].reason.contains("xhttp"));
    assert!(batch.skipped[1].reason.contains("tls"));

    let p0 = &batch.proxies[0];
    assert_eq!(port_field(p0), 443);
    assert_eq!(str_field(p0, "network"), "ws");
    assert_eq!(p0.get("tls").and_then(Value::as_bool), Some(true));
    assert_eq!(str_field(p0, "servername"), "sni.example.com");
    assert_eq!(
        p0.get("ws-opts")
            .and_then(|w| w.get("path"))
            .and_then(Value::as_str),
        Some("/vmess")
    );
    let p1 = &batch.proxies[1];
    assert_eq!(port_field(p1), 8388);
    assert_eq!(p1.get("alterId").and_then(Value::as_u64), Some(64));
    assert_eq!(str_field(p1, "cipher"), "auto");
    assert_eq!(p1.get("tls").and_then(Value::as_bool), Some(false));
}

#[test]
fn vless_reality_ws_grpc_and_explicit_skips() {
    let reality = "vless://11111111-2222-3333-4444-555555555555@reality.example.com:443?type=tcp&security=reality&pbk=pubkey123&fp=chrome&sni=www.example.com&sid=ab12&flow=xtls-rprx-vision#Reality";
    let ws = "vless://22222222-2222-3333-4444-555555555555@ws.example.com:443?type=ws&security=tls&path=%2Fchat&host=ws.example.com&sni=ws.example.com#VlessWS";
    let grpc = "vless://33333333-2222-3333-4444-555555555555@grpc.example.com:443?type=grpc&security=tls&serviceName=my-grpc#VlessGrpc";
    let bad_transport = "vless://uuid@h.example.com:443?type=xhttp&security=tls#Skip1";
    let bad_reality = "vless://uuid@h.example.com:443?type=tcp&security=reality#Skip2";
    let bad_scheme = "anytls://supersecretpass@hy.example.com:443#AnyTlsSkip";
    let batch =
        parse_share_links(&[reality, ws, grpc, bad_transport, bad_reality, bad_scheme].join("\n"));
    assert_eq!(batch.imported_count(), 3);
    assert_eq!(batch.skipped_count(), 3);
    assert_eq!(batch.skipped[2].scheme.as_deref(), Some("anytls"));
    assert!(!batch.skipped[2].reason.contains("supersecretpass"));

    let r = &batch.proxies[0];
    assert_eq!(str_field(r, "type"), "vless");
    assert!(p_bool(r, "tls"));
    assert!(p_bool(r, "udp"));
    assert_eq!(str_field(r, "servername"), "www.example.com");
    assert_eq!(str_field(r, "client-fingerprint"), "chrome");
    assert_eq!(str_field(r, "flow"), "xtls-rprx-vision");
    assert_eq!(
        r.get("reality-opts")
            .and_then(|v| v.get("public-key"))
            .and_then(Value::as_str),
        Some("pubkey123")
    );

    let w = &batch.proxies[1];
    assert_eq!(str_field(w, "network"), "ws");
    assert_eq!(
        w.get("ws-opts")
            .and_then(|v| v.get("path"))
            .and_then(Value::as_str),
        Some("/chat")
    );

    let g = &batch.proxies[2];
    assert_eq!(str_field(g, "network"), "grpc");
    assert_eq!(
        g.get("grpc-opts")
            .and_then(|v| v.get("grpc-service-name"))
            .and_then(Value::as_str),
        Some("my-grpc")
    );
}

fn p_bool(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap()
}

#[test]
fn dedup_and_normalized_group_structure() {
    let text = [
        "trojan://p1@h1.com:443#Same",
        "trojan://p2@h2.com:443#Same",
        "trojan://p3@h3.com:443#Same 2",
    ]
    .join("\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 3);
    let names: Vec<&str> = batch.proxies.iter().map(|p| str_field(p, "name")).collect();
    let unique: HashSet<&&str> = names.iter().collect();
    assert_eq!(unique.len(), 3);

    let cfg = batch.into_normalized_value();
    let groups = cfg
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(str_field(&groups[0], "name"), "Proxy");
    assert_eq!(str_field(&groups[0], "type"), "select");
    let targets = groups[0]
        .get("proxies")
        .and_then(Value::as_sequence)
        .unwrap();
    assert_eq!(targets.len(), 4);
    assert_eq!(targets.last().and_then(Value::as_str), Some("DIRECT"));
    let rules = cfg.get("rules").and_then(Value::as_sequence).unwrap();
    assert_eq!(rules[0].as_str(), Some("MATCH,Proxy"));
}

#[test]
fn vless_allowinsecure_and_encryption_none_are_preserved() {
    let links = [
        "vless://u1@v.example.com:443?type=tcp&security=tls&encryption=none&allowInsecure=1#InsecureTls",
        "vless://u2@v.example.com:443?type=tcp&security=reality&pbk=pk&allowInsecure=true&peer=peer.example.com&alpn=h2,http/1.1#RealityInsecure",
        "vless://u3@v.example.com:443?type=tcp&security=tls&allowInsecure=0#SecureFalse",
    ]
    .join("\n");
    let batch = parse_share_links(&links);
    assert_eq!(batch.imported_count(), 3, "skipped: {:?}", batch.skipped);
    assert_eq!(batch.skipped_count(), 0);
    assert!(p_bool(&batch.proxies[0], "skip-cert-verify"));
    assert!(p_bool(&batch.proxies[1], "skip-cert-verify"));
    assert_eq!(
        str_field(&batch.proxies[1], "servername"),
        "peer.example.com"
    );
    assert_eq!(
        batch.proxies[1]
            .get("alpn")
            .and_then(Value::as_sequence)
            .map(|s| s.len()),
        Some(2)
    );
    assert!(!p_bool(&batch.proxies[2], "skip-cert-verify"));

    let yaml = serde_norway::to_string(&batch.into_normalized_value()).unwrap();
    assert!(yaml.contains("skip-cert-verify: true"));
    assert!(yaml.contains("alpn:"));
}

#[test]
fn vless_non_none_encryption_and_unknown_params_are_explicit_skips_without_leaks() {
    let links = [
        "vless://u@v.example.com:443?security=tls&encryption=xsecret-custom-key-material-123456#BadEnc",
        "vless://u@v.example.com:443?security=tls&pbk=pbk-on-tls#BadPbk",
        "vless://u@v.example.com:443?security=reality&pbk=pk&spx=%2Fsecretspider#BadSpx",
        "vless://u@v.example.com:443?type=tcp&path=%2Fws-path#BadTcpPath",
        "vless://u@v.example.com:443?type=ws&servicename=svc#BadWsService",
        "vless://u@v.example.com:443?type=grpc&host=grpc-host#BadGrpcHost",
        "vless://u@v.example.com:443?type=ws&headertype=http#BadHeader",
        "vless://u@v.example.com:443?type=tcp&allowInsecure=maybe#BadBool",
        "vless://u@v.example.com:443?type=tcp&allowInsecure=1&insecure=0#ConflictBool",
    ]
    .join("\n");
    let batch = parse_share_links(&links);
    assert_eq!(batch.imported_count(), 0);
    assert_eq!(batch.skipped_count(), 9);
    let r0 = &batch.skipped[0].reason;
    assert!(r0.contains("encryption"), "{r0}");
    assert!(!r0.contains("xsecret"), "encryption value leaked: {r0}");
    assert!(!batch.skipped[1].reason.contains("pbk-on-tls"));
    assert!(batch.skipped[2].reason.contains("spx"));
    assert!(!batch.skipped[2].reason.contains("secretspider"));
}

#[test]
fn trojan_ss_and_vmess_parameter_audit_never_drops_or_leaks() {
    let b64_plugin_inner = STANDARD.encode("aes-256-gcm:pw@host.example:8388?uot=1");
    let trojan_plugin =
        "trojan://pw@t.example.com:443?plugin=obfsplugin&encryption=supersecretencryptionval#T";
    let trojan_tcp_path = "trojan://pw@t.example.com:443?path=%2Funexpected#T2";
    let ss_unknown_param = format!("ss://{b64_plugin_inner}#SS");
    let ss_plugin_opts = "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@h.example.com:8388?plugin=obfs-local;obfs=http;obfs-host=topsecret-obfs-host.example.org#P";
    let vmess_extra = json!({
        "ps": "v-extra", "add": "h", "port": 443, "id": "id-1",
        "pluginOpts": "supersecret-plugin-opt-value"
    });
    let vmess_tcp_path = json!({
        "ps": "v-tcp-path", "add": "h", "port": 443, "id": "id-1",
        "net": "tcp", "path": "/should-not-drop"
    });
    let vmess_extra_b64 = STANDARD.encode(vmess_extra.to_string());
    let vmess_tcp_path_b64 = STANDARD.encode(vmess_tcp_path.to_string());
    let vmess_outer_query = format!(
        "vmess://{}?plugin=x",
        STANDARD.encode("{\"add\":\"h\",\"port\":1,\"id\":\"x\"}".as_bytes())
    );
    let vmess_outer_b64 = format!(
        "vmess://{}?uot=1",
        STANDARD.encode("{\"add\":\"h\",\"port\":443,\"id\":\"x\"}".as_bytes())
    );

    let text = [
        trojan_plugin.to_string(),
        trojan_tcp_path.to_string(),
        ss_unknown_param,
        ss_plugin_opts.to_string(),
        format!("vmess://{vmess_extra_b64}"),
        format!("vmess://{vmess_tcp_path_b64}"),
        vmess_outer_query,
        vmess_outer_b64,
    ]
    .join("\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 0);
    assert_eq!(batch.skipped_count(), 8);
    for skipped in &batch.skipped {
        assert!(
            !skipped.reason.contains("supersecret"),
            "leaked in {}",
            skipped.reason
        );
        assert!(
            !skipped.reason.contains("topsecret"),
            "leaked in {}",
            skipped.reason
        );
        assert!(
            !skipped.reason.contains("should-not-drop"),
            "leaked in {}",
            skipped.reason
        );
    }
    assert!(batch.skipped[3].reason.contains("obfs-local"));

    let ok_insecure = parse_share_links("trojan://pw@t.example.com:443?insecure=1#OkTrojan");
    assert_eq!(ok_insecure.imported_count(), 1);
    assert!(p_bool(&ok_insecure.proxies[0], "skip-cert-verify"));
}

#[test]
fn duplicate_case_insensitive_query_keys_rejected_safely() {
    let b64 = STANDARD.encode("{\"add\":\"h\",\"port\":443,\"id\":\"id\"}");
    let links = [
        "vless://u@v.example.com:443?security=tls&encryption=secret-nonstandard-enc-value&encryption=none#DupEncOrder",
        "vless://u@v.example.com:443?security=tls&encryption=none&encryption=none#DupEncSame",
        "vless://u@v.example.com:443?security=tls&encryption=none&Encryption=other-secret-value#DupEncCase",
        "vless://u@v.example.com:443?security=tls&%65ncryption=none&encryption=none#DupEncPct",
        "vless://u@v.example.com:443?type=tcp&allowInsecure=1&allowInsecure=0#DupInsecureDiff",
        "vless://u@v.example.com:443?type=tcp&allowInsecure=1&allowInsecure=1#DupInsecureSame",
        "vless://u@v.example.com:443?type=tcp&allowInsecure=0&AllowInsecure=1#DupInsecureCase",
        "trojan://pw@t.example.com:443?allowInsecure=0&allowinsecure=1#DupTrojanInsecure",
        "trojan://pw@t.example.com:443?sni=first.example.com&snI=second.example.com#DupTrojanSni",
        &format!("vmess://{b64}?uot=1&uot=0#DupVmessOuter"),
    ]
    .join("\n");
    let batch = parse_share_links(&links);
    assert_eq!(batch.imported_count(), 0, "duplicates bypassed validation");
    assert_eq!(batch.skipped_count(), 10);
    for entry in &batch.skipped {
        assert!(
            entry.reason.contains("duplicate"),
            "expected duplicate reason, got: {}",
            entry.reason
        );
        for secret in [
            "secret-nonstandard-enc-value",
            "other-secret-value",
            "first.example.com",
            "second.example.com",
        ] {
            assert!(
                !entry.reason.contains(secret),
                "value leaked in {}",
                entry.reason
            );
        }
    }
}

#[test]
fn share_link_batch_debug_and_assert_failure_are_redacted() {
    use std::sync::{Arc, Mutex};

    let ss_marker = "SS_PASS_MARKER_aa99bb";
    let trojan_marker = "TROJAN_PASS_MARKER_cc88dd";
    let vmess_uuid = "vmess-uuid-marker-102030";
    let vless_uuid = "vless-uuid-marker-405060";
    let b64 = STANDARD.encode(
        format!("{{\"ps\":\"m\",\"add\":\"h.example.com\",\"port\":443,\"id\":\"{vmess_uuid}\"}}")
            .as_bytes(),
    );
    let text = format!(
        "ss://{}@h.example.com:8388#ss1\ntrojan://{trojan_marker}@t.example.com:443#t1\nvmess://{b64}\nvless://{vless_uuid}@v.example.com:443#v1\nwireguard://unsupported-link-marker@hy.example:51820#skip1\n",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("aes-256-gcm:{ss_marker}"))
    );
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 4);
    assert_eq!(batch.skipped_count(), 1);

    let markers = [
        ss_marker,
        trojan_marker,
        vmess_uuid,
        vless_uuid,
        "unsupported-link-marker",
    ];
    for formatted in [format!("{batch:?}"), format!("{batch:#?}")] {
        assert!(formatted.contains("imported_count: 4"), "{formatted}");
        assert!(formatted.contains("skipped_count: 1"), "{formatted}");
        for m in &markers {
            assert!(
                !formatted.contains(m),
                "credential marker {m} leaked in {formatted}"
            );
        }
    }

    let captured = Arc::new(Mutex::new(String::new()));
    let captured_hook = captured.clone();
    type PanicFn = dyn for<'a> Fn(&std::panic::PanicHookInfo<'a>) + Send + Sync + 'static;
    let default_hook: Arc<PanicFn> = Arc::from(std::panic::take_hook());
    let default_hook_inner = default_hook.clone();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.to_string();
        if msg.contains("ShareLinkBatch") {
            *captured_hook.lock().unwrap() = msg;
        } else {
            default_hook_inner(info);
        }
    }));

    let left = batch.clone();
    let right = ShareLinkBatch {
        proxies: Vec::new(),
        skipped: Vec::new(),
    };
    let panicked = std::panic::catch_unwind(|| {
        assert_eq!(left, right);
    });
    let _installed_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| default_hook(info)));
    assert!(panicked.is_err());

    let failure_msg = captured.lock().unwrap().clone();
    assert!(
        failure_msg.contains("ShareLinkBatch"),
        "captured panic: {failure_msg}"
    );
    for m in &markers {
        assert!(
            !failure_msg.contains(m),
            "marker {m} leaked in assertion failure: {failure_msg}"
        );
    }
}

#[test]
fn preview_share_links_matches_real_parser_and_redacts() {
    let secret_pw = "preview-secret-password-123";
    let text = format!(
        "trojan://{secret_pw}@t.example.com:443#My%40Node\nnot-a-link\nvmess://{}\n",
        base64::engine::general_purpose::STANDARD.encode(b"{\"ps\":\"VM1\",\"add\":\"v.example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\"}")
    );
    let preview = preview_share_links(&text);
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.items[0].scheme, "trojan");
    assert_eq!(preview.items[0].display_name, "MyNode");
    assert_eq!(preview.items[0].line, 1);
    assert_eq!(preview.items[1].scheme, "vmess");
    assert_eq!(preview.items[1].display_name, "VM1");
    assert_eq!(preview.skipped.len(), 1);
    assert_eq!(preview.skipped[0].line, 2);

    let bad_plugin = preview_share_links(
        "ss://YWVzLTEyOC1nY206cGFzc3dvcmQtdG9wLXNlY3JldA==@s.example.com:8388/?plugin=evil%20%40name",
    );
    assert!(bad_plugin.items.is_empty());
    let rendered = format!("{bad_plugin:?}");
    assert!(!rendered.contains("passwd-top-secret"));
    assert!(!rendered.contains("evil name"));

    let batch = parse_share_links(&text);
    assert_eq!(preview.items.len(), batch.imported_count());
    assert_eq!(preview.skipped.len(), batch.skipped_count());
}

#[test]
fn builtin_names_are_preserved_and_colliding_nodes_deduped() {
    let text = [
        "trojan://p1@h1.example:443#DIRECT",
        "trojan://p2@h2.example:443#REJECT",
        "trojan://p3@h3.example:443#GLOBAL",
        "trojan://p4@h4.example:443#Proxy",
        "trojan://p5@h5.example:443#DIRECT",
    ]
    .join("\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 5, "skipped: {:?}", batch.skipped);
    let names: Vec<&str> = batch.proxies.iter().map(|p| str_field(p, "name")).collect();
    assert_eq!(names.len(), 5);
    for reserved in RESERVED_BUILTIN_NAMES {
        assert!(
            !names.contains(&reserved),
            "node name collided with built-in {reserved}: {names:?}"
        );
    }
    assert_ne!(names[0], names[4]);

    let cfg = share_links_to_config(batch.proxies.clone());
    let groups = cfg
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .unwrap();
    assert_eq!(str_field(&groups[0], "name"), "Proxy");
    let targets: Vec<&str> = groups[0]
        .get("proxies")
        .and_then(Value::as_sequence)
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        targets.iter().filter(|t| **t == "DIRECT").count(),
        1,
        "group targets must contain DIRECT exactly once: {targets:?}"
    );

    let preview = preview_share_links(&text);
    let preview_names: Vec<&str> = preview
        .items
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    assert_eq!(preview_names, names);
}

#[test]
fn trojan_and_vless_colon_userinfo_and_case_insensitive_schemes() {
    let text = [
        "TROJAN://pa:ss:word@trojan.example.com:443#TrojanColon",
        "trojan://pa%3Ass@trojan.example.com:443#TrojanPctColon",
        "SS://YWVzLTEyOC1nY206cGFzc3dvcmQ=@ss.example.com:8388#SsUpper",
        "VLESS://user:pass@vless.example.com:443#VlessColon",
    ]
    .join("\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 4, "skipped: {:?}", batch.skipped);
    assert_eq!(str_field(&batch.proxies[0], "password"), "pa:ss:word");
    assert_eq!(str_field(&batch.proxies[1], "password"), "pa:ss");
    assert_eq!(str_field(&batch.proxies[2], "type"), "ss");
    assert_eq!(str_field(&batch.proxies[3], "uuid"), "user:pass");

    let vmess_payload = STANDARD.encode("{\"add\":\"h\",\"port\":443,\"id\":\"u\"}");
    let vmess = format!("VmEsS://{vmess_payload}");
    let vb = parse_share_links(&vmess);
    assert_eq!(vb.imported_count(), 1, "skipped: {:?}", vb.skipped);
}

#[test]
fn hysteria2_and_hy2_parse_credentials_ipv6_tls_obfs_and_bandwidth() {
    let text = [
        "hysteria2://pw%40secret@[2001:db8::1]:8443?sni=sni.example.com&insecure=1&obfs=salamander&obfs-password=obfsPw&alpn=h3,h2&up=100%20Mbps&down=50.5mbps#%E9%AB%98%E9%80%9F%E8%8A%82%E7%82%B9",
        "hy2://:token%3Ainner@example.org#Second",
        "HY2://plainPass@1.2.3.4",
        "hysteria2://pa:ss:word@colon.example:443?obfs=salamander&obfs-password=obfs%20pw",
    ]
    .join("\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 4, "skipped: {:?}", batch.skipped);
    assert_eq!(batch.skipped_count(), 0);

    let p0 = &batch.proxies[0];
    assert_eq!(str_field(p0, "type"), "hysteria2");
    assert_eq!(str_field(p0, "name"), "高速节点");
    assert_eq!(str_field(p0, "password"), "pw@secret");
    assert_eq!(str_field(p0, "server"), "2001:db8::1");
    assert_eq!(port_field(p0), 8443);
    assert_eq!(str_field(p0, "sni"), "sni.example.com");
    assert_eq!(
        p0.get("skip-cert-verify").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(str_field(p0, "obfs"), "salamander");
    assert_eq!(str_field(p0, "obfs-password"), "obfsPw");
    assert_eq!(
        str_field(p0, "up"),
        "100 Mbps",
        "decoded bandwidth string expected"
    );
    assert_eq!(str_field(p0, "down"), "50.5mbps");
    let alpn: Vec<&str> = p0
        .get("alpn")
        .and_then(Value::as_sequence)
        .expect("alpn sequence")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(alpn, ["h3", "h2"]);

    let p1 = &batch.proxies[1];
    assert_eq!(str_field(p1, "password"), "token:inner");
    assert_eq!(port_field(p1), 443);
    assert_eq!(str_field(p1, "server"), "example.org");
    assert_eq!(str_field(p1, "name"), "Second");

    let p2 = &batch.proxies[2];
    assert_eq!(str_field(p2, "password"), "plainPass");
    assert_eq!(port_field(p2), 443);
    assert_eq!(str_field(p2, "name"), "1.2.3.4:443");
    assert!(p2.get("skip-cert-verify").is_none());

    let p3 = &batch.proxies[3];
    assert_eq!(str_field(p3, "password"), "pa:ss:word");
    assert_eq!(str_field(p3, "obfs-password"), "obfs pw");
}

#[test]
fn tuic_parses_credentials_aliases_and_validates_modes() {
    let text = [
        "tuic://00000000-1111-2222-3333-444444444444:p%40ss%3Aword@tuic.example.com:8443?sni=tuic-sni.example.com&alpn=h3,h2&congestion_control=bbr&udp_relay_mode=quic&insecure=true#TUIC%20Node",
        "tuic://u2:p2@[2001:db8::2]:443?congestion-controller=cubic&udp-relay-mode=native#Kebab",
        "TUIC://u3:p3@3.3.3.3#Defaults",
    ]
    .join("\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 3, "skipped: {:?}", batch.skipped);
    assert_eq!(batch.skipped_count(), 0);

    let p0 = &batch.proxies[0];
    assert_eq!(str_field(p0, "type"), "tuic");
    assert_eq!(
        str_field(p0, "uuid"),
        "00000000-1111-2222-3333-444444444444"
    );
    assert_eq!(str_field(p0, "password"), "p@ss:word");
    assert_eq!(port_field(p0), 8443);
    assert_eq!(str_field(p0, "sni"), "tuic-sni.example.com");
    assert_eq!(str_field(p0, "congestion-controller"), "bbr");
    assert_eq!(str_field(p0, "udp-relay-mode"), "quic");
    assert_eq!(
        p0.get("skip-cert-verify").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(str_field(p0, "name"), "TUIC Node");
    assert_eq!(
        p0.get("alpn").and_then(Value::as_sequence).map(Vec::len),
        Some(2)
    );

    let p1 = &batch.proxies[1];
    assert_eq!(str_field(p1, "server"), "2001:db8::2");
    assert_eq!(str_field(p1, "congestion-controller"), "cubic");
    assert_eq!(str_field(p1, "udp-relay-mode"), "native");

    let p2 = &batch.proxies[2];
    assert_eq!(str_field(p2, "uuid"), "u3");
    assert_eq!(port_field(p2), 443);
    assert!(p2.get("congestion-controller").is_none());
    assert!(p2.get("udp-relay-mode").is_none());
}

#[test]
fn socks5_parses_credentials_defaults_and_udp_flag() {
    let text = [
        "socks5://user%40name:p%3Ass%23word@127.0.0.1:10808?udp=0#Socks5%20Local",
        "socks5://[2001:db8::3]:1081#V6Socks",
        "socks5://alice@proxy.example.com",
    ]
    .join("\n");
    let batch = parse_share_links(&text);
    assert_eq!(batch.imported_count(), 3, "skipped: {:?}", batch.skipped);
    assert_eq!(batch.skipped_count(), 0);

    let p0 = &batch.proxies[0];
    assert_eq!(str_field(p0, "type"), "socks5");
    assert_eq!(str_field(p0, "username"), "user@name");
    assert_eq!(str_field(p0, "password"), "p:ss#word");
    assert_eq!(str_field(p0, "server"), "127.0.0.1");
    assert_eq!(port_field(p0), 10808);
    assert_eq!(p0.get("udp").and_then(Value::as_bool), Some(false));
    assert_eq!(str_field(p0, "name"), "Socks5 Local");

    let p1 = &batch.proxies[1];
    assert_eq!(str_field(p1, "server"), "2001:db8::3");
    assert_eq!(port_field(p1), 1081);
    assert_eq!(p1.get("udp").and_then(Value::as_bool), Some(true));
    assert!(p1.get("username").is_none());

    let p2 = &batch.proxies[2];
    assert_eq!(str_field(p2, "username"), "alice");
    assert_eq!(port_field(p2), 1080);
}

#[test]
fn new_protocols_skip_unsupported_parameters_without_silent_loss_or_secret_leak() {
    let lines = [
        ("hysteria2://pwSecret@h1:443?mport=20000-30000", "mport"),
        ("hysteria2://pwSecret@h1:443?foo=SuperSecretToken", "foo"),
        ("hysteria2://pwSecret@h1:443?obfs=http", "obfs"),
        (
            "hysteria2://pwSecret@h1:443?obfs=salamander",
            "obfs-password",
        ),
        (
            "hysteria2://pwSecret@h1:443?obfs-password=OnlyPwSecret",
            "obfs-password",
        ),
        (
            "hysteria2://pwSecret@h1:443?insecure=1&Insecure=0",
            "insecure",
        ),
        ("hysteria2://example.com:443", "password"),
        ("hy2://pwSecret@h1:0", "0"),
        ("hy2://pwSecret@h1:443/extra/path", "path"),
        ("tuic://uuid1:p1@h2:443?token=LegacyTokenSecret", "token"),
        ("tuic://uuid1:p1@h2:443?congestion_control=reno", "reno"),
        ("tuic://uuid1:p1@h2:443?udp_relay_mode=bogus", "bogus"),
        (
            "tuic://uuid1:p1@h2:443?congestion_control=bbr&congestion-controller=cubic",
            "conflicting",
        ),
        ("tuic://uuid1:pSecretOnly@h2:0", "0"),
        ("tuic://uuid1:p1@h2:443?peer=a.example&p2=x", "p2"),
        ("socks5://:passOnlySecret@h3:1080", "username"),
        ("socks5://user:passSecret@h3:1080?udp=maybe", "boolean"),
        (
            "socks5://user:passSecret@h3:1080?plugin=PluginSecret",
            "plugin",
        ),
        ("socks5://user:passSecret@h3", ""),
        (
            "wireguard://privateKeySecret@wg.example.com:51820#wg",
            "publickey",
        ),
        ("tuic://%FF:p1@h2:443", "UTF-8"),
    ];

    let mut skipped_expected = 0usize;
    let mut text = String::new();
    for (line, needle) in &lines {
        if line == &"socks5://user:passSecret@h3" {
            continue;
        }
        text.push_str(line);
        text.push('\n');
        skipped_expected += 1;
        let batch = parse_share_links(line);
        assert_eq!(batch.imported_count(), 0, "must skip {line}: {batch:?}");
        assert_eq!(batch.skipped_count(), 1);
        let reason = &batch.skipped[0].reason;
        if !needle.is_empty() {
            assert!(
                reason.contains(needle),
                "reason '{reason}' for {line} should mention {needle}"
            );
        }
        for forbidden in [
            "pwSecret",
            "SuperSecretToken",
            "OnlyPwSecret",
            "LegacyTokenSecret",
            "pSecretOnly",
            "passOnlySecret",
            "passSecret",
            "PluginSecret",
            "privateKeySecret",
        ] {
            assert!(
                !reason.contains(forbidden),
                "skip reason leaked credential '{forbidden}': {reason}"
            );
            assert!(!format!("{batch:?}").contains(forbidden));
        }
    }
    assert_eq!(skipped_expected, 20);

    let anon = parse_share_links("socks5://user:passSecret@h3");
    assert_eq!(anon.imported_count(), 1);
    assert_eq!(port_field(&anon.proxies[0]), 1080);

    let preview = preview_share_links("anytls://key@host:51820#any\nhysteria2://goodpw@h2:443#ok");
    assert_eq!(preview.items.len(), 1);
    assert_eq!(preview.skipped.len(), 1);
    assert_eq!(preview.skipped[0].scheme, "anytls");
    assert!(preview.skipped[0].reason.contains("anytls"));

    let wg_ok = parse_share_links(
        "wireguard://privKeyBase64%2B123%3D@wg.example.com:51820?publickey=pubKeyBase64%3D&address=10.0.0.2/32,fd00::2/128&mtu=1420&reserved=1,2,3&presharedkey=pskSecret&udp=1#WG-US",
    );
    assert_eq!(wg_ok.imported_count(), 1, "skipped: {:?}", wg_ok.skipped);
    let wg_node = &wg_ok.proxies[0];
    assert_eq!(str_field(wg_node, "type"), "wireguard");
    assert_eq!(str_field(wg_node, "name"), "WG-US");
    assert_eq!(str_field(wg_node, "server"), "wg.example.com");
    assert_eq!(port_field(wg_node), 51820);
    assert_eq!(str_field(wg_node, "private-key"), "privKeyBase64+123=");
    assert_eq!(str_field(wg_node, "public-key"), "pubKeyBase64=");
    assert_eq!(str_field(wg_node, "ip"), "10.0.0.2");
    assert_eq!(str_field(wg_node, "ipv6"), "fd00::2");
    assert_eq!(str_field(wg_node, "pre-shared-key"), "pskSecret");
    assert_eq!(wg_node.get("mtu").and_then(Value::as_u64), Some(1420));
    assert!(p_bool(wg_node, "udp"));
}

#[test]
fn hysteria2_obfs_password_strict_percent_decoding_and_redaction() {
    let ok = parse_share_links(
        "hysteria2://mainpw@h.example.com:443?obfs=salamander&obfs-password=strict%20pw%2Bplus+literal#ok",
    );
    assert_eq!(ok.imported_count(), 1, "skipped: {:?}", ok.skipped);
    assert_eq!(
        str_field(&ok.proxies[0], "obfs-password"),
        "strict pw+plus+literal"
    );

    let upper_key = parse_share_links(
        "hysteria2://mainpw@h.example.com:443?obfs=salamander&OBFS-PASSWORD=Upper%40Case",
    );
    assert_eq!(upper_key.imported_count(), 1);
    assert_eq!(
        str_field(&upper_key.proxies[0], "obfs-password"),
        "Upper@Case"
    );

    for raw_val in [
        "%FF",
        "SecretObfsPrefix%0ATail",
        "SecretObfsPrefix%00Tail",
        "SecretObfsPrefix%7FTail",
        "SecretObfsPrefix%E4%B8%Tail",
    ] {
        let link = format!(
            "hysteria2://mainpwSecret@h.example.com:443?obfs=salamander&obfs-password={raw_val}#node"
        );
        let batch = parse_share_links(&link);
        assert_eq!(
            batch.imported_count(),
            0,
            "must skip invalid obfs-password {raw_val}"
        );
        assert_eq!(batch.skipped_count(), 1);
        let reason = &batch.skipped[0].reason;
        assert!(
            reason.contains("obfs-password"),
            "unexpected reason: {reason}"
        );
        assert!(reason.contains("UTF-8") || reason.contains("invalid characters"));
        let dbg = format!("{batch:?}");
        for forbidden in [
            "SecretObfsPrefix",
            "Tail",
            "mainpwSecret",
            "%FF",
            "\u{fffd}",
        ] {
            assert!(
                !reason.contains(forbidden),
                "reason leaked {forbidden}: {reason}"
            );
            assert!(
                !dbg.contains(forbidden),
                "batch Debug leaked {forbidden}: {dbg}"
            );
        }
    }

    let long_val = format!("SecretLongObfs{}", "a".repeat(1100));
    let long_link =
        format!("hysteria2://mainpw@h.example.com:443?obfs=salamander&obfs-password={long_val}");
    let long_batch = parse_share_links(&long_link);
    assert_eq!(long_batch.imported_count(), 0);
    assert!(!long_batch.skipped[0].reason.contains("SecretLongObfs"));

    let dup = parse_share_links(
        "hysteria2://pw@h.example.com:443?obfs=salamander&obfs-password=one&Obfs-Password=two",
    );
    assert_eq!(dup.imported_count(), 0);
    assert!(dup.skipped[0].reason.contains("duplicate"));
}

#[test]
fn parse_subscription_accepts_new_share_links_end_to_end() {
    use crate::normalize::{ParseLimits, SourceFormat, parse_subscription};
    let text = "hy2://pass1@hy2.example.com:443?sni=hy2.example.com#HY2\n\
                tuic://u1:p1@tuic.example.com:443?congestion_control=bbr#TUIC\n\
                socks5://user1:pass2@socks.example.com:1080#SOCKS\n\
                hysteria2://p2@bad.example.com:443?unsupportedParam=1#SKIP\n";
    let normalized = parse_subscription(text.as_bytes(), &ParseLimits::default())
        .expect("new protocols normalize");
    assert_eq!(normalized.format(), SourceFormat::ShareLinks);
    assert_eq!(normalized.imported_count(), 3);
    assert_eq!(normalized.skipped_count(), 1);
    assert_eq!(normalized.skipped()[0].scheme.as_deref(), Some("hysteria2"));
    assert!(!normalized.skipped()[0].reason.contains("1#SKIP"));
}
