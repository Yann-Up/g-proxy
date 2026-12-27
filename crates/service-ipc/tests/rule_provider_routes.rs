#![allow(clippy::unwrap_used)]

use percent_encoding::percent_decode_str;
use serde_json::json;
use service_ipc::route::encode_segment;
use service_ipc::{
    CoreMethod, CoreRequestCommand, CoreRoute, ServiceErrorCode, validate_core_request,
};
use uuid::Uuid;

fn core_cmd(
    method: CoreMethod,
    path: &str,
    query: &str,
    body: Option<serde_json::Value>,
) -> CoreRequestCommand {
    CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: Uuid::new_v4(),
        method,
        path: path.to_string(),
        query: query.to_string(),
        body,
    }
}

#[test]
fn rule_provider_list_and_refresh_routes_validate_canonical_paths_and_names() {
    let list = validate_core_request(&core_cmd(CoreMethod::Get, "/providers/rules", "", None))
        .expect("GET /providers/rules allowed");
    assert_eq!(list.route, CoreRoute::RuleProviders);
    assert_eq!(list.method, CoreMethod::Get);
    assert_eq!(list.path, "/providers/rules");
    assert!(list.query.is_empty() && list.body.is_none());
    assert_eq!(list.path_and_query(), "/providers/rules");

    let special = "规则 / + % a";
    let encoded_path = format!("/providers/rules/{}", encode_segment(special));
    let refresh = validate_core_request(&core_cmd(CoreMethod::Put, &encoded_path, "", None))
        .expect("PUT named rule provider allowed");
    assert_eq!(
        refresh.route,
        CoreRoute::UpdateRuleProvider {
            name: special.to_string()
        }
    );
    assert_eq!(refresh.path, encoded_path);
    assert!(refresh.query.is_empty() && refresh.body.is_none());

    let decoded = percent_decode_str(refresh.path.trim_start_matches("/providers/rules/"))
        .decode_utf8()
        .unwrap()
        .into_owned();
    assert_eq!(decoded, special);

    let raw_utf8 = validate_core_request(&core_cmd(
        CoreMethod::Put,
        "/providers/rules/规则",
        "",
        None,
    ))
    .unwrap();
    assert_eq!(
        raw_utf8.route,
        CoreRoute::UpdateRuleProvider {
            name: "规则".to_string()
        }
    );
    assert_eq!(
        raw_utf8.path,
        format!("/providers/rules/{}", encode_segment("规则"))
    );
}

#[test]
fn rule_provider_routes_enforce_exact_method_and_reject_healthcheck_and_subroutes() {
    for m in [
        CoreMethod::Put,
        CoreMethod::Post,
        CoreMethod::Patch,
        CoreMethod::Delete,
        CoreMethod::Head,
        CoreMethod::Options,
    ] {
        let err = core_cmd(m, "/providers/rules", "", None)
            .validate()
            .unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::MethodDenied, "{m:?}: {err}");
    }

    for m in [
        CoreMethod::Get,
        CoreMethod::Post,
        CoreMethod::Patch,
        CoreMethod::Delete,
        CoreMethod::Head,
        CoreMethod::Options,
    ] {
        let err = core_cmd(m, "/providers/rules/r1", "", None)
            .validate()
            .unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::MethodDenied, "{m:?}: {err}");
    }

    for m in [
        CoreMethod::Get,
        CoreMethod::Put,
        CoreMethod::Post,
        CoreMethod::Delete,
    ] {
        for path in [
            "/providers/rules/r1/healthcheck",
            "/providers/rules/r1/proxies",
            "/providers/rules/a/b",
            "/providers/rules/extra/deep",
        ] {
            let err = core_cmd(m, path, "", None).validate().unwrap_err();
            assert_eq!(
                err.code,
                ServiceErrorCode::RouteDenied,
                "{m:?} {path}: {err}"
            );
        }
    }
}

#[test]
fn rule_provider_routes_reject_query_body_traversal_and_malformed_escapes_without_secret_leak() {
    for path in ["/providers/rules", "/providers/rules/r1"] {
        let method = if path == "/providers/rules" {
            CoreMethod::Get
        } else {
            CoreMethod::Put
        };
        let q_err = core_cmd(method, path, "token=querySecret123", None)
            .validate()
            .unwrap_err();
        assert_eq!(q_err.code, ServiceErrorCode::InvalidQuery);

        let b_err = core_cmd(
            method,
            path,
            "",
            Some(json!({"path": "C:\\evil", "password": "bodySecret999"})),
        )
        .validate()
        .unwrap_err();
        assert_eq!(b_err.code, ServiceErrorCode::InvalidBody);

        for rendered in [
            q_err.to_string(),
            format!("{q_err:?}"),
            format!("{b_err:?}"),
        ] {
            assert!(!rendered.contains("querySecret123"));
            assert!(!rendered.contains("bodySecret999"));
        }
    }

    for bad_path in [
        "/providers/rules/..",
        "/providers/rules/.",
        "/providers/rules/%2e%2e",
        "/providers/rules/.%2e",
        "/providers/rules/%2e.",
        "/providers/rules/foo/%2e%2e",
        "/providers/rules/%",
        "/providers/rules/%ZZ",
        "//providers/rules",
        "/providers/rules//r1",
        "/providers/rules/a//b",
        "/providers\\rules",
        "/providers/rules/r1\\..",
    ] {
        let err = core_cmd(CoreMethod::Put, bad_path, "", None)
            .validate()
            .unwrap_err();
        assert!(
            matches!(
                err.code,
                ServiceErrorCode::InvalidPath | ServiceErrorCode::RouteDenied
            ),
            "{bad_path} -> {err:?}"
        );
        assert_eq!(
            core_cmd(CoreMethod::Get, bad_path, "", None)
                .validate()
                .unwrap_err()
                .code,
            err.code
        );
    }

    let long_seg = "a".repeat(1025);
    assert_eq!(
        core_cmd(
            CoreMethod::Put,
            &format!("/providers/rules/{long_seg}"),
            "",
            None,
        )
        .validate()
        .unwrap_err()
        .code,
        ServiceErrorCode::InvalidPath
    );
}
