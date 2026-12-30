#![allow(dead_code)]

use serde_json::Value;

pub fn canonical_json_string(value: &Value) -> String {
    let obj = value.as_object().expect("object value");
    let rid = obj.get("request_id").and_then(|v| v.as_str()).unwrap_or("");
    let ty = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let mut out = format!(
        "{{\"request_id\":{},\"type\":{}",
        serde_json::to_string(rid).unwrap(),
        serde_json::to_string(ty).unwrap()
    );
    for (k, v) in obj
        .iter()
        .filter(|(k, _)| k.as_str() != "request_id" && k.as_str() != "type")
    {
        out.push(',');
        out.push_str(&serde_json::to_string(k).unwrap());
        out.push(':');
        out.push_str(&serde_json::to_string(v).unwrap());
    }
    out.push('}');
    out
}

pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    canonical_json_string(value).into_bytes()
}
