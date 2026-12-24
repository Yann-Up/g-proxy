//! Streaming JSON helpers that reject duplicate object keys at ANY nesting depth during parsing,
//! before values are collapsed into `serde_json::Value`.

use std::collections::HashSet;

use serde::Deserializer;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::framing::MAX_CANONICAL_REQUEST_PREFIX_BYTES;

pub(crate) fn check_no_duplicate_keys(payload: &[u8]) -> Result<(), serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(payload);
    de.deserialize_any(NoDupCheckVisitor)?;
    de.end()
}

struct NoDupCheckVisitor;

struct NoDupCheckSeed;

impl<'de> DeserializeSeed<'de> for NoDupCheckSeed {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(NoDupCheckVisitor)
    }
}

impl<'de> Visitor<'de> for NoDupCheckVisitor {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value without duplicate object keys")
    }

    fn visit_bool<E: serde::de::Error>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E: serde::de::Error>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E: serde::de::Error>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(NoDupCheckVisitor)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element_seed(NoDupCheckSeed)?.is_some() {}
        Ok(())
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(M::Error::custom("duplicate object key in JSON"));
            }
            map.next_value_seed(NoDupCheckSeed)?;
        }
        Ok(())
    }
}

pub(crate) fn deserialize_no_dup_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Value, D::Error> {
    deserializer.deserialize_any(NoDupValueVisitor)
}

pub(crate) fn deserialize_opt_no_dup_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    let value = deserialize_no_dup_value(deserializer)?;
    if value.is_null() {
        Ok(None)
    } else {
        Ok(Some(value))
    }
}

struct NoDupValueVisitor;

pub(crate) struct NoDupValueSeed;

impl<'de> DeserializeSeed<'de> for NoDupValueSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserialize_no_dup_value(deserializer)
    }
}

impl<'de> Visitor<'de> for NoDupValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value without duplicate object keys")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite float is not valid JSON"))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserialize_no_dup_value(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(NoDupValueSeed)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<M: MapAccess<'de>>(self, mut access: M) -> Result<Self::Value, M::Error> {
        let mut seen = HashSet::new();
        let mut map = serde_json::Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(M::Error::custom("duplicate object key in JSON"));
            }
            let value = access.next_value_seed(NoDupValueSeed)?;
            map.insert(key, value);
        }
        Ok(Value::Object(map))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PrefixCheck {
    Complete(String),
    NeedMore,
    Invalid(&'static str),
}

fn skip_json_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn expect_lit(
    b: &[u8],
    i: &mut usize,
    lit: &[u8],
    reason: &'static str,
) -> Result<(), PrefixCheck> {
    let rem = b.len().saturating_sub(*i);
    let n = rem.min(lit.len());
    for k in 0..n {
        if b[*i + k] != lit[k] {
            return Err(PrefixCheck::Invalid(reason));
        }
    }
    if rem < lit.len() {
        return Err(PrefixCheck::NeedMore);
    }
    *i += lit.len();
    Ok(())
}

fn read_prefix_string(
    b: &[u8],
    i: &mut usize,
    max_bytes: usize,
    reason: &'static str,
) -> Result<Vec<u8>, PrefixCheck> {
    match b.get(*i) {
        None => return Err(PrefixCheck::NeedMore),
        Some(b'"') => *i += 1,
        Some(_) => return Err(PrefixCheck::Invalid(reason)),
    }
    let start = *i;
    while *i < b.len() {
        let ch = b[*i];
        if ch == b'"' {
            let out = b[start..*i].to_vec();
            *i += 1;
            return Ok(out);
        }
        if ch == b'\\' || ch < 0x20 {
            return Err(PrefixCheck::Invalid(reason));
        }
        *i += 1;
        if *i - start > max_bytes {
            return Err(PrefixCheck::Invalid(reason));
        }
    }
    Err(PrefixCheck::NeedMore)
}

fn canonical_prefix_inner(b: &[u8]) -> Result<(String, usize), PrefixCheck> {
    let mut i = 0usize;
    skip_json_ws(b, &mut i);
    expect_lit(
        b,
        &mut i,
        b"{",
        "request frame must start with a JSON object",
    )?;
    skip_json_ws(b, &mut i);
    expect_lit(
        b,
        &mut i,
        b"\"request_id\"",
        "first request field must be literal 'request_id' before command fields",
    )?;
    skip_json_ws(b, &mut i);
    expect_lit(b, &mut i, b":", "expected ':' after 'request_id'")?;
    skip_json_ws(b, &mut i);
    read_prefix_string(
        b,
        &mut i,
        128,
        "request_id value must be a string of at most 128 bytes",
    )?;
    skip_json_ws(b, &mut i);
    expect_lit(
        b,
        &mut i,
        b",",
        "expected ',' after request_id and then second field 'type'",
    )?;
    skip_json_ws(b, &mut i);
    expect_lit(
        b,
        &mut i,
        b"\"type\"",
        "second request field must be literal 'type' before all command fields",
    )?;
    skip_json_ws(b, &mut i);
    expect_lit(b, &mut i, b":", "expected ':' after 'type'")?;
    skip_json_ws(b, &mut i);
    let ty_bytes = read_prefix_string(
        b,
        &mut i,
        64,
        "type tag must be an unescaped string of at most 64 bytes",
    )?;
    if !ty_bytes
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    {
        return Err(PrefixCheck::Invalid(
            "type tag must contain only ASCII alphanumeric or '_' characters",
        ));
    }
    let ty = String::from_utf8(ty_bytes)
        .map_err(|_| PrefixCheck::Invalid("type tag must be valid ASCII"))?;
    Ok((ty, i))
}

pub(crate) fn check_canonical_prefix(bytes: &[u8]) -> PrefixCheck {
    match canonical_prefix_inner(bytes) {
        Ok((ty, end_pos)) => {
            if end_pos > MAX_CANONICAL_REQUEST_PREFIX_BYTES {
                PrefixCheck::Invalid(
                    "canonical request_id/type prefix exceeds MAX_CANONICAL_REQUEST_PREFIX_BYTES",
                )
            } else {
                PrefixCheck::Complete(ty)
            }
        }
        Err(PrefixCheck::NeedMore) if bytes.len() >= MAX_CANONICAL_REQUEST_PREFIX_BYTES => {
            PrefixCheck::Invalid(
                "canonical request_id/type prefix exceeds MAX_CANONICAL_REQUEST_PREFIX_BYTES",
            )
        }
        Err(reason) => reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_prefix_handles_whitespace_partial_and_reordered_inputs() {
        let full = b" \r\n\t { \"request_id\" : \"abc-123\" ,\n \"type\" : \"start_core\" , \"semantic_yaml\":\"x\"}";
        assert_eq!(
            check_canonical_prefix(full),
            PrefixCheck::Complete("start_core".to_string())
        );
        let needle = b"\"start_core\"";
        let type_done = full
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
            + needle.len();
        for cut in 0..type_done {
            match check_canonical_prefix(&full[..cut]) {
                PrefixCheck::NeedMore => {}
                other => panic!("expected NeedMore at cut {cut}, got {other:?}"),
            }
        }
        for cut in type_done..=full.len() {
            assert_eq!(
                check_canonical_prefix(&full[..cut]),
                PrefixCheck::Complete("start_core".to_string()),
                "expected Complete at cut {cut}"
            );
        }
        assert!(matches!(
            check_canonical_prefix(b"{\"type\":\"start_core\",\"request_id\":\"abc\"}"),
            PrefixCheck::Invalid(_)
        ));
        assert!(matches!(
            check_canonical_prefix(
                b"{\"request_id\":\"abc\",\"semantic_yaml\":\"x\",\"type\":\"start_core\"}"
            ),
            PrefixCheck::Invalid(_)
        ));
        assert_eq!(
            check_canonical_prefix(b"{\"request_id\":\"abc\",\"type\":\"stop_core\"}"),
            PrefixCheck::Complete("stop_core".to_string())
        );
    }
}
