//! Streaming JSON helpers that reject duplicate object keys at ANY nesting depth during parsing,
//! before values are collapsed into `serde_json::Value`.

use std::collections::HashSet;

use serde::Deserializer;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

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

pub(crate) fn extract_command_type_from_prefix(bytes: &[u8]) -> Option<String> {
    struct TypeVisitor<'a>(&'a mut Option<String>);
    impl<'de> Visitor<'de> for TypeVisitor<'_> {
        type Value = ();

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON object with a string 'type' field")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            while let Some(key) = map.next_key::<String>()? {
                if key == "type" {
                    let value = map.next_value::<String>()?;
                    *self.0 = Some(value);
                    return Ok(());
                }
                let _: serde::de::IgnoredAny = map.next_value()?;
            }
            Ok(())
        }
    }
    let mut found = None;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let _ = de.deserialize_map(TypeVisitor(&mut found));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_type_from_full_and_truncated_objects() {
        let full = br#"{"request_id":"x","type":"start_core","semantic_yaml":"..."}"#;
        assert_eq!(
            extract_command_type_from_prefix(full).as_deref(),
            Some("start_core")
        );
        let truncated = br#"{"request_id":"x","type":"apply_config","semantic_yaml":"unfinished"#;
        assert_eq!(
            extract_command_type_from_prefix(truncated).as_deref(),
            Some("apply_config")
        );
        assert_eq!(
            extract_command_type_from_prefix(br#"{"request_id":"x","type":"st"#),
            None
        );
    }
}
