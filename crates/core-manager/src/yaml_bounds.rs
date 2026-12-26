use std::fmt;

use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde_norway::mapping::Entry;
use serde_norway::value::{Tag, TaggedValue};
use serde_norway::{Mapping, Sequence, Value};

use crate::error::ParseError;
use crate::subscription::ParseLimits;

pub fn parse_yaml_value_bounded(text: &str, limits: &ParseLimits) -> Result<Value, ParseError> {
    if text.len() > limits.max_input_bytes {
        return Err(ParseError::InputTooLarge {
            limit: limits.max_input_bytes,
        });
    }
    let mut budget = Budget {
        max_depth: limits.max_yaml_depth,
        max_nodes: limits.max_yaml_nodes,
        max_scalar_bytes: limits.max_normalized_bytes.saturating_mul(2),
        node_count: 0,
        total_scalar_bytes: 0,
        failure: None,
    };
    let result = BoundedSeed {
        budget: &mut budget,
        depth: 1,
    }
    .deserialize(serde_norway::Deserializer::from_str(text));

    match result {
        Ok(value) => Ok(value),
        Err(err) => Err(budget.failure.unwrap_or_else(|| ParseError::InvalidYaml {
            line: err.location().map(|l| l.line()),
            column: err.location().map(|l| l.column()),
        })),
    }
}

struct Budget {
    max_depth: usize,
    max_nodes: usize,
    max_scalar_bytes: usize,
    node_count: usize,
    total_scalar_bytes: usize,
    failure: Option<ParseError>,
}

impl Budget {
    fn fail<E: de::Error>(&mut self, err: ParseError) -> E {
        if self.failure.is_none() {
            self.failure = Some(err);
        }
        E::custom("YAML parse budget exceeded")
    }

    fn enter_node<E: de::Error>(&mut self, depth: usize) -> Result<(), E> {
        if depth > self.max_depth {
            return Err(self.fail(ParseError::YamlTooDeep {
                max_depth: self.max_depth,
            }));
        }
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > self.max_nodes {
            return Err(self.fail(ParseError::YamlTooManyNodes {
                max_nodes: self.max_nodes,
            }));
        }
        Ok(())
    }

    fn add_scalar_bytes<E: de::Error>(&mut self, len: usize) -> Result<(), E> {
        self.total_scalar_bytes = self.total_scalar_bytes.saturating_add(len);
        if self.total_scalar_bytes > self.max_scalar_bytes {
            return Err(self.fail(ParseError::NormalizedTooLarge {
                limit: self.max_scalar_bytes,
            }));
        }
        Ok(())
    }
}

struct BoundedSeed<'a> {
    budget: &'a mut Budget,
    depth: usize,
}

impl<'de, 'a> DeserializeSeed<'de> for BoundedSeed<'a> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.budget.enter_node(self.depth)?;
        deserializer.deserialize_any(BoundedVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct TagSeed<'a> {
    budget: &'a mut Budget,
}

impl<'de, 'a> DeserializeSeed<'de> for TagSeed<'a> {
    type Value = Tag;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Tag, D::Error> {
        deserializer.deserialize_str(TagVisitor {
            budget: self.budget,
        })
    }
}

struct TagVisitor<'a> {
    budget: &'a mut Budget,
}

impl<'a> TagVisitor<'a> {
    fn make_tag<E: de::Error>(self, s: &str) -> Result<Tag, E> {
        self.budget.add_scalar_bytes(s.len())?;
        if s.is_empty() {
            return Err(de::Error::custom("empty YAML tag"));
        }
        Ok(Tag::new(s.to_owned()))
    }
}

impl<'de, 'a> Visitor<'de> for TagVisitor<'a> {
    type Value = Tag;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a YAML tag string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Tag, E> {
        self.make_tag(v)
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Tag, E> {
        self.make_tag(v)
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Tag, E> {
        self.budget.add_scalar_bytes(v.len())?;
        if v.is_empty() {
            return Err(de::Error::custom("empty YAML tag"));
        }
        Ok(Tag::new(v))
    }
}

struct BoundedVisitor<'a> {
    budget: &'a mut Budget,
    depth: usize,
}

impl<'a> BoundedVisitor<'a> {
    fn string_value<E: de::Error>(self, s: &str) -> Result<Value, E> {
        self.budget.add_scalar_bytes(s.len())?;
        Ok(Value::String(s.to_owned()))
    }
}

impl<'de, 'a> Visitor<'de> for BoundedVisitor<'a> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any bounded YAML value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        self.string_value(v)
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Value, E> {
        self.string_value(v)
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        self.budget.add_scalar_bytes(v.len())?;
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        BoundedSeed {
            budget: self.budget,
            depth: self.depth,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Sequence::new();
        loop {
            let child = BoundedSeed {
                budget: &mut *self.budget,
                depth: self.depth.saturating_add(1),
            };
            match seq.next_element_seed(child)? {
                Some(item) => out.push(item),
                None => break,
            }
        }
        Ok(Value::Sequence(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Mapping::new();
        loop {
            let key_seed = BoundedSeed {
                budget: &mut *self.budget,
                depth: self.depth.saturating_add(1),
            };
            let Some(key) = map.next_key_seed(key_seed)? else {
                break;
            };
            match out.entry(key) {
                Entry::Vacant(entry) => {
                    let value_seed = BoundedSeed {
                        budget: &mut *self.budget,
                        depth: self.depth.saturating_add(1),
                    };
                    let value = map.next_value_seed(value_seed)?;
                    entry.insert(value);
                }
                Entry::Occupied(_) => {
                    return Err(de::Error::custom("duplicate YAML mapping key"));
                }
            }
        }
        Ok(Value::Mapping(out))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Value, A::Error> {
        let (tag, contents) = data.variant_seed(TagSeed {
            budget: self.budget,
        })?;
        let value = contents.newtype_variant_seed(BoundedSeed {
            budget: self.budget,
            depth: self.depth,
        })?;
        Ok(Value::Tagged(Box::new(TaggedValue { tag, value })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn anchor_scalar_bomb_rejected_during_streaming_with_bounded_memory() {
        let big = "A".repeat(500 * 1024);
        let mut doc = format!("base: &big {big}\nrefs:\n");
        for _ in 0..2000 {
            doc.push_str("  - *big\n");
        }

        let start = Instant::now();
        let err = parse_yaml_value_bounded(&doc, &ParseLimits::default()).unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            matches!(
                err,
                ParseError::NormalizedTooLarge { limit } if limit == 10 * 1024 * 1024
            ),
            "unexpected error: {err:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    }

    #[test]
    fn depth_and_node_and_scalar_bounds_are_enforced_live() {
        let deep = format!("a: {}x{}\n", "[".repeat(20), "]".repeat(20));
        let limits = ParseLimits {
            max_yaml_depth: 10,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_yaml_value_bounded(&deep, &limits).unwrap_err(),
            ParseError::YamlTooDeep { max_depth: 10 }
        );

        let nodes = format!("items: [{}]\n", vec!["1"; 200].join(","));
        let limits = ParseLimits {
            max_yaml_nodes: 50,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_yaml_value_bounded(&nodes, &limits).unwrap_err(),
            ParseError::YamlTooManyNodes { max_nodes: 50 }
        );

        let limits = ParseLimits {
            max_input_bytes: 8,
            ..ParseLimits::default()
        };
        assert_eq!(
            parse_yaml_value_bounded("longer: value\n", &limits).unwrap_err(),
            ParseError::InputTooLarge { limit: 8 }
        );
    }

    #[test]
    fn ordinary_yaml_types_and_tags_preserved() {
        let yaml = "name: test\nport: 8388\nflag: true\nnothing: null\nitems: [1, two]\nmeta: !custom tagged\n";
        let value = parse_yaml_value_bounded(yaml, &ParseLimits::default()).unwrap();
        assert_eq!(value.get("name").and_then(Value::as_str), Some("test"));
        assert_eq!(value.get("port").and_then(Value::as_u64), Some(8388));
        assert_eq!(
            value
                .get("items")
                .and_then(Value::as_sequence)
                .map(Vec::len),
            Some(2)
        );
        assert!(matches!(value.get("meta"), Some(Value::Tagged(_))));

        let dup = "a: 1\na: 2\n";
        assert!(parse_yaml_value_bounded(dup, &ParseLimits::default()).is_err());
    }

    #[test]
    fn tagged_null_alias_bombs_are_bounded_by_tag_bytes_independent_of_alias_count() {
        let small = "a: &x !small-tag ~\nrefs: [*x, *x]\n";
        let control = parse_yaml_value_bounded(small, &ParseLimits::default()).unwrap();
        assert!(matches!(control.get("a"), Some(Value::Tagged(_))));
        assert!(
            matches!(control.get("refs"), Some(Value::Sequence(s)) if s.len() == 2 && s.iter().all(|v| matches!(v, Value::Tagged(_))))
        );

        let tag = format!("!{}", "T".repeat(500 * 1024));
        for n_aliases in [2_000usize, 40_000] {
            let refs = vec!["*x"; n_aliases].join(",");
            let doc = format!("a: &x {tag} ~\nrefs: [{refs}]\n");
            for scalar_limit_bytes in [10 * 1024 * 1024usize, 2 * 1024 * 1024] {
                let limits = ParseLimits {
                    max_normalized_bytes: scalar_limit_bytes / 2,
                    ..ParseLimits::default()
                };
                let start = Instant::now();
                let err = parse_yaml_value_bounded(&doc, &limits).unwrap_err();
                assert_eq!(
                    err,
                    ParseError::NormalizedTooLarge {
                        limit: scalar_limit_bytes
                    },
                    "tagged-null bomb must hit tag byte budget for n={n_aliases}"
                );
                assert!(start.elapsed() < Duration::from_millis(500));
            }
        }
    }

    #[test]
    fn tagged_collection_and_nested_tag_bombs_and_forms_are_bounded() {
        let nested = "outer: !outer [ !inner ~, !other [1, 2], !map {k: v} ]\n";
        let value = parse_yaml_value_bounded(nested, &ParseLimits::default()).unwrap();
        assert!(matches!(value.get("outer"), Some(Value::Tagged(_))));
        let seq = value.get("outer").and_then(Value::as_sequence).unwrap();
        assert!(matches!(seq[0], Value::Tagged(_)));
        assert!(matches!(seq[1], Value::Tagged(_)));
        assert!(matches!(seq[2], Value::Tagged(_)));

        let tag = format!("!{}", "U".repeat(500 * 1024));
        for anchor_body in ["[1, 2]", "{k: v}"] {
            for n_aliases in [2_000usize, 30_000] {
                let refs = vec!["*x"; n_aliases].join(",");
                let doc = format!("a: &x {tag} {anchor_body}\nrefs: [{refs}]\n");
                let limits = ParseLimits {
                    max_normalized_bytes: 2 * 1024 * 1024,
                    ..ParseLimits::default()
                };
                let start = Instant::now();
                let err = parse_yaml_value_bounded(&doc, &limits).unwrap_err();
                assert_eq!(
                    err,
                    ParseError::NormalizedTooLarge {
                        limit: 4 * 1024 * 1024
                    },
                    "tagged-collection bomb {anchor_body} must hit tag byte budget for n={n_aliases}"
                );
                assert!(start.elapsed() < Duration::from_millis(500));
            }
        }
    }
}
