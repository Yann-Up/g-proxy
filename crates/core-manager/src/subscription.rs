use serde_norway::{Mapping, Value};

use crate::error::ParseError;

pub const DEFAULT_MAX_INPUT_BYTES: usize = 5 * 1024 * 1024;
pub const DEFAULT_MAX_YAML_DEPTH: usize = 32;
pub const DEFAULT_MAX_YAML_NODES: usize = 100_000;
pub const DEFAULT_MAX_NORMALIZED_BYTES: usize = 5 * 1024 * 1024;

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
