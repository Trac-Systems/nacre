use serde_json::{Value, json};

fn split_shape<'a>(shape: &'a str, delimiter: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut depth = 0;
    let mut quoted = false;
    let mut start = 0;
    for (index, ch) in shape.char_indices() {
        if depth == 0 && !quoted && shape[index..].starts_with(delimiter) {
            parts.push(&shape[start..index]);
            start = index + delimiter.len();
        }
        match ch {
            '"' => quoted = !quoted,
            '{' | '[' | '<' if !quoted => depth += 1,
            '}' | ']' | '>' if !quoted => depth -= 1,
            _ => {}
        }
    }
    parts.push(&shape[start..]);
    parts
}

pub(super) fn assert_shape(shape: &str, schema: &Value, inventory: &Value, owner: &str) {
    let shape = shape.trim();
    let variants: Vec<_> = split_shape(shape, " or ")
        .into_iter()
        .flat_map(|branch| split_shape(branch, "|"))
        .collect();
    if variants.len() > 1 {
        let branches = schema["anyOf"]
            .as_array()
            .unwrap_or_else(|| panic!("{shape}"));
        assert_eq!(branches.len(), variants.len(), "{shape}");
        for (variant, branch) in variants.into_iter().zip(branches) {
            assert_shape(variant, branch, inventory, owner);
        }
    } else if let Some(record) = inventory["schemas"][shape].as_str() {
        assert_shape(record, schema, inventory, shape);
    } else if let Some(target) = shape.strip_prefix("Ref<").and_then(|s| s.strip_suffix('>')) {
        let record = inventory["schemas"]["Ref<T>"].as_str().unwrap();
        assert_shape(record, schema, inventory, "Ref<T>");
        assert_eq!(schema["properties"]["type"]["const"], target);
    } else if let Some(item) = shape
        .strip_prefix("Page<")
        .and_then(|s| s.strip_suffix('>'))
    {
        let record = inventory["schemas"]["Page<T>"].as_str().unwrap();
        assert_shape(
            &record.replace("[T,", &format!("[{item},")),
            schema,
            inventory,
            "Page<T>",
        );
    } else if let Some(record) = shape.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let properties = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{shape}"));
        assert_eq!(schema["type"], "object", "{shape}");
        assert_eq!(schema["additionalProperties"], false, "{shape}");
        let fields = if record.is_empty() {
            vec![]
        } else {
            split_shape(record, ",")
        };
        assert_eq!(properties.len(), fields.len(), "{shape}");
        let mut required = Vec::new();
        for field in fields {
            let (name, value) = field.split_once(':').unwrap();
            let name = name.trim();
            let name = if let Some(optional) = name.strip_suffix('?') {
                optional
            } else {
                required.push(name);
                name
            };
            let member = properties
                .get(name)
                .unwrap_or_else(|| panic!("{shape} lacks {name}"));
            if let Some(choices) = inventory["enum_values"][format!("{owner}.{name}")].as_array() {
                assert_eq!(member["type"], "string", "{owner}.{name}");
                assert_eq!(member["enum"].as_array(), Some(choices), "{owner}.{name}");
            } else {
                assert_shape(value, member, inventory, "");
            }
        }
        assert_eq!(schema["required"], json!(required), "{shape}");
    } else if let Some(array) = shape.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let parts = split_shape(array, ",");
        assert_eq!(schema["type"], "array", "{shape}");
        assert_eq!(
            schema["maxItems"],
            parts[1].parse::<usize>().unwrap(),
            "{shape}"
        );
        assert_shape(parts[0], &schema["items"], inventory, "");
    } else if let Some(wire) = shape
        .strip_prefix("Wire<")
        .and_then(|s| s.strip_suffix('>'))
    {
        assert_eq!(schema["type"], "string", "{shape}");
        assert_eq!(schema["x-nacre-wireType"], wire, "{shape}");
    } else if let Some(bytes) = shape
        .strip_prefix("Text<")
        .and_then(|s| s.strip_suffix('>'))
    {
        assert_eq!(schema["type"], "string", "{shape}");
        assert_eq!(
            schema["x-nacre-maxUtf8Bytes"],
            bytes.parse::<usize>().unwrap(),
            "{shape}"
        );
    } else if let Some(bytes) = shape
        .strip_prefix("bytes<")
        .and_then(|s| s.strip_suffix('>'))
    {
        assert_eq!(schema["type"], "string", "{shape}");
        assert_eq!(
            schema["x-nacre-maxDecodedBytes"],
            bytes.parse::<usize>().unwrap(),
            "{shape}"
        );
    } else {
        match shape {
            "true" | "false" => assert_eq!(schema["const"], shape == "true"),
            literal if literal.starts_with('"') => {
                assert_eq!(
                    schema["const"],
                    serde_json::from_str::<Value>(literal).unwrap()
                );
            }
            "U" => assert_eq!(schema["type"], "integer"),
            "B" => assert_eq!(schema["type"], "boolean"),
            "null" => assert_eq!(schema["type"], "null"),
            "JSON" => assert_eq!(schema["type"], "object"),
            "H" => assert_eq!(schema["pattern"], "^[0-9a-f]{64}$"),
            "Code" => assert_eq!(schema["enum"], inventory["errors"]),
            "N" | "A" | "i128" => {
                assert_eq!(schema["type"], "string");
                assert!(schema["x-nacre-decimalRange"].is_object(), "{shape}");
            }
            "Text" | "Label" => assert_eq!(schema["type"], "string"),
            _ => panic!("unrecognized declaration {shape}"),
        }
    }
}
