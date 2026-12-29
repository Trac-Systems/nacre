//! JSON Schema projection of the shapes used by the local codec.

use serde_json::{Map, Value, json};

use super::{Shape, TEMPLATE_ARGUMENTS, TEMPLATE_FANOUT, TEMPLATE_REQUEST_DEPTH, TextRule, wire};

impl Shape<'_> {
    pub(in crate::local) fn json_object_schema(&self) -> Map<String, Value> {
        let Value::Object(mut schema) = self.json_schema() else {
            unreachable!("all shapes render a schema object");
        };
        schema.insert("type".into(), json!("object"));
        schema
    }

    fn json_schema(&self) -> Value {
        match self {
            Self::AnyOf(shapes) => json!({
                "anyOf": shapes.iter().map(Self::json_schema).collect::<Vec<_>>(),
            }),
            Self::Object(fields) | Self::PairedNulls { fields, .. } => {
                let properties: Map<_, _> = fields
                    .iter()
                    .map(|field| (field.name.into(), field.shape.json_schema()))
                    .collect();
                let mut schema = json!({
                    "type": "object",
                    "properties": properties,
                    "required": fields.iter().filter(|field| field.required)
                        .map(|field| field.name).collect::<Vec<_>>(),
                    "additionalProperties": false,
                });
                if let Self::PairedNulls {
                    pair: [first, second],
                    ..
                } = self
                {
                    schema["if"] = json!({"properties":{(*first):{"type":"null"}}});
                    schema["then"] = json!({"properties":{(*second):{"type":"null"}}});
                    schema["else"] = json!({"properties":{(*second):{"not":{"type":"null"}}}});
                }
                schema
            }
            Self::Array(item, min, max) => json!({
                "type": "array", "items": item.json_schema(), "minItems": min, "maxItems": max,
            }),
            Self::Text(max, rule) => {
                let mut schema =
                    json!({"type": "string", "maxLength": max, "x-nacre-maxUtf8Bytes": max});
                match rule {
                    TextRule::Plain => {}
                    TextRule::Enum(values) => schema["enum"] = json!(values),
                    TextRule::Literal(value) => schema["const"] = json!(value),
                    TextRule::Hash => schema["pattern"] = json!("^[0-9a-f]{64}$"),
                    TextRule::U64 | TextRule::PositiveU64 | TextRule::U128 | TextRule::I128 => {
                        let (pattern, min, max) = match rule {
                            TextRule::U64 => {
                                ("^(0|[1-9][0-9]*)$", "0".into(), u64::MAX.to_string())
                            }
                            TextRule::PositiveU64 => {
                                ("^[1-9][0-9]*$", "1".into(), u64::MAX.to_string())
                            }
                            TextRule::U128 => {
                                ("^(0|[1-9][0-9]*)$", "0".into(), u128::MAX.to_string())
                            }
                            TextRule::I128 => (
                                "^(0|-?[1-9][0-9]*)$",
                                i128::MIN.to_string(),
                                i128::MAX.to_string(),
                            ),
                            _ => unreachable!(),
                        };
                        schema["pattern"] = json!(pattern);
                        schema["x-nacre-decimalRange"] = json!({"minimum": min, "maximum": max});
                    }
                    TextRule::Arguments => {
                        schema["description"] = json!(
                            "A strict JSON object encoded as text. Depth includes the operation wrapper and the parsed object."
                        );
                        schema["contentMediaType"] = json!("application/json");
                        schema["x-nacre-maxArguments"] = json!(TEMPLATE_ARGUMENTS);
                        schema["x-nacre-maxDepth"] = json!(TEMPLATE_REQUEST_DEPTH);
                        schema["x-nacre-maxFanout"] = json!(TEMPLATE_FANOUT);
                    }
                }
                schema
            }
            Self::Bytes(max) => base64url(*max),
            Self::Wire { owner, name, tag } => {
                let mut schema = base64url(owner.max());
                schema["x-nacre-wireType"] = json!(name);
                if let Some(tag) = tag {
                    schema["x-nacre-actionTag"] = json!(tag);
                }
                schema
            }
            Self::Bool => json!({"type": "boolean"}),
            Self::True => json!({"const": true}),
            Self::False => json!({"const": false}),
            Self::Null => json!({"type": "null"}),
            Self::U32(min, max) => json!({"type": "integer", "minimum": min, "maximum": max}),
            Self::Json(depth) => json!({
                "type": "object", "maxProperties": TEMPLATE_FANOUT,
                "x-nacre-maxDepth": depth, "x-nacre-maxFanout": TEMPLATE_FANOUT,
            }),
        }
    }
}

fn base64url(max: usize) -> Value {
    // The final sextet of an unpadded partial group has unused bits set to zero.
    json!({
        "type": "string", "maxLength": wire::base64_len(max),
        "pattern": "^([A-Za-z0-9_-]{4})*([A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048])?$",
        "x-nacre-maxDecodedBytes": max,
    })
}
