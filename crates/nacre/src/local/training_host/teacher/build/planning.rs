//! Bind a plan to the completed contributor request and the reviewed bounds.

use crate::local::Verification as Verify;
use std::{collections::BTreeMap, ops::RangeInclusive};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::local::agent::EvidenceRun;

use super::super::{Method, Review, hex};
use super::Code;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Planning {
    request: Value,
    selected: String,
    arrived_ms: u64,
    pub(super) effective: Plan,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Plan {
    pub(super) method: Method,
    pub(super) regions: Vec<Value>,
    data: Vec<Input>,
    seed: u32,
    pub(super) hyper: BTreeMap<String, Value>,
    pub(super) budget: Budget,
}

impl Plan {
    pub(super) fn check_review(&self, review: &Review) -> Result<(), Code> {
        if self.method != review.method
            || self.seed != review.seed
            || self.data.len() != review.sources.len()
            || self
                .data
                .iter()
                .zip(&review.sources)
                .any(|(input, source)| input.source != source.id || input.weight != source.weight)
        {
            return Err(Verify::PlanInputs.refuse());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    source: String,
    weight: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Budget {
    pub(super) seconds: u64,
    pub(super) memory_gb: f64,
    pub(super) steps: u64,
}

impl Planning {
    pub(super) fn window(&self) -> Result<RangeInclusive<u64>, Code> {
        let start = self.request["created"]
            .as_u64()
            .ok_or_else(|| Verify::PlanCreated.refuse())?;
        let deadline = self.request["deadline"]
            .as_u64()
            .ok_or_else(|| Verify::PlanDeadline.refuse())?;
        if start > self.arrived_ms || self.arrived_ms >= deadline {
            return Err(Code::Expired);
        }
        Ok(start..=self.arrived_ms)
    }

    pub(super) fn verify(
        &self,
        review: &Review,
        model: &str,
        envelope: &Value,
        run: &EvidenceRun<'_>,
    ) -> Result<(), Code> {
        let request = &self.request;
        self.check_origin(review)?;
        let id = request["id"]
            .as_str()
            .ok_or_else(|| Verify::PlanId.refuse())?;
        let model_hash = hex(Sha256::digest(model.as_bytes()).into());
        let method = serde_json::to_value(review.method).map_err(|_| Code::Internal)?;
        let plan = envelope["plan"]
            .as_object()
            .ok_or_else(|| Verify::PlanObject.refuse())?;
        let approved = request["sources"]
            .as_object()
            .ok_or_else(|| Verify::PlanSources.refuse())?;
        let offered = request["regions"]
            .as_array()
            .ok_or_else(|| Verify::PlanRegions.refuse())?;
        let effective = &self.effective;
        if self.selected != model
            || run.id != format!("steer-{id}-{}", &model_hash[..16])
            || request["version"] != 1
            || request["search_allowed"] != false
            || !(request["steering"] == "auto" || request["steering"] == model)
            || !request["methods"]
                .as_array()
                .is_some_and(|methods| methods.contains(&method))
            || envelope.as_object().is_none_or(|entry| entry.len() != 1)
            || effective.method != review.method
            || effective.seed != review.seed
            || plan.get("method") != Some(&method)
            || plan.get("seed").map_or(Some(0), Value::as_u64) != Some(u64::from(review.seed))
            || plan.get("regions").and_then(Value::as_array) != Some(&effective.regions)
            || plan
                .get("data")
                .and_then(Value::as_array)
                .is_none_or(|data| {
                    data.len() != effective.data.len()
                        || data.iter().zip(&effective.data).any(|(chosen, input)| {
                            chosen.as_object().is_none_or(|fields| fields.len() != 2)
                                || chosen["source"] != input.source
                                || chosen["weight"].as_f64() != Some(input.weight)
                        })
                })
            || !(1..=64).contains(&effective.regions.len())
            || effective.regions.iter().any(|region| {
                let name = match region {
                    Value::String(_) => region,
                    Value::Object(_) => &region["tensor"],
                    _ => return true,
                };
                name.as_str().is_none_or(|pattern| {
                    offered.iter().all(|offered| {
                        offered
                            .as_str()
                            .is_none_or(|name| !matches_region(pattern, name))
                    })
                })
            })
            || effective.data.len() != review.sources.len()
            || effective
                .data
                .iter()
                .zip(&review.sources)
                .any(|(input, source)| {
                    input.source != source.id
                        || input.weight != source.weight
                        || !approved.contains_key(&input.source)
                })
        {
            return Err(Verify::PlanBinding.refuse());
        }
        let first = run
            .steps
            .first()
            .ok_or_else(|| Verify::FirstStep.refuse())?;
        let first: Value = super::records::json(first.job, Verify::EvidenceJob)?;
        let messages = first["chat"]["messages"]
            .as_array()
            .ok_or_else(|| Verify::PlanMessages.refuse())?;
        let [system, user] = messages.as_slice() else {
            return Err(Verify::PlanMessageCount.refuse());
        };
        let prompt = user["content"]
            .as_str()
            .ok_or_else(|| Verify::PlanPrompt.refuse())?;
        let (_, view) = prompt
            .split_once("\n\nRequest:\n")
            .ok_or_else(|| Verify::PlanDelimiter.refuse())?;
        let view: Value = super::records::json(view.as_bytes(), Verify::PlanView)?;
        let mut sources = approved.keys().collect::<Vec<_>>();
        sources.sort_unstable();
        let inspection = &request["inspection"];
        let model_view = [
            "profile",
            "parameters",
            "zero_model",
            "near_zero",
            "all_zero_tensors",
        ]
        .into_iter()
        .filter_map(|field| {
            inspection
                .get(field)
                .map(|value| (field.to_owned(), value.clone()))
        })
        .collect::<serde_json::Map<_, _>>();
        let fields = [
            "method",
            "exam_gain",
            "floor",
            "heldout_change",
            "submitted",
            "verdict",
            "outcome",
        ];
        let history = request["history"].as_array().map_or(&[][..], Vec::as_slice);
        let history = history[history.len().saturating_sub(40)..]
            .iter()
            .map(|row| {
                Value::Object(
                    fields
                        .iter()
                        .map(|field| ((*field).to_owned(), row[field].clone()))
                        .collect(),
                )
            })
            .collect::<Vec<_>>();
        if system["role"] != "system"
            || user["role"] != "user"
            || view["approved_sources"] != json!(sources)
            || view["model"] != Value::Object(model_view)
            || view["history"] != Value::Array(history)
            || !view["search_results"].is_null()
            || [
                "budget",
                "methods",
                "method_mix",
                "grow_blocked",
                "hyper_bounds",
                "regions",
            ]
            .iter()
            .any(|field| view[field] != request[field])
        {
            return Err(Verify::PlanView.refuse());
        }
        self.budget(&envelope["plan"]["budget"])?;
        self.hyper(
            &envelope["plan"]["hyper"],
            &request["hyper_bounds"][method.as_str().ok_or_else(|| Verify::PlanMethod.refuse())?],
        )
    }

    fn check_origin(&self, review: &Review) -> Result<(), Code> {
        let origin = review
            .origin
            .as_ref()
            .ok_or_else(|| Verify::PlanOrigin.refuse())?;
        let source = &self.request["inspection"]["source"];
        let head = &source["head"];
        let number = |value: &Value| value.as_u64().or_else(|| value.as_str()?.parse().ok());
        if source["rules"] != hex(review.parent_rules)
            || source["manifest"] != hex(review.parent_manifest)
            || number(&head["network"]) != Some(u64::from(review.network))
            || number(&head["fork"]) != Some(u64::from(review.fork))
            || number(&head["height"]) != Some(origin.height)
            || head["block_id"] != hex(origin.block_id)
        {
            return Err(Code::StaleReference);
        }
        Ok(())
    }

    pub(super) fn permits_owner(&self, name: &str) -> bool {
        self.request["regions"]
            .as_array()
            .is_some_and(|offered| offered.iter().any(|region| region == name))
    }

    fn budget(&self, chosen: &Value) -> Result<(), Code> {
        let live = &self.request["budget"];
        let caps = &live["caps"];
        if !chosen.is_null()
            && chosen.as_object().is_none_or(|fields| {
                fields
                    .keys()
                    .any(|key| !matches!(key.as_str(), "seconds" | "steps" | "memory_gb"))
            })
        {
            return Err(Verify::PlanBudget.refuse());
        }
        let memory = live["memory_cap_gb"]
            .as_f64()
            .ok_or_else(|| Verify::MemoryCap.refuse())?;
        let budget = &self.effective.budget;
        let count = |key: &str, count: u64| {
            let cap = caps[key].as_u64().filter(|cap| *cap > 0);
            let chosen = chosen.get(key).map_or(cap, Value::as_u64);
            cap.zip(chosen)
                .is_some_and(|(cap, chosen)| count > 0 && count <= cap.min(chosen))
        };
        if !count("seconds", budget.seconds)
            || !count("steps", budget.steps)
            || !memory.is_finite()
            || !(0.0 < budget.memory_gb && budget.memory_gb <= memory)
            || !chosen
                .get("memory_gb")
                .map_or(Some(memory), Value::as_f64)
                .is_some_and(|value| {
                    value.is_finite()
                        && value > 0.0
                        && (self.effective.method != Method::WeightSpace
                            || budget.memory_gb <= value)
                })
        {
            return Err(Verify::EffectiveBudget.refuse());
        }
        Ok(())
    }

    fn hyper(&self, chosen: &Value, bounds: &Value) -> Result<(), Code> {
        let method = self.effective.method;
        let defaults = defaults(method);
        let mut values = defaults.as_object().ok_or(Code::Internal)?.clone();
        if !chosen.is_null() {
            values.extend(
                chosen
                    .as_object()
                    .ok_or_else(|| Verify::HyperObject.refuse())?
                    .clone(),
            );
        }
        let mut settings = defaults.as_object().ok_or(Code::Internal)?.clone();
        settings.extend(self.effective.hyper.clone());
        if values.keys().any(|field| !settings.contains_key(field)) {
            return Err(Verify::HyperKeys.refuse());
        }
        for (field, value) in &settings {
            let default = values
                .get(field)
                .ok_or_else(|| Verify::HyperDefault.refuse())?;
            let shrink = match method {
                Method::WeightSpace => matches!(field.as_str(), "windows" | "seq_len" | "rank"),
                Method::Gradient | Method::Grow => field == "batch",
            };
            let allowed = if shrink {
                value
                    .as_u64()
                    .zip(default.as_u64())
                    .is_some_and(|(after, before)| {
                        after > 0
                            && after <= before
                            && (method == Method::WeightSpace || batch_halved(before, after))
                    })
            } else if method == Method::Grow && field == "structure" {
                reduced_structure(default, value)
            } else {
                same_value(value, default)
            };
            if !allowed
                || bounds
                    .get(field)
                    .is_some_and(|bound| !in_bound(bound, value) || !in_bound(bound, default))
            {
                return Err(Verify::HyperValue.refuse());
            }
        }
        Ok(())
    }
}

/// Match the planner's ASCII region patterns against a resolved owner.
pub(super) fn matches_region(pattern: &str, name: &str) -> bool {
    if pattern == name {
        return true;
    }
    if pattern.len() > 128 || !pattern.is_ascii() || !name.is_ascii() {
        return false;
    }
    let name = name.as_bytes();
    let mut matched = vec![false; name.len() + 1];
    matched[0] = true;
    let mut pattern = pattern.as_bytes();
    while let Some((&token, rest)) = pattern.split_first() {
        pattern = rest;
        if token == b'*' {
            for index in 1..matched.len() {
                matched[index] |= matched[index - 1];
            }
            continue;
        }
        let class = if token == b'[' {
            let Some(end) = pattern.iter().position(|byte| *byte == b']') else {
                return false;
            };
            let class = &pattern[..end];
            pattern = &pattern[end + 1..];
            Some(class)
        } else {
            None
        };
        for index in (1..matched.len()).rev() {
            let byte = name[index - 1];
            matched[index] = matched[index - 1]
                && match class {
                    Some(class) => in_class(class, byte),
                    None => token == b'?' || token == byte,
                };
        }
        matched[0] = false;
    }
    matched[name.len()]
}

fn in_class(mut class: &[u8], byte: u8) -> bool {
    let excluded = class.first() == Some(&b'!');
    if excluded {
        class = &class[1..];
    }
    while let Some((&first, tail)) = class.split_first() {
        if let [b'-', last, rest @ ..] = tail {
            if (first..=*last).contains(&byte) {
                return !excluded;
            }
            class = rest;
        } else {
            if first == byte {
                return !excluded;
            }
            class = tail;
        }
    }
    excluded
}

pub(super) fn same_value(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => left.as_f64() == right.as_f64(),
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| same_value(left, right))
        }
        _ => left == right,
    }
}

fn reduced_structure(prior: &Value, current: &Value) -> bool {
    prior
        .as_array()
        .zip(current.as_array())
        .is_some_and(|(prior, current)| {
            prior.len() == current.len()
                && prior.iter().zip(current).all(|(prior, current)| {
                    if prior == current {
                        return true;
                    }
                    match (prior.as_object(), current.as_object()) {
                        (Some(prior), Some(current)) if prior.len() == current.len() => {
                            if !prior
                                .get("op")
                                .and_then(Value::as_str)
                                .is_some_and(|op| matches!(op, "grow" | "widen"))
                            {
                                return false;
                            }
                            prior.iter().all(|(field, before)| {
                                let Some(after) = current.get(field) else {
                                    return false;
                                };
                                if field == "to" {
                                    before
                                        .as_u64()
                                        .zip(after.as_u64())
                                        .is_some_and(|(before, after)| after > 0 && after <= before)
                                } else {
                                    before == after
                                }
                            })
                        }
                        _ => false,
                    }
                })
        })
}

fn batch_halved(mut prior: u64, new: u64) -> bool {
    while prior > new {
        prior /= 2;
    }
    prior == new
}

fn in_bound(bound: &Value, value: &Value) -> bool {
    let real = |value: &Value| {
        value
            .as_f64()
            .zip(bound[1].as_f64())
            .zip(bound[2].as_f64())
            .is_some_and(|((value, low), high)| (low..=high).contains(&value))
    };
    match bound[0].as_str() {
        Some("int") => value.is_u64() && real(value),
        Some("float") => real(value),
        Some("enum") => bound
            .as_array()
            .is_some_and(|allowed| allowed[1..].contains(value)),
        Some("bool") => value.is_boolean(),
        Some("float-list") => value.as_array().is_some_and(|values| {
            !values.is_empty()
                && bound[3]
                    .as_u64()
                    .is_some_and(|max| values.len() as u64 <= max)
                && values.iter().all(real)
        }),
        Some("structure") => value.as_array().is_some_and(|values| {
            !values.is_empty()
                && bound[1]
                    .as_u64()
                    .is_some_and(|max| values.len() as u64 <= max)
        }),
        _ => false,
    }
}

pub(super) fn defaults(method: Method) -> Value {
    match method {
        Method::WeightSpace => json!({
            "rank":8,"ridge":0.01,"windows":16,"seq_len":128,"validation_windows":8,
            "quant":true,"scales":[0.25,0.5,1.0,2.0,4.0],"device":"cpu",
        }),
        Method::Gradient | Method::Grow => json!({
            "lr":0.001,"batch":8,"seq_len":128,"init_std":0.02,"clip":1.0,"warmup":20,
            "weight_decay":0.0,"export":"replace","rank":8,"validation_windows":8,
            "quant":false,"vocab_rows":"seen",
        }),
    }
}

#[cfg(test)]
mod tests {
    use crate::local::agent::{EvidenceRole, EvidenceStep};

    use super::*;

    #[test]
    fn fetched_planning_binds_the_prompt_and_the_checked_origin() {
        let block = [3; 32];
        let rules = [4; 32];
        let manifest = [5; 32];
        let request = json!({
            "version":1,"id":"cycle-5","created":1000,"deadline":3000,"steering":"auto","search_allowed":false,
            "methods":["gradient"],"regions":["lm_head.weight"],"sources":{"source":{}},
            "budget":{"caps":{"seconds":20,"steps":5,"memory_gb":4},"memory_cap_gb":4},
            "inspection":{"source":{"head":{"network":1,"fork":0,"height":"3","block_id":hex(block)},
                "rules":hex(rules),"manifest":hex(manifest)},"zero_model":false},
        });
        let plan = json!({
            "method":"gradient","regions":["lm_head.weight"],"seed":7,"data":[{"source":"source","weight":1}],
            "hyper":{"batch":8,"init_std":0.02},"budget":{"seconds":20,"steps":5,"memory_gb":2}
        });
        let mut effective = plan.clone();
        effective["hyper"]["batch"] = 4.into();
        effective["budget"]["memory_gb"] = 4.into();
        let planning: Planning = serde_json::from_value(json!({
            "request":request,"selected":"contributor","arrived_ms":2000,"effective":effective,
        }))
        .unwrap();
        let review: Review = serde_json::from_value(json!({
            "version":1,"principal":"local","network":1,"fork":0,"work":vec![0;32],"filing":vec![0;32],
            "parent_rules":rules,"parent_manifest":manifest,"origin":{"height":3,"block_id":block},
            "payload":vec![0;32],"payload_bytes":1,"method":"gradient","seed":7,"tokenizer":vec![0;32],
            "catalog":vec![0;32],"heldout":vec![0;32],"transform_version":1,
            "budget":{"device_millis":1000,"memory_bytes":100000,"read_bytes":100000},
            "sources":[{"id":"source","weight":1,"revision":"1","license":"cc0","source_bytes":1,
                "content":vec![0;32],"bytes":8,"index":vec![0;32],"index_sha256":vec![0;32],"retained":[0]}],
            "runs":[],"objects":[],
        })).unwrap();
        let view = json!({
            "budget":request["budget"],"methods":request["methods"],"regions":request["regions"],
            "model":{"zero_model":false},"history":[],"approved_sources":["source"]
        });
        let job = serde_json::to_vec(&json!({"chat":{"messages":[
            {"role":"system","content":"Return a plan"},
            {"role":"user","content":format!("Return a plan.\n\nRequest:\n{view}")}
        ]}}))
        .unwrap();
        let model_hash = hex(Sha256::digest("contributor".as_bytes()).into());
        let id = format!("steer-cycle-5-{}", &model_hash[..16]);
        let run = EvidenceRun {
            id: &id,
            role: EvidenceRole::Contributor,
            steps: vec![EvidenceStep {
                ordinal: 0,
                request: "response",
                job: &job,
                reply: "",
            }],
        };
        let envelope = json!({"plan":plan});
        assert_eq!(planning.window(), Ok(1000..=2000));
        assert_eq!(
            planning.verify(&review, "contributor", &envelope, &run),
            Ok(())
        );
        let mut review = review;
        review.origin.as_mut().unwrap().height = 4;
        assert_eq!(
            planning.verify(&review, "contributor", &envelope, &run),
            Err(Code::StaleReference)
        );
    }
}
