use crate::local::Verification as Verify;
use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::{Decode, Hash, HashContext, h};
use nacre_order::node::ReadPin;
use nacre_text::Tokenizer;
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use sha2::{Digest, Sha256};

use crate::local::agent::{EvidenceRole, EvidenceRun, EvidenceStep};

use super::super::{Method, Provision, Review, Source, hex};
use super::{Code, Inventory, Kind, Node, live, math};

pub(super) mod checked;
mod fetch_pin;
pub(in crate::local) use fetch_pin::validate_fetch_pin;
mod fetched;
mod fetched_hash;
mod rust;
mod strict_json;
mod verified;
pub(in crate::local) use strict_json::validate_unique_json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super::super) struct Transform {
    category: String,
    check: Check,
    prompts: Template,
    answer: Template,
    topics: Vec<String>,
    max_record_chars: usize,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Check {
    Conversation,
    Math,
    Rust,
    None,
}

impl Check {
    fn name(self) -> &'static str {
        match self {
            Self::Conversation => "conversation",
            Self::Math => "math",
            Self::Rust => "rust",
            Self::None => "none",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    system: String,
    user: String,
}

#[derive(Deserialize)]
struct PromptItem<'a> {
    #[serde(borrow)]
    prompt: &'a RawValue,
    #[serde(borrow)]
    answer: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    text: String,
    model: String,
    request_ids: Vec<String>,
    category: Option<String>,
    prompt: Option<String>,
    answer: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    network: u32,
    fork: u32,
    pool: Hash,
    tokenizer: Hash,
    documents: Vec<Hash>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Heldout {
    origin: Provision,
    tokenizer: Hash,
    catalog: Hash,
    tokens: Hash,
    index: Hash,
    targets: u64,
    pub(in super::super) length: u32,
    pub(super) windows: u32,
    #[serde(default)]
    sources: Vec<fetched::HeldSource>,
    split: Option<fetched::Split>,
}

impl Heldout {
    pub(in super::super) fn windows(&self) -> Result<u64, Code> {
        if !(2..=2048).contains(&self.length) || !(1..=100000).contains(&self.windows) {
            return Err(Verify::HeldoutWindows.refuse());
        }
        let windows = u64::from(self.windows).min(self.targets / u64::from(self.length));
        if windows == 0 {
            return Err(Code::MissingData);
        }
        Ok(windows)
    }

    fn check(
        &self,
        review: &Review,
        inventory: &mut Inventory<'_>,
        excluded: &mut Exclusion,
        tokenizer: &Tokenizer,
    ) -> Result<(), Code> {
        let split = self.split.as_ref().ok_or_else(|| Verify::Split.refuse())?;
        split.fraction()?;
        let (tokens, offsets) = self.data(review, inventory)?;
        if split.max_records.is_some() || tokens.len() as u64 / 4 > split.tokens {
            return Err(Verify::HeldoutCap.refuse());
        }
        let mut texts = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        let mut records = Vec::new();
        for pair in offsets.windows(2) {
            live(inventory.deadline)?;
            let record = &tokens[pair[0]..pair[1]];
            if record.len() < 13 * 4 || !valid_ids(record) {
                return Err(Verify::HeldoutIds.refuse());
            }
            let ids = record
                .as_chunks::<4>()
                .0
                .iter()
                .map(|bytes| u32::from_le_bytes(*bytes))
                .collect::<Vec<_>>();
            let text = tokenizer
                .decode_bounded(&ids, inventory.remaining_memory())
                .map_err(decode_code)?;
            let text = nacre_codec::contributor_text::key(&text);
            if excluded.collides(record, text)
                || !texts.insert(text)
                || !sequences.insert(*blake3::hash(record).as_bytes())
            {
                return Err(Verify::HeldoutOverlap.refuse());
            }
            records.push((record, text));
        }
        for (record, text) in records {
            excluded.include(record, Some(text));
        }
        Ok(())
    }

    fn check_header(&self, review: &Review) -> Result<(), Code> {
        self.windows()?;
        if self.origin != review.provision
            || self.tokenizer != review.tokenizer
            || self.catalog != review.catalog
            || (self.origin == Provision::Teacher) != self.sources.is_empty()
            || (self.origin == Provision::Fetched && self.split.is_none())
        {
            return Err(Code::StaleReference);
        }
        Ok(())
    }

    fn data(
        &self,
        review: &Review,
        inventory: &mut Inventory<'_>,
    ) -> Result<(Vec<u8>, Vec<usize>), Code> {
        self.check_header(review)?;
        let tokens = inventory.read(Kind::HeldoutTokens, self.tokens)?;
        let offsets = offsets(&inventory.read(Kind::Index, self.index)?, tokens.len())?;
        let expected = tokens.len() as u64 / 4 - (offsets.len() as u64 - 1);
        if self.targets != expected {
            return Err(Verify::TargetCount.refuse());
        }
        Ok((tokens, offsets))
    }
}

pub(super) fn heldout(review: &Review, inventory: &mut Inventory<'_>) -> Result<Heldout, Code> {
    let heldout: Heldout = json(
        &inventory.read(Kind::Heldout, review.heldout)?,
        Verify::HeldoutSchema,
    )?;
    heldout.data(review, inventory)?;
    Ok(heldout)
}

pub(super) fn check_sources(
    data: &crate::local::roots::Root,
    review: &Review,
    inventory: &mut Inventory<'_>,
) -> Result<Vec<fetched::Manifest>, Code> {
    let fetched = crate::local::contributor::with_source_registry(data, |directory, entries| {
        match review.provision {
            Provision::Teacher => review
                .check_teacher_sources(directory, entries)
                .map(|()| Vec::new()),
            Provision::Fetched => {
                fetched::check_generation(directory, review)?;
                fetched::check_sources(directory, entries, review, inventory)
            }
        }
    })
    .map_err(|code| Verify::SourceRegistry.context(code))?;
    for manifest in &fetched {
        manifest.verify_files(inventory)?;
    }
    Ok(fetched)
}

pub(super) fn reapprove(
    data: &crate::local::roots::Root,
    review: &Review,
    fetched: &[fetched::Manifest],
) -> Result<(), Code> {
    crate::local::contributor::with_source_registry(data, |directory, entries| {
        match review.provision {
            Provision::Teacher => review.check_teacher_sources(directory, entries),
            Provision::Fetched => {
                fetched::check_generation(directory, review)?;
                fetched
                    .iter()
                    .try_for_each(|manifest| manifest.check(directory, entries))
            }
        }
    })
    .map_err(|code| Verify::SourceRegistry.context(code))
}

pub(super) fn verify(
    node: &Node,
    pin: &ReadPin<'_>,
    review: &Review,
    inventory: &mut Inventory<'_>,
    model: &str,
    runs: &[EvidenceRun<'_>],
) -> Result<(), Code> {
    let catalog: Catalog = json(
        &inventory.read(Kind::Catalog, review.catalog)?,
        Verify::CatalogSchema,
    )?;
    let heldout: Heldout = json(
        &inventory.read(Kind::Heldout, review.heldout)?,
        Verify::HeldoutSchema,
    )?;
    let tokenizer = node.15.engine().tokenizer;
    if tokenizer.id() != review.tokenizer {
        return Err(Code::StaleReference);
    }
    let mut excluded = Exclusion::default();
    catalog.check(node, pin, inventory, &mut excluded, &tokenizer)?;
    if review.provision == Provision::Fetched {
        let [run] = runs else {
            return Err(Verify::ContributorRun.refuse());
        };
        let envelope = review
            .steering
            .as_ref()
            .ok_or_else(|| Verify::SteeringEnvelope.refuse())?;
        steering(review, model, envelope, run)?;
        return fetched::reproduce(review, &heldout, inventory, &excluded, |text| {
            node.15.encode_text(text)
        });
    }
    heldout.check(review, inventory, &mut excluded, &tokenizer)?;
    let mut dependencies = BTreeMap::new();
    let mut teacher_runs = 0;
    for (index, run) in runs.iter().enumerate() {
        if run.role == EvidenceRole::Teacher {
            if index != teacher_runs {
                return Err(Verify::TeacherOrder.refuse());
            }
            teacher_runs += 1;
            for step in &run.steps {
                if dependencies.insert(step.request, (index, step)).is_some() {
                    return Err(Verify::UniqueRequest.refuse());
                }
            }
        }
    }
    if teacher_runs == 0 {
        return Err(Verify::TeacherRun.refuse());
    }
    match (review.steering.as_ref(), &runs[teacher_runs..]) {
        (None, []) if review.planning.is_none() => {}
        (Some(envelope), [run]) => steering(review, model, envelope, run)?,
        _ => return Err(Verify::SteeringRun.refuse()),
    }
    let mut used = BTreeSet::new();
    let mut answered = BTreeSet::new();
    let mut order = Vec::new();
    for source in &review.sources {
        let raw = inventory.read(Kind::Jsonl, source.jsonl)?;
        let provenance: Value = json(
            &inventory.read(Kind::Provenance, source.provenance)?,
            Verify::ProvenanceSchema,
        )?;
        if raw.len() as u64 != source.source_bytes
            || hex(Sha256::digest(&raw).into()) != source.revision
            || raw.len() > (8 << 20)
        {
            return Err(Verify::JsonlDigest.refuse());
        }
        let records = std::str::from_utf8(&raw)
            .map_err(|_| Verify::JsonlUtf8.refuse())?
            .lines()
            .map(|line| json(line.as_bytes(), Verify::RecordSchema))
            .collect::<Result<Vec<Record>, _>>()?;
        verify_provenance(source, model, &records, &provenance)?;
        let tokens = inventory.read(Kind::Tokens, source.content)?;
        let index = inventory.read(Kind::Index, source.index)?;
        let offsets = offsets(&index, tokens.len())?;
        if source.bytes != tokens.len() as u64
            || source.index_sha256 != <[u8; 32]>::from(Sha256::digest(&index))
            || source.retained.len() + 1 != offsets.len()
        {
            return Err(Verify::TokenIndex.refuse());
        }
        // Teacher training excludes the actual frozen records above.
        // The fraction only describes the selection of older generations.
        check_teacher_retained(source, records.len())?;
        for (&line, pair) in source.retained.iter().zip(offsets.windows(2)) {
            live(inventory.deadline)?;
            let row = records
                .get(line)
                .ok_or_else(|| Verify::RetainedRow.refuse())?;
            let mut steps = Vec::new();
            for id in &row.request_ids {
                let &(run, step) = dependencies
                    .get(id.as_str())
                    .ok_or_else(|| Verify::RecordRequest.refuse())?;
                if !order.contains(&run) {
                    order.push(run);
                }
                used.insert(step.request);
                steps.push((run, step));
            }
            if !answered.insert(
                steps
                    .last()
                    .ok_or_else(|| Verify::AnswerRequest.refuse())?
                    .1
                    .request,
            ) {
                return Err(Verify::UniqueAnswer.refuse());
            }
            reproduce(source, row, &steps)?;
            let record = &tokens[pair[0]..pair[1]];
            if excluded.collides(record, nacre_codec::contributor_text::key(&row.text)) {
                return Err(Verify::RecordOverlap.refuse());
            }
            if !node
                .15
                .encode_text(&row.text)
                .map_err(|code| Verify::RecordTokens.context(code))?
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .eq(record.iter().copied())
            {
                return Err(Verify::RecordTokens.refuse());
            }
        }
    }
    if used.len() != dependencies.len() {
        return Err(Verify::RunCoverage.refuse());
    }
    if !order.into_iter().eq(0..teacher_runs) {
        return Err(Verify::RunOrder.refuse());
    }
    Ok(())
}

fn check_teacher_retained(source: &Source, records: usize) -> Result<(), Code> {
    if source.retained.last().is_some_and(|&line| line >= records)
        || !source.retained.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(Verify::RetainedOrder.refuse());
    }
    Ok(())
}

impl Record {
    fn name(&self, line: usize) -> std::borrow::Cow<'_, str> {
        match &self.name {
            Some(name) => std::borrow::Cow::Borrowed(name),
            None => format!("data.jsonl:{line}").into(),
        }
    }
}

fn verify_provenance(
    source: &Source,
    model: &str,
    records: &[Record],
    provenance: &Value,
) -> Result<(), Code> {
    let [teacher] = provenance["teacher"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| Verify::ProvenanceTeachers.refuse())?
    else {
        return Err(Verify::TeacherCount.refuse());
    };
    if teacher["model"] != model
        || provenance["records"] != records.len()
        || records.len() > 250
        || provenance
            .get("license")
            .is_some_and(|license| license != &source.license)
    {
        return Err(Verify::ProvenanceHeader.refuse());
    }
    let mut seen = BTreeSet::new();
    let mut ids = Vec::new();
    let mut names = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        if record.model != model
            || !(1..=2).contains(&record.request_ids.len())
            || record.text.trim().is_empty()
            || record.name.as_ref().is_some_and(|name| name.contains('\0'))
            || !names.insert(record.name(index))
        {
            return Err(Verify::RecordFields.refuse());
        }
        for id in &record.request_ids {
            if seen.insert(id) {
                ids.push(id);
            }
        }
    }
    let observed = teacher["request_ids"]
        .as_array()
        .ok_or_else(|| Verify::ProvenanceRequests.refuse())?;
    if observed.len() > 250
        || !observed
            .iter()
            .map(Value::as_str)
            .eq(ids.iter().map(|id| Some(id.as_str())))
    {
        return Err(Verify::ProvenanceOrder.refuse());
    }
    if let Some(transform) = &source.transform
        && (provenance["category"] != transform.category
            || provenance["check"] != transform.check.name()
            || provenance["generator"]["kind"] != "distill"
            || provenance["generator"]["version"] != 1)
    {
        return Err(Verify::Transform.refuse());
    }
    Ok(())
}

fn reproduce(
    source: &Source,
    row: &Record,
    steps: &[(usize, &EvidenceStep<'_>)],
) -> Result<(), Code> {
    match (&source.transform, steps) {
        (None, [(_, step)]) => {
            if row.category.is_some()
                || row.prompt.is_some()
                || row.answer.is_some()
                || row.text != step.reply
            {
                return Err(Verify::DirectReply.refuse());
            }
        }
        (Some(transform), [(a, batch), (b, answer)])
            if a == b && batch.ordinal < answer.ordinal =>
        {
            let prompt = row
                .prompt
                .as_deref()
                .ok_or_else(|| Verify::Prompt.refuse())?;
            if row.category.as_deref() != Some(&transform.category)
                || !(8..=4000).contains(&prompt.chars().count())
                || row.text.chars().count() > transform.max_record_chars
            {
                return Err(Verify::PromptBounds.refuse());
            }
            if !batch_contains(batch.reply, prompt, row.answer.as_deref())? {
                return Err(Verify::BatchItem.refuse());
            }
            let job: Value = json(batch.job, Verify::EvidenceJob)?;
            let messages = job["chat"]["messages"]
                .as_array()
                .ok_or_else(|| Verify::BatchMessages.refuse())?;
            let user = verify_messages(messages, &transform.prompts.system)?;
            if !transform
                .topics
                .iter()
                .any(|topic| matches_prompt_template(&transform.prompts.user, user, topic))
            {
                return Err(Verify::BatchTemplate.refuse());
            }
            let job: Value = json(answer.job, Verify::EvidenceJob)?;
            let messages = job["chat"]["messages"]
                .as_array()
                .ok_or_else(|| Verify::AnswerMessages.refuse())?;
            if verify_messages(messages, &transform.answer.system)?
                != transform.answer.user.replace("{prompt}", prompt)
            {
                return Err(Verify::AnswerTemplate.refuse());
            }
            let text = answer.reply.trim();
            let derived = match transform.check {
                Check::Conversation => conversation(prompt, text)?,
                Check::None => format!("{prompt}\n\n{text}"),
                Check::Rust if rust::checked_block(text) => {
                    format!("Task: {prompt}\n\n{text}")
                }
                Check::Math
                    if row
                        .answer
                        .as_ref()
                        .is_some_and(|expected| math::final_answer(text, expected)) =>
                {
                    format!("Problem: {prompt}\n\nSolution:\n{text}")
                }
                _ => return Err(Verify::AnswerCheck.refuse()),
            };
            if derived != row.text {
                return Err(Verify::DerivedText.refuse());
            }
        }
        _ => return Err(Verify::StepOrder.refuse()),
    }
    Ok(())
}

fn verify_messages<'a>(messages: &'a [Value], system: &str) -> Result<&'a str, Code> {
    let [first, second] = messages else {
        return Err(Verify::MessagePair.refuse());
    };
    if first["role"] != "system" || first["content"] != system || second["role"] != "user" {
        return Err(Verify::MessageRoles.refuse());
    }
    second["content"]
        .as_str()
        .ok_or_else(|| Verify::UserText.refuse())
}

fn matches_prompt_template(template: &str, actual: &str, topic: &str) -> bool {
    (1..=250).any(|count| {
        let template = template
            .replace("{count}", &count.to_string())
            .replace("{topic}", topic);
        match template.split_once("{avoid}") {
            Some((prefix, suffix)) => actual
                .strip_prefix(prefix)
                .and_then(|value| value.strip_suffix(suffix))
                .is_some(),
            None => actual == template,
        }
    })
}

fn batch_contains(reply: &str, prompt: &str, expected: Option<&str>) -> Result<bool, Code> {
    let items = list::<&RawValue>(reply).ok_or_else(|| Verify::BatchList.refuse())?;
    Ok(items.iter().any(|value| {
        let Ok(item) = serde_json::from_str::<PromptItem<'_>>(value.get()) else {
            return false;
        };
        serde_json::from_str::<String>(item.prompt.get()).is_ok_and(|text| text.trim() == prompt)
            && expected.is_none_or(|expected| {
                item.answer.is_some_and(|answer| {
                    serde_json::from_str::<String>(answer.get()).map_or_else(
                        |_| math::same_decimal(answer.get(), expected),
                        |text| text.trim() == expected,
                    )
                })
            })
    }))
}

fn list<'a, T: Deserialize<'a>>(input: &'a str) -> Option<Vec<T>> {
    #[derive(Deserialize)]
    struct Items<T> {
        items: Vec<T>,
    }
    for (offset, start) in input.char_indices() {
        let mut source = serde_json::Deserializer::from_str(&input[offset..]);
        let items = match start {
            '[' => Vec::deserialize(&mut source).ok(),
            '{' => Items::deserialize(&mut source)
                .ok()
                .map(|value| value.items),
            _ => None,
        };
        if items.is_some() {
            return items;
        }
    }
    None
}

fn conversation(prompt: &str, reply: &str) -> Result<String, Code> {
    let turns = list::<Value>(reply).ok_or_else(|| Verify::ConversationList.refuse())?;
    if !matches!(turns.len(), 1 | 3 | 5 | 7 | 9) {
        return Err(Verify::TurnCount.refuse());
    }
    let mut out = format!("User: {prompt}");
    let key = nacre_codec::contributor_text::key;
    let mut seen = BTreeSet::from([key(prompt)]);
    for (index, turn) in turns.iter().enumerate() {
        let (role, label) = if index % 2 == 0 {
            ("assistant", "Assistant")
        } else {
            ("user", "User")
        };
        let text = turn["content"]
            .as_str()
            .map(str::trim)
            .ok_or_else(|| Verify::TurnText.refuse())?;
        if turn.as_object().is_none_or(|fields| fields.len() != 2)
            || turn["role"] != role
            || text.is_empty()
            || !seen.insert(key(text))
        {
            return Err(Verify::Turn.refuse());
        }
        out.push_str(&format!("\n\n{label}: {text}"));
    }
    Ok(out)
}

fn steering(
    review: &Review,
    model: &str,
    envelope: &Value,
    run: &EvidenceRun<'_>,
) -> Result<(), Code> {
    if run.role != EvidenceRole::Contributor {
        return Err(Verify::SteeringRole.refuse());
    }
    let last = run
        .steps
        .last()
        .ok_or_else(|| Verify::SteeringStep.refuse())?;
    let method = match review.method {
        Method::WeightSpace => "weight-space",
        Method::Gradient => "gradient",
        Method::Grow => "grow",
    };
    let observed = last
        .reply
        .char_indices()
        .filter(|(_, char)| *char == '{')
        .find_map(|(offset, _)| {
            serde_json::Deserializer::from_str(&last.reply[offset..])
                .into_iter::<Value>()
                .next()?
                .ok()
        })
        .ok_or_else(|| Verify::SteeringReply.refuse())?;
    let plan = envelope["plan"]
        .as_object()
        .ok_or_else(|| Verify::PlanObject.refuse())?;
    let sources = plan
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| Verify::SteeringData.refuse())?;
    if observed != *envelope
        || !envelope["search"].is_null()
        || !(envelope["propose"].is_null()
            || envelope["propose"].as_array().is_some_and(Vec::is_empty))
        || envelope["plan"]["method"] != method
        || plan.keys().any(|name| {
            ![
                "method",
                "regions",
                "data",
                "seed",
                "hyper",
                "budget",
                "rationale",
            ]
            .contains(&name.as_str())
        })
        || plan
            .get("seed")
            .is_some_and(|seed| seed.as_u64() != Some(u64::from(review.seed)))
        || sources.len() != review.sources.len()
        || sources.iter().zip(&review.sources).any(|(value, source)| {
            value["source"] != source.id || value["weight"].as_f64() != Some(source.weight)
        })
        || !run
            .steps
            .iter()
            .enumerate()
            .all(|(ordinal, step)| step.ordinal == ordinal)
    {
        return Err(Verify::SteeringPlan.refuse());
    }
    for pair in run.steps.windows(2) {
        let previous: Value = json(pair[0].job, Verify::EvidenceJob)?;
        let next: Value = json(pair[1].job, Verify::EvidenceJob)?;
        let prior: String = pair[0].reply.chars().take(8000).collect();
        let messages = next["chat"]["messages"]
            .as_array()
            .ok_or_else(|| Verify::NextMessages.refuse())?;
        let previous = previous["chat"]["messages"]
            .as_array()
            .ok_or_else(|| Verify::PriorMessages.refuse())?;
        if messages.len() != 4
            || messages.get(..2) != previous.get(..2)
            || messages[2]["role"] != "assistant"
            || next["chat"]["messages"][2]["content"] != prior
            || messages[3]["role"] != "user"
        {
            return Err(Verify::SteeringHistory.refuse());
        }
    }
    review
        .planning
        .as_ref()
        .ok_or_else(|| Verify::Planning.refuse())?
        .verify(review, model, envelope, run)
}

pub(super) fn json<T: serde::de::DeserializeOwned>(raw: &[u8], check: Verify) -> Result<T, Code> {
    serde_json::from_slice(raw).map_err(|_| check.refuse())
}

fn valid_ids(tokens: &[u8]) -> bool {
    let (words, tail) = tokens.as_chunks::<4>();
    tail.is_empty() && words.iter().all(|word| u32::from_le_bytes(*word) < 154880)
}

fn offsets(index: &[u8], bytes: usize) -> Result<Vec<usize>, Code> {
    let (words, tail) = index.as_chunks::<8>();
    let offsets = words
        .iter()
        .map(|raw| {
            usize::try_from(u64::from_le_bytes(*raw))
                .ok()
                .and_then(|offset| offset.checked_mul(4))
                .ok_or_else(|| Verify::OffsetRange.refuse())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !tail.is_empty()
        || offsets.len() < 2
        || offsets[0] != 0
        || offsets.last() != Some(&bytes)
        || !offsets.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(Verify::Offsets.refuse());
    }
    Ok(offsets)
}

#[derive(Default)]
struct Exclusion {
    sequences: BTreeSet<Hash>,
    shingles: BTreeSet<[u8; 16]>,
    texts: BTreeSet<Hash>,
    names: BTreeSet<Hash>,
}

impl Exclusion {
    fn collides_named(&self, tokens: &[u8], text: Hash, name: &str) -> bool {
        self.names
            .contains(&nacre_codec::contributor_text::key(name))
            || self.collides(tokens, text)
    }

    fn collides(&self, tokens: &[u8], text: Hash) -> bool {
        self.texts.contains(&text)
            || self.sequences.contains(blake3::hash(tokens).as_bytes())
            || shingles(tokens).any(|shingle| self.shingles.contains(&shingle))
    }

    fn include(&mut self, tokens: &[u8], text: Option<Hash>) {
        self.texts.extend(text);
        self.sequences.insert(*blake3::hash(tokens).as_bytes());
        self.shingles.extend(shingles(tokens));
    }
}

fn shingles(tokens: &[u8]) -> impl Iterator<Item = [u8; 16]> + '_ {
    tokens.windows(13 * 4).step_by(4).map(|tokens| {
        blake3::hash(tokens).as_bytes()[..16]
            .try_into()
            .expect("sixteen bytes")
    })
}

impl Catalog {
    fn check(
        &self,
        node: &Node,
        pin: &ReadPin<'_>,
        inventory: &mut Inventory<'_>,
        excluded: &mut Exclusion,
        tokenizer: &Tokenizer,
    ) -> Result<(), Code> {
        let active = pin.contributor_catalog();
        let at = pin.at();
        if (self.network, self.fork, self.pool, self.tokenizer)
            != (
                at.network,
                at.fork,
                active.pins().pool,
                active.pins().tokenizer,
            )
        {
            return Err(Code::StaleReference);
        }
        let mut ids = pin
            .contributor_base_documents()
            .map(|(_, loss)| loss.document)
            .collect::<BTreeSet<_>>();
        for &id in &ids {
            excluded
                .names
                .insert(nacre_codec::contributor_text::key(&hex(id)));
            live(inventory.deadline)?;
            let max = inventory
                .remaining
                .get()
                .min(nacre_exam::Document::MAX_ENCODED_LEN as u64);
            let raw =
                node.0
                    .contributor_document(id, max as usize)
                    .map_err(|error| match error {
                        nacre_order::node::Failure::StagingCapacity(_) => Code::LimitExceeded,
                        _ => Verify::CatalogRead.context(super::read_code(&error)),
                    })?;
            inventory.remaining.set(
                inventory
                    .remaining
                    .get()
                    .checked_sub(raw.len() as u64)
                    .ok_or(Code::LimitExceeded)?,
            );
            if h(HashContext::ExamDocument, &raw) != id {
                return Err(Verify::DocumentDigest.refuse());
            }
            let document = nacre_exam::Document::decode_exact(&raw)
                .map_err(|_| Verify::DocumentEncoding.refuse())?;
            include_document(excluded, &document, tokenizer, inventory.remaining_memory())?;
        }
        for item in pin.contributor_opening_documents() {
            live(inventory.deadline)?;
            let (id, _, document) =
                item.map_err(|error| Verify::OpeningRead.context(super::read_code(&error)))?;
            if ids.insert(id) {
                excluded
                    .names
                    .insert(nacre_codec::contributor_text::key(&hex(id)));
                include_document(excluded, &document, tokenizer, inventory.remaining_memory())?;
            }
        }
        if ids.is_empty() || !ids.into_iter().eq(self.documents.iter().copied()) {
            return Err(Verify::CatalogEntries.refuse());
        }
        Ok(())
    }
}

fn include_document(
    excluded: &mut Exclusion,
    document: &nacre_exam::Document,
    tokenizer: &Tokenizer,
    memory: usize,
) -> Result<(), Code> {
    let bytes = document
        .tokens
        .as_slice()
        .iter()
        .flat_map(|id| id.to_le_bytes())
        .collect::<Vec<_>>();
    let text = match tokenizer.decode_bounded(document.tokens.as_slice(), memory) {
        Ok(text) => Some(nacre_codec::contributor_text::key(&text)),
        Err(nacre_text::Error::Utf8(_) | nacre_text::Error::UndecodableId(_)) => None,
        Err(error) => return Err(decode_code(error)),
    };
    excluded.include(&bytes, text);
    Ok(())
}

fn decode_code(error: nacre_text::Error) -> Code {
    match error {
        nacre_text::Error::Invalid("decoded span byte budget")
        | nacre_text::Error::Allocation(_) => Code::LimitExceeded,
        _ => Verify::DecodeTokens.refuse(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn source(id: &str, retained: &[usize]) -> Value {
        let zero = [0; 32];
        json!({"id":id,"weight":1.0,"revision":"1","license":"cc0","source_bytes":1,
            "content":zero,"bytes":8,"index":zero,"index_sha256":zero,
            "retained":retained})
    }

    #[test]
    fn steered_teacher_review_requires_planning_evidence() {
        let zero = [0; 32];
        let envelope = json!({"plan":{"method":"gradient","seed":7,"regions":["norm.weight"],
            "data":[{"source":"shard-1","weight":1.0}]}});
        let mut review: Review = serde_json::from_value(json!({
            "version":1,"principal":"local","network":1,"fork":0,"work":zero,"filing":zero,
            "parent_rules":zero,"parent_manifest":zero,"payload":zero,"payload_bytes":1,
            "origin":{"height":3,"block_id":zero},
            "method":"gradient","seed":7,"tokenizer":zero,"catalog":zero,"heldout":zero,
            "transform_version":1,"budget":{"device_millis":1,"memory_bytes":1,"read_bytes":1},
            "sources":[source("shard-1", &[0])],"runs":[],"objects":[],"steering":envelope,
            "requested_plan":{"method":"gradient","seed":7,"regions":["lm_head.weight"],
                "data":[{"source":"shard-1","weight":1.0}],"hyper":{},
                "budget":{"seconds":1,"steps":1,"memory_gb":1}},
        }))
        .unwrap();
        let request = json!({
            "version":1,"id":"cycle","steering":"auto","search_allowed":false,
            "created":1000,"deadline":3000,"methods":["gradient"],"sources":{"shard-1":{}},
            "regions":["norm.weight","lm_head.weight"],
            "budget":{"caps":{"seconds":1,"steps":1},"memory_cap_gb":1},
            "inspection":{"source":{"head":{"network":1,"fork":0,"height":3,"block_id":hex(zero)},
                "rules":hex(zero),"manifest":hex(zero)}},
        });
        let view = json!({"budget":request["budget"],"methods":request["methods"],
            "regions":request["regions"],"history":[],"model":{},"approved_sources":["shard-1"]});
        let job = serde_json::to_vec(&json!({"chat":{"messages":[
            {"role":"system","content":"Return a plan"},
            {"role":"user","content":format!("Return a plan.\n\nRequest:\n{view}")}
        ]}}))
        .unwrap();
        let reply = envelope.to_string();
        let model = "fixture";
        let model_hash = hex(Sha256::digest(model.as_bytes()).into());
        let run = EvidenceRun {
            id: &format!("steer-cycle-{}", &model_hash[..16]),
            role: EvidenceRole::Contributor,
            steps: vec![EvidenceStep {
                ordinal: 0,
                request: "response",
                job: &job,
                reply: &reply,
            }],
        };
        assert_eq!(
            steering(&review, model, &envelope, &run),
            Err(Code::Unverified)
        );

        review.requested_plan = None;
        let mut effective = envelope["plan"].clone();
        effective["hyper"] = json!({});
        effective["budget"] = json!({"seconds":1,"steps":1,"memory_gb":1});
        let mut planning = json!({"request":request,"selected":model,"arrived_ms":2000,
            "effective":effective});
        review.planning = Some(serde_json::from_value(planning.clone()).unwrap());
        assert_eq!(steering(&review, model, &envelope, &run), Ok(()));

        planning["effective"]["regions"] = json!(["lm_head.weight"]);
        review.planning = Some(serde_json::from_value(planning).unwrap());
        assert_eq!(
            steering(&review, model, &envelope, &run),
            Err(Code::Unverified)
        );
    }

    #[test]
    fn teacher_training_accepts_later_lines_regardless_of_the_legacy_fraction() {
        let mut source: Source = serde_json::from_value(source("shard-1", &[0, 5])).unwrap();
        assert!(fetched::selected(b"1", &source.id, "data.jsonl:5"));
        assert_eq!(check_teacher_retained(&source, 6), Ok(()));
        assert_eq!(check_teacher_retained(&source, 5), Err(Code::Unverified));
        source.retained.push(5);
        assert_eq!(check_teacher_retained(&source, 6), Err(Code::Unverified));
    }

    #[test]
    fn rust_replay_requires_a_test_and_assertion_in_source() {
        let prompt = "Double the input.";
        let batch = EvidenceStep {
            ordinal: 0,
            request: "batch",
            reply: r#"[{"prompt":"Double the input."}]"#,
            job: br#"{"chat":{"messages":[{"role":"system","content":"Plan"},{"role":"user","content":"Give 1 task for arithmetic"}]}}"#,
        };
        let mut source = source("shard-1", &[0]);
        source["transform"] = json!({"category":"rust","check":"rust","topics":["arithmetic"],
            "max_record_chars":1000,"prompts":{"system":"Plan","user":"Give {count} task for {topic}"},
            "answer":{"system":"Solve","user":"{prompt}"}});
        let source: Source = serde_json::from_value(source).unwrap();
        for (code, expected) in [
            ("fn double(x: i32) -> i32 { x + x }", Err(Code::Unverified)),
            (
                "/* #[test] fn check() { assert!(true); } */ fn double() {}",
                Err(Code::Unverified),
            ),
            (
                r###"const TEXT: &str = r#"#[test] fn check() { assert!(true); }"#;"###,
                Err(Code::Unverified),
            ),
            (
                "#[test] fn check() {} // assert_eq!(1, 1);",
                Err(Code::Unverified),
            ),
            (
                "#[test]\n#[allow(unused)]\nfn check() { debug_assert_eq!(2 + 2, 4); }",
                Ok(()),
            ),
        ] {
            let reply = format!("```rust\n{code}\n```");
            let answer = EvidenceStep {
                ordinal: 1,
                request: "answer",
                reply: &reply,
                job: br#"{"chat":{"messages":[{"role":"system","content":"Solve"},{"role":"user","content":"Double the input."}]}}"#,
            };
            let row = Record {
                text: format!("Task: {prompt}\n\n{reply}"),
                model: "fixture".into(),
                request_ids: vec!["batch".into(), "answer".into()],
                category: Some("rust".into()),
                prompt: Some(prompt.into()),
                answer: None,
                name: None,
            };
            assert_eq!(
                reproduce(&source, &row, &[(0, &batch), (0, &answer)]),
                expected,
                "{code}"
            );
        }
    }

    #[test]
    fn teacher_prompt_batch_preserves_the_original_decimal_answer() {
        let batch = r#"Answer these questions: {"items":[{"prompt":" Add one. ","answer":9007199254740993.0}]}"#;
        assert!(batch_contains(batch, "Add one.", Some("9007199254740993.0")).unwrap());
        assert!(!batch_contains(batch, "Add one.", Some("9007199254740992.0")).unwrap());
        assert!(!batch_contains(batch, "Add two.", Some("9007199254740993.0")).unwrap());
    }
}
