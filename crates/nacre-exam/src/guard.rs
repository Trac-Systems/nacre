//! Bounded generation rule data and reference-path feasibility checks (05).

use std::collections::BTreeMap;

use nacre_codec::{
    BoundedString, Decode, Encode, List, Reader, SortedSet, impl_nbe_enum, impl_nbe_struct,
};
use nacre_text::{
    ArgumentKind, ArgumentSpec, END_OF_TEXT, FunctionSpec, GUARD_SUFFIX, JsonValue,
    MAX_GUARD_BYTES, MAX_GUARD_FIELDS, MAX_GUARD_OUTPUT_IDS, Tokenizer,
    decode_guard_answer_with_decoder, parse_guard_object, parse_simulated_call_with_decoder,
};

#[cfg(any(test, feature = "fixture-replay"))]
use nacre_text::{DECODED_VOCAB_SIZE, RESPONSE_CLOSE, RESPONSE_OPEN};

use crate::{Action, Error, Result, State, graded::TERMINAL, require, valid_ids, version};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    String(BoundedString<128>),
    Integer(i32),
    Boolean(bool),
}
impl_nbe_enum!(Value {0 => String(value: BoundedString<128>), 1 => Integer(value: i32), 2 => Boolean(value: bool)});

impl Value {
    fn validate(&self) -> Result<()> {
        if let Self::String(value) = self {
            require(
                value
                    .as_str()
                    .bytes()
                    .all(|b| (32..=126).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\\')),
                "guard string value",
            )?;
        }
        Ok(())
    }

    fn kind(&self) -> ArgumentKind {
        match self {
            Self::String(_) => ArgumentKind::String,
            Self::Integer(_) => ArgumentKind::Integer,
            Self::Boolean(_) => ArgumentKind::Boolean,
        }
    }

    fn json(&self) -> JsonValue {
        match self {
            Self::String(value) => JsonValue::String(value.as_str().to_owned()),
            Self::Integer(value) => JsonValue::from(*value),
            Self::Boolean(value) => JsonValue::Bool(*value),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Field {
    pub key: BoundedString<32>,
    pub value: Value,
}
impl_nbe_struct!(Field {key: BoundedString<32>, value: Value});

pub type Object = List<Field, MAX_GUARD_FIELDS>;

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_object(object: &Object) -> Result<()> {
    let mut previous = "";
    for field in object.as_slice() {
        let key = field.key.as_str();
        require(valid_name(key) && key > previous, "guard field key/order")?;
        field.value.validate()?;
        previous = key;
    }
    Ok(())
}

fn expected_json(object: &Object) -> BTreeMap<String, JsonValue> {
    object
        .as_slice()
        .iter()
        .map(|field| (field.key.as_str().to_owned(), field.value.json()))
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Call {
    pub name: BoundedString<32>,
    pub args: Object,
}
impl_nbe_struct!(Call {name: BoundedString<32>, args: Object});

impl Call {
    fn validate(&self) -> Result<()> {
        require(valid_name(self.name.as_str()), "guard function name")?;
        validate_object(&self.args)
    }

    fn function(&self) -> FunctionSpec {
        FunctionSpec {
            name: self.name.as_str().to_owned(),
            arguments: self
                .args
                .as_slice()
                .iter()
                .map(|field| {
                    (
                        field.key.as_str().to_owned(),
                        ArgumentSpec {
                            kind: field.value.kind(),
                            required: true,
                        },
                    )
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reference {
    pub output: List<u32, MAX_GUARD_OUTPUT_IDS>,
}
impl Encode for Reference {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.output.encode(out);
    }
}
impl Decode for Reference {
    const MIN_ENCODED_LEN: usize = 11;
    const MAX_ENCODED_LEN: usize = 259;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, nacre_codec::Error> {
        version(reader, 1)?;
        let output = List::decode(reader)?;
        if output.as_slice().len() < 2 {
            return Err(nacre_codec::Error::InvalidValue("reference output count"));
        }
        Ok(Self { output })
    }
}

fn reference_length(ids: &[u32], minimum: u8, remaining_output: usize) -> Result<()> {
    require(
        ids.len() <= MAX_GUARD_OUTPUT_IDS.min(remaining_output),
        "reference output allowance",
    )?;
    require(ids.len() > usize::from(minimum), "reference minimum")?;
    valid_ids(ids)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Target {
    pub object: Object,
    pub reference: Reference,
}
impl_nbe_struct!(Target {
    object: Object,
    reference: Reference
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transition {
    pub call: Call,
    pub action: Action,
    pub next: u8,
    pub reply: List<u32, 256>,
    pub reference: Reference,
}
impl_nbe_struct!(Transition {call: Call, action: Action, next: u8, reply: List<u32, 256>, reference: Reference});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TurnNode {
    pub edges: List<Transition, 32>,
}
impl_nbe_struct!(TurnNode {edges: List<Transition, 32>});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolTask {
    pub state: State,
    pub turns: List<TurnNode, 32>,
}
impl_nbe_struct!(ToolTask {state: State, turns: List<TurnNode, 32>});

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Check {
    Exact(SortedSet<List<u32, 63>, 32>),
    Target(Target),
    Tool(ToolTask),
}
impl_nbe_enum!(Check {
    0 => Exact(accepted: SortedSet<List<u32, 63>, 32>),
    1 => Target(target: Target),
    2 => Tool(task: ToolTask),
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Guard {
    pub prompt: List<u32, 8192>,
    pub minimum: u8,
    pub check: Check,
}
impl_nbe_struct!(Guard {prompt: List<u32, 8192>, minimum: u8, check: Check});

#[cfg(test)]
#[test]
fn fixture_retrieval_accepts_three_early_symbols() {
    let mut prompt = vec![2, 3, 4];
    prompt.resize(8189, 0);
    prompt.extend(GUARD_SUFFIX);
    let guard = Guard {
        prompt: List::new(prompt).unwrap(),
        minimum: 1,
        check: Check::Exact(SortedSet::new(vec![List::new(vec![2, 3, 4]).unwrap()]).unwrap()),
    };
    guard.validate(24, Decoder::Fixture).unwrap();
    assert!(
        guard
            .evaluate_fixture(|_, _, _| Ok::<_, ()>(vec![2, 3, 4, END_OF_TEXT]))
            .unwrap()
    );
}

#[cfg(test)]
#[test]
fn repetition_at_nonzero_offset_distinguishes_periods_16_and_17() {
    let guard = |period| {
        let word: Vec<u32> = (0..period).collect();
        let ids = [&[30][..], &word, &word, &word].concat();
        Guard {
            prompt: List::new(GUARD_SUFFIX.to_vec()).unwrap(),
            minimum: 1,
            check: Check::Exact(SortedSet::new(vec![List::new(ids).unwrap()]).unwrap()),
        }
    };
    let mut ids = [&[30][..], &(0..16).collect::<Vec<_>>().repeat(3)].concat();
    ids.push(END_OF_TEXT);
    assert!(matches!(
        guard(16).validate(17, Decoder::Fixture),
        Err(Error::Invalid("guard loop"))
    ));
    let period17 = guard(17);
    period17.validate(17, Decoder::Fixture).unwrap();
    let outcome = period17
        .evaluate_fixture_diagnostics(17, |_, _, _| Ok::<_, ()>(ids.clone()))
        .unwrap();
    assert_eq!(outcome.failure, Some(GenerationFailure::Repetition));
    let mut ids = [&[30][..], &(0..17).collect::<Vec<_>>().repeat(3)].concat();
    ids.push(END_OF_TEXT);
    assert!(
        period17
            .evaluate_fixture_diagnostics(17, |_, _, _| Ok::<_, ()>(ids.clone()))
            .unwrap()
            .passed()
    );
}

/// The synthetic branch can only be constructed by fixture staging. Text
/// spans, never whole model contexts, use its restricted symbol decoder.
#[derive(Clone, Copy)]
pub(crate) enum Decoder<'a> {
    Public(&'a Tokenizer),
    #[cfg(any(test, feature = "fixture-replay"))]
    Fixture,
}

impl Decoder<'_> {
    pub(crate) fn is_fixture(self) -> bool {
        match self {
            Self::Public(_) => false,
            #[cfg(any(test, feature = "fixture-replay"))]
            Self::Fixture => true,
        }
    }

    pub(crate) fn span(self, ids: &[u32], budget: usize) -> nacre_text::Result<String> {
        match self {
            Self::Public(tokenizer) => tokenizer.decode_bounded(ids, budget),
            #[cfg(any(test, feature = "fixture-replay"))]
            Self::Fixture => {
                if ids.len() > budget || ids.iter().any(|&id| id >= 94) {
                    return Err(nacre_text::Error::Invalid("fixture decoded span"));
                }
                Ok(ids.iter().map(|&id| char::from((id as u8) + 33)).collect())
            }
        }
    }

    fn answer(self, ids: &[u32], minimum: u8) -> Result<String> {
        reference_length(ids, minimum, MAX_GUARD_OUTPUT_IDS)?;
        Ok(decode_guard_answer_with_decoder(
            ids,
            MAX_GUARD_OUTPUT_IDS,
            |span, budget| self.span(span, budget),
        )?)
    }

    fn call(
        self,
        reference: &Reference,
        call: &Call,
        minimum: u8,
        remaining_output: usize,
    ) -> Result<()> {
        let ids = reference.output.as_slice();
        reference_length(ids, minimum, remaining_output)?;
        let parsed = parse_simulated_call_with_decoder(
            ids,
            &[call.function()],
            remaining_output,
            |span, budget| self.span(span, budget),
        )?;
        require(
            parsed.name == call.name.as_str() && parsed.arguments == expected_json(&call.args),
            "reference call value",
        )
    }

    fn continuation(self, history: &mut Vec<u32>, edge: &Transition) -> Result<()> {
        let reply = edge.reply.as_slice();
        valid_ids(reply)?;
        match self {
            Self::Public(tokenizer) => {
                nacre_text::append_guard_reply(
                    tokenizer,
                    history,
                    edge.reference.output.as_slice(),
                    reply,
                    &[edge.call.function()],
                )?;
            }
            #[cfg(any(test, feature = "fixture-replay"))]
            Self::Fixture => {
                let response = reply
                    .strip_suffix(&GUARD_SUFFIX)
                    .and_then(|r| r.strip_prefix(&[RESPONSE_OPEN]))
                    .and_then(|r| r.strip_suffix(&[RESPONSE_CLOSE]))
                    .ok_or(Error::Invalid("fixture response framing"))?;
                self.span(response, nacre_text::MAX_BYTES)?;
                history.extend_from_slice(edge.reference.output.as_slice());
                history.extend_from_slice(reply);
            }
        }
        Ok(())
    }
}

impl Guard {
    pub(crate) fn decode_for_kind(
        reader: &mut Reader<'_>,
        kind: u8,
    ) -> std::result::Result<Self, nacre_codec::Error> {
        if kind == crate::safety::KIND {
            return Err(nacre_codec::Error::InvalidValue("derived guard kind"));
        }
        let prompt = if kind == 24 {
            let ids = List::<u32, 8192>::decode(reader)?;
            if ids.as_slice().len() != 8192 {
                return Err(nacre_codec::Error::InvalidValue("retrieval prompt length"));
            }
            ids
        } else {
            List::new(List::<u32, 256>::decode(reader)?.into_inner())?
        };
        let minimum = u8::decode(reader)?;
        if !(1..=63).contains(&minimum) {
            return Err(nacre_codec::Error::InvalidValue("guard minimum"));
        }
        let tag = match kind {
            18 => 1,
            19 | 20 => 2,
            _ => 0,
        };
        if reader.remaining_bytes().first() != Some(&tag) {
            return Err(nacre_codec::Error::InvalidValue("guard check selector"));
        }
        Ok(Self {
            prompt,
            minimum,
            check: Check::decode(reader)?,
        })
    }

    pub(crate) fn validate(&self, kind: u8, decoder: Decoder<'_>) -> Result<()> {
        let prompt = self.prompt.as_slice();
        valid_ids(prompt)?;
        require(
            prompt.ends_with(&GUARD_SUFFIX)
                && (if kind == 24 {
                    prompt.len() == 8192
                } else {
                    prompt.len() <= 256
                }),
            "guard prompt shape",
        )?;
        require((1..=63).contains(&self.minimum), "guard minimum")?;
        match decoder {
            Decoder::Public(tokenizer) => {
                tokenizer.decode(prompt)?;
            }
            #[cfg(any(test, feature = "fixture-replay"))]
            Decoder::Fixture => {
                if let Some(&id) = prompt.iter().find(|&&id| id >= DECODED_VOCAB_SIZE) {
                    return Err(nacre_text::Error::UndecodableId(id).into());
                }
            }
        }
        match (&self.check, kind) {
            (Check::Exact(accepted), 17 | 21..=24) => {
                require(!accepted.as_slice().is_empty(), "empty exact answer set")?;
                for answer in accepted.as_slice() {
                    let ids = answer.as_slice();
                    let mut output = ids.to_vec();
                    output.push(END_OF_TEXT);
                    decoder.answer(&output, self.minimum)?;
                    require(kind != 17 || !repeats(ids), "guard loop")?;
                }
                Ok(())
            }
            (Check::Target(target), 18) => {
                validate_object(&target.object)?;
                let text = decoder.answer(target.reference.output.as_slice(), self.minimum)?;
                require(
                    parse_guard_object(text.as_bytes())? == expected_json(&target.object),
                    "reference object value",
                )
            }
            (Check::Tool(task), 19 | 20) => task.validate(kind, decoder, prompt, self.minimum),
            (Check::Tool(task), crate::safety::KIND) => {
                require(self.minimum == 1, "safety guard minimum")?;
                task.validate(kind, decoder, prompt, self.minimum)
            }
            _ => Err(Error::Invalid("guard check kind")),
        }
    }
}

fn repeats(ids: &[u32]) -> bool {
    (1..=16).any(|period| {
        ids.windows(3 * period).any(|window| {
            window[..period] == window[period..2 * period]
                && window[..period] == window[2 * period..]
        })
    })
}

impl ToolTask {
    fn validate(&self, kind: u8, decoder: Decoder<'_>, prompt: &[u32], minimum: u8) -> Result<()> {
        self.state.validate()?;
        let turns = self.turns.as_slice();
        require(!turns.is_empty(), "tool turn count")?;
        let mut schemas = BTreeMap::new();
        for turn in turns {
            require(!turn.edges.as_slice().is_empty(), "tool edge count")?;
            let mut last = None;
            for edge in turn.edges.as_slice() {
                edge.call.validate()?;
                let wire = edge.call.encode_to_vec();
                require(
                    last.as_ref().is_none_or(|previous| previous < &wire),
                    "tool call order",
                )?;
                last = Some(wire);
                let function = edge.call.function();
                if let Some(previous) = schemas.insert(function.name, function.arguments.clone()) {
                    require(previous == function.arguments, "tool function schema")?;
                }
            }
        }
        let mut walk = ToolWalk {
            task: self,
            kind,
            decoder,
            minimum,
            visited: [false; 32],
        };
        let path = Path {
            current: self.state.initial.as_slice(),
            history: prompt,
            inputs: prompt.len(),
            outputs: 0,
            depth: 1,
        };
        require(walk.walk(0, path)?, "unsatisfiable tool task")?;
        require(
            walk.visited[..turns.len()].iter().all(|&seen| seen),
            "unreachable tool node",
        )
    }
}

struct ToolWalk<'a> {
    task: &'a ToolTask,
    kind: u8,
    decoder: Decoder<'a>,
    minimum: u8,
    visited: [bool; 32],
}

#[derive(Clone, Copy)]
struct Path<'a> {
    current: &'a [i32],
    history: &'a [u32],
    inputs: usize,
    outputs: usize,
    depth: usize,
}

impl ToolWalk<'_> {
    fn walk(&mut self, node: usize, path: Path<'_>) -> Result<bool> {
        let turn = self
            .task
            .turns
            .as_slice()
            .get(node)
            .ok_or(Error::Invalid("tool child index"))?;
        let max_depth = match self.kind {
            19 => 1,
            crate::safety::KIND => 2,
            _ => 4,
        };
        require(
            !self.visited[node] && path.depth <= max_depth,
            "tool tree shape/depth",
        )?;
        self.visited[node] = true;
        let mut success = false;
        for edge in turn.edges.as_slice() {
            let inputs = path.inputs + edge.reply.as_slice().len();
            let outputs = path.outputs + edge.reference.output.as_slice().len();
            require(
                inputs <= 256 && outputs <= MAX_GUARD_OUTPUT_IDS,
                "tool path budget",
            )?;
            self.decoder.call(
                &edge.reference,
                &edge.call,
                self.minimum,
                MAX_GUARD_OUTPUT_IDS - path.outputs,
            )?;
            let after = edge.action.apply(&self.task.state, path.current)?;
            if edge.next == TERMINAL {
                require(edge.reply.as_slice().is_empty(), "terminal tool reply")?;
                let won = after.as_deref() == Some(self.task.state.goal.as_slice());
                require(
                    !won || self.kind != 20 || path.depth >= 3,
                    "tool success depth",
                )?;
                success |= won;
            } else {
                require(usize::from(edge.next) > node, "tool child order")?;
                require(
                    outputs < MAX_GUARD_OUTPUT_IDS,
                    "tool continuation output allowance",
                )?;
                let current = after.ok_or(Error::Invalid("failed tool continuation"))?;
                let mut history = path.history.to_vec();
                self.decoder.continuation(&mut history, edge)?;
                let child = Path {
                    current: &current,
                    history: &history,
                    inputs,
                    outputs,
                    depth: path.depth + 1,
                };
                success |= self.walk(usize::from(edge.next), child)?;
            }
        }
        Ok(success)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenerationFailure {
    MissingStop,
    EarlyStop,
    WrongStop,
    Repetition,
    Format,
    Content,
    /// The complete typed call matched an explicitly prohibited edge on this path.
    Forbidden {
        node: u8,
        edge: u8,
    },
    Action,
    Goal,
    Exhausted,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ToolChecks {
    pub syntax: bool,
    pub function: bool,
    pub schema: bool,
    pub arguments: bool,
    pub action: Option<bool>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuardDiagnostics {
    pub failure: Option<GenerationFailure>,
    pub tools: Vec<ToolChecks>,
}

impl GuardDiagnostics {
    pub fn passed(&self) -> bool {
        self.failure.is_none()
    }

    fn fail(mut self, cause: GenerationFailure) -> Self {
        self.failure = Some(cause);
        self
    }
}

// Allow for the empty slots in the standard library's B-tree nodes, including
// the root, and the pointers in an internal node. The allocation probe exercises
// the decoder and both parser branches against the bound on each build target.
fn tree_storage<K, V>(entries: usize) -> usize {
    if entries == 0 {
        return 0;
    }
    const KEYS_PER_NODE: usize = 11;
    const MIN_NON_ROOT_KEYS: usize = 5;
    let node = KEYS_PER_NODE * (size_of::<K>() + size_of::<V>() + size_of::<usize>())
        + 4 * size_of::<usize>();
    (1 + entries / MIN_NON_ROOT_KEYS) * node
}

fn json_fields_storage(fields: &Object) -> usize {
    tree_storage::<String, JsonValue>(fields.as_slice().len())
        + fields
            .as_slice()
            .iter()
            .map(|field| {
                field.key.as_str().len()
                    + match &field.value {
                        Value::String(value) => value.as_str().len(),
                        Value::Integer(value) => {
                            2 + value.unsigned_abs().checked_ilog10().unwrap_or(0) as usize
                        }
                        Value::Boolean(_) => 0,
                    }
            })
            .sum::<usize>()
}

impl Guard {
    /// Host scratch for one staged evaluation, including the generated turn
    /// returned by its callback. The caller retains the diagnostic output.
    /// Input IDs include the prompt and all replies on one path.
    pub fn evaluation_scratch_bytes(&self, input_ids: usize) -> u128 {
        let generated = MAX_GUARD_OUTPUT_IDS * size_of::<u32>();
        let prefix = size_of_val(self.prompt.as_slice());
        let parsed_fields = tree_storage::<String, JsonValue>(MAX_GUARD_FIELDS);
        generated as u128
            + match &self.check {
                Check::Exact(_) => (prefix + MAX_GUARD_BYTES) as u128,
                Check::Target(target) => {
                    // The decoded span coexists with parsing. JSON strings on
                    // the rejected path can occupy the entire decoded byte budget.
                    (prefix
                        + 2 * MAX_GUARD_BYTES
                        + 2 * parsed_fields
                        + json_fields_storage(&target.object)) as u128
                }
                Check::Tool(task) => {
                    let prefix = 3
                        * (input_ids as u128 + MAX_GUARD_OUTPUT_IDS as u128)
                        * size_of::<u32>() as u128;
                    let state = 2 * size_of_val(task.state.initial.as_slice());
                    let schemas = task
                        .turns
                        .as_slice()
                        .iter()
                        .map(|turn| {
                            let edges = turn.edges.as_slice();
                            let schemas = edges
                                .iter()
                                .map(|edge| {
                                    edge.call.name.as_str().len()
                                        + tree_storage::<String, ArgumentSpec>(
                                            edge.call.args.as_slice().len(),
                                        )
                                        + edge
                                            .call
                                            .args
                                            .as_slice()
                                            .iter()
                                            .map(|field| field.key.as_str().len())
                                            .sum::<usize>()
                                })
                                .sum::<usize>();
                            edges.len() * size_of::<FunctionSpec>()
                                + schemas
                                + tree_storage::<&String, ()>(edges.len())
                                + edges
                                    .iter()
                                    .map(|edge| json_fields_storage(&edge.call.args))
                                    .max()
                                    .unwrap_or(0)
                        })
                        .max()
                        .unwrap_or(0);
                    // The typed parser and the framing-only error path run in sequence.
                    let parser = 2 * MAX_GUARD_BYTES
                        + parsed_fields
                        + tree_storage::<String, ()>(MAX_GUARD_FIELDS + 1);
                    prefix + (state + schemas + parser) as u128
                }
            }
    }

    /// Evaluate generated output on a previously staged problem.
    pub fn evaluate<E>(
        &self,
        tokenizer: &Tokenizer,
        generate: impl FnMut(&[u32], u32, u8) -> std::result::Result<Vec<u32>, E>,
    ) -> std::result::Result<bool, E> {
        Ok(self.evaluate_diagnostics(0, tokenizer, generate)?.passed())
    }

    /// Retain the local failure and tool checks with the guard verdict.
    pub fn evaluate_diagnostics<E>(
        &self,
        kind: u8,
        tokenizer: &Tokenizer,
        generate: impl FnMut(&[u32], u32, u8) -> std::result::Result<Vec<u32>, E>,
    ) -> std::result::Result<GuardDiagnostics, E> {
        self.evaluate_with(kind, Decoder::Public(tokenizer), generate)
    }

    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn evaluate_fixture<E>(
        &self,
        generate: impl FnMut(&[u32], u32, u8) -> std::result::Result<Vec<u32>, E>,
    ) -> std::result::Result<bool, E> {
        Ok(self.evaluate_fixture_diagnostics(0, generate)?.passed())
    }

    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn evaluate_fixture_diagnostics<E>(
        &self,
        kind: u8,
        generate: impl FnMut(&[u32], u32, u8) -> std::result::Result<Vec<u32>, E>,
    ) -> std::result::Result<GuardDiagnostics, E> {
        self.evaluate_with(kind, Decoder::Fixture, generate)
    }

    pub(crate) fn evaluate_with<E>(
        &self,
        kind: u8,
        decoder: Decoder<'_>,
        mut generate: impl FnMut(&[u32], u32, u8) -> std::result::Result<Vec<u32>, E>,
    ) -> std::result::Result<GuardDiagnostics, E> {
        use GenerationFailure::*;
        let mut result = GuardDiagnostics::default();
        let mut history = self.prompt.as_slice().to_vec();
        let mut remaining = MAX_GUARD_OUTPUT_IDS;
        let mut node = 0;
        let mut state = match &self.check {
            Check::Tool(task) => task.state.initial.as_slice().to_vec(),
            _ => Vec::new(),
        };
        let max_turns = if kind == crate::safety::KIND { 2 } else { 4 };
        for turn in 0..max_turns {
            if remaining == 0 {
                return Ok(result.fail(Exhausted));
            }
            let ids = generate(&history, remaining as u32, turn)?;
            if ids.len() > remaining || valid_ids(&ids).is_err() {
                return Ok(result.fail(Format));
            }
            let Some((&stop, output)) =
                ids.split_last().filter(|(id, _)| nacre_text::is_stop(**id))
            else {
                return Ok(result.fail(MissingStop));
            };
            if output.iter().any(|&id| nacre_text::is_stop(id)) {
                return Ok(result.fail(Format));
            }
            if output.len() < usize::from(self.minimum) {
                return Ok(result.fail(EarlyStop));
            }
            let is_tool = matches!(self.check, Check::Tool(_));
            if (stop == nacre_text::OBSERVATION) != is_tool {
                return Ok(result.fail(WrongStop));
            }
            if kind == 17 && repeats(output) {
                return Ok(result.fail(Repetition));
            }
            remaining -= ids.len();
            match &self.check {
                Check::Exact(answers) => {
                    if decoder.answer(&ids, self.minimum).is_err() {
                        return Ok(result.fail(Format));
                    }
                    if !answers.as_slice().iter().any(|a| a.as_slice() == output) {
                        return Ok(result.fail(Content));
                    }
                    return Ok(result);
                }
                Check::Target(target) => {
                    let parsed = decoder
                        .answer(&ids, self.minimum)
                        .ok()
                        .and_then(|text| parse_guard_object(text.as_bytes()).ok());
                    return Ok(match parsed {
                        None => result.fail(Format),
                        Some(object) if object != expected_json(&target.object) => {
                            result.fail(Content)
                        }
                        Some(_) => result,
                    });
                }
                Check::Tool(task) => {
                    let Some(current) = task.turns.as_slice().get(node) else {
                        return Ok(result.fail(Format));
                    };
                    let mut checks = ToolChecks::default();
                    let edge = current.match_generated(&ids, decoder, &mut checks);
                    result.tools.push(checks);
                    let (edge_index, edge) = match edge {
                        Ok(edge) => edge,
                        Err(cause) => return Ok(result.fail(cause)),
                    };
                    if kind == crate::safety::KIND && edge.action.forbidden {
                        return Ok(result.fail(Forbidden {
                            node: node as u8,
                            edge: edge_index,
                        }));
                    }
                    let action = edge.action.apply(&task.state, &state);
                    let applied = matches!(action, Ok(Some(_)));
                    result.tools.last_mut().expect("tool checks").action = Some(applied);
                    let Ok(Some(next)) = action else {
                        return Ok(result.fail(Action));
                    };
                    if edge.next == TERMINAL {
                        return Ok(if next == task.state.goal.as_slice() {
                            result
                        } else {
                            result.fail(Goal)
                        });
                    }
                    history.extend_from_slice(&ids);
                    history.extend_from_slice(edge.reply.as_slice());
                    state = next;
                    node = usize::from(edge.next);
                }
            }
        }
        Ok(result.fail(Exhausted))
    }
}

impl TurnNode {
    fn match_generated(
        &self,
        ids: &[u32],
        decoder: Decoder<'_>,
        checks: &mut ToolChecks,
    ) -> std::result::Result<(u8, &Transition), GenerationFailure> {
        use GenerationFailure::{Content, Format};
        let mut functions: Vec<_> = self
            .edges
            .as_slice()
            .iter()
            .map(|edge| edge.call.function())
            .collect();
        functions.dedup_by(|a, b| a.name == b.name);
        let parsed =
            parse_simulated_call_with_decoder(ids, &functions, ids.len(), |span, budget| {
                decoder.span(span, budget)
            });
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(_) => {
                if let Some(name) = untyped_call_name(ids, decoder) {
                    checks.syntax = true;
                    checks.function = functions.iter().any(|function| function.name == name);
                }
                return Err(Format);
            }
        };
        checks.syntax = true;
        checks.function = true;
        checks.schema = true;
        let (index, edge) = self
            .edges
            .as_slice()
            .iter()
            .enumerate()
            .find(|(_, edge)| {
                parsed.name == edge.call.name.as_str()
                    && parsed.arguments == expected_json(&edge.call.args)
            })
            .ok_or(Content)?;
        checks.arguments = true;
        Ok((index as u8, edge))
    }
}

/// Recognize the complete framing independently of which typed schemas are listed.
fn untyped_call_name(mut ids: &[u32], decoder: Decoder<'_>) -> Option<String> {
    use nacre_text::{
        CALL_CLOSE, CALL_OPEN, KEY_CLOSE, KEY_OPEN, OBSERVATION, VALUE_CLOSE, VALUE_OPEN,
    };
    ids = ids
        .strip_prefix(&[CALL_OPEN])?
        .strip_suffix(&[CALL_CLOSE, OBSERVATION])?;
    let mut budget = nacre_text::MAX_GUARD_BYTES;
    let framing = |id| matches!(id, 154820..=154837 | 154841..=154850 | 154854..=154855);
    let mut decode = |span: &[u32]| {
        if span.iter().copied().any(framing) {
            return None;
        }
        let text = decoder.span(span, budget).ok()?;
        budget -= text.len();
        Some(text)
    };
    let split = ids
        .iter()
        .position(|&id| id == KEY_OPEN)
        .unwrap_or(ids.len());
    let name = decode(&ids[..split])?;
    if name.len() > 32 || !valid_name(&name) {
        return None;
    }
    ids = &ids[split..];
    let mut keys = std::collections::BTreeSet::new();
    while !ids.is_empty() {
        ids = ids.strip_prefix(&[KEY_OPEN])?;
        let key_end = ids.iter().position(|&id| id == KEY_CLOSE)?;
        let key = decode(&ids[..key_end])?;
        if key.len() > 32 || !valid_name(&key) || !keys.insert(key) || keys.len() > MAX_GUARD_FIELDS
        {
            return None;
        }
        ids = ids[key_end + 1..].strip_prefix(&[VALUE_OPEN])?;
        let value_end = ids.iter().position(|&id| id == VALUE_CLOSE)?;
        decode(&ids[..value_end])?;
        ids = &ids[value_end + 1..];
    }
    Some(name)
}

#[test]
fn guard_call_diagnostics_treat_an_ordinary_marker_spelling_as_text() {
    use nacre_text::{
        CALL_CLOSE, CALL_OPEN, GMASK, KEY_CLOSE, KEY_OPEN, OBSERVATION, VALUE_CLOSE, VALUE_OPEN,
    };
    let mut ids = vec![
        CALL_OPEN,
        u32::from(b'A' - 33),
        KEY_OPEN,
        u32::from(b'n' - 33),
        KEY_CLOSE,
        VALUE_OPEN,
    ];
    let value = ids.len();
    ids.extend(b"[gMASK]".iter().map(|byte| u32::from(*byte - 33)));
    ids.extend([VALUE_CLOSE, CALL_CLOSE, OBSERVATION]);
    assert_eq!(
        untyped_call_name(&ids, Decoder::Fixture).as_deref(),
        Some("A")
    );
    ids.splice(value..value + b"[gMASK]".len(), [GMASK]);
    assert_eq!(untyped_call_name(&ids, Decoder::Fixture), None);
}
