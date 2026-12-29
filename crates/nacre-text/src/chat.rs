//! Text-only translation of the pinned chat_template.jinja. Keep whitespace
//! and ordering identical to its trim_blocks/lstrip_blocks rendering.

use std::{
    borrow::Cow,
    collections::{BTreeMap, btree_map::Entry},
    ops::Range,
};

use crate::{
    Error, JsonValue, MAX_ARGUMENTS, MAX_CALLS, MAX_MESSAGES, MAX_TOOLS, RenderBudget, Result,
    Tokenizer,
    json::{ReplaySources, SourceSlot, Text, parse_chat_source, parse_json},
    tools::reject_delimiters,
};

const TOOL_HEADER: &str = "<|system|>\n# Tools\n\nYou may call one or more functions to assist with the user query.\n\nYou are provided with function signatures within <tools></tools> XML tags:\n<tools>\n";
const TOOL_FOOTER: &str = "</tools>\n\nFor each function call, output the function name and arguments within the following XML format:\n<tool_call>{function-name}<arg_key>{arg-key-1}</arg_key><arg_value>{arg-value-1}</arg_value><arg_key>{arg-key-2}</arg_key><arg_value>{arg-value-2}</arg_value>...</tool_call>";

/// The origin of a byte range emitted by the pinned chat renderer (spec 01).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChatField {
    MessageFrame,
    Message,
    ContentBlock,
    Call,
    StoppedCall,
    Response,
    Reasoning,
    ToolDefinition,
    CallName,
    ArgumentKey,
    ArgumentValue,
    ReplyPayload,
    ReplyDefinitions,
    Instruction,
}

/// Boundaries are reported in writing order, including empty fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChatBoundary {
    Enter(ChatField, usize),
    Leave(usize),
}

/// The opening frame to render for a chat or a scripted continuation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChatMode {
    Whole,
    Continuation,
    /// The preceding committed call already supplies the observation marker.
    AfterObservation,
}

/// Optional consumer of metered render boundaries.
pub type ChatFieldVisitor<'a> = dyn FnMut(ChatBoundary, &mut RenderBudget) -> Result<()> + 'a;

/// Outer source ranges arrive in JSON byte order before rendering. Replay
/// classifies deferred ranges in that same order after rendering succeeds.
/// Only a successful replay provides source evidence.
pub enum ChatTrace {
    AuthoredSource(Range<usize>),
    DeferredSource(Range<usize>),
    ReplayedSource { bytes: Range<usize>, fixed: bool },
    Rendered(ChatBoundary),
}

/// Schema positions understood by the chat renderer. Open objects, including
/// argument names and tool properties, retain their authored keys and values.
#[derive(Clone, Copy)]
pub(crate) enum SourceField {
    Authored,
    Chat,
    Messages,
    Message,
    Content,
    Payload,
    Block,
    PayloadBlock,
    Tools,
    Tool,
    Definition,
    Calls,
    Call,
    FunctionCall,
    Arguments,
    Parameters,
    Role,
    BlockType,
    WrapperType,
    Generation,
    DefinitionFlag,
    OptionalNull,
}

impl SourceField {
    pub(crate) fn member(self, key: &str) -> (Self, bool) {
        use SourceField::*;
        let field = match (self, key) {
            (Chat, "messages") => Messages,
            (Chat, "tools") => Tools,
            (Chat, "add_generation_prompt") => Generation,
            (Message, "role") => Role,
            (Message, "content") => Content,
            (Block, "output") => Payload,
            (Message, "tool_calls") => Calls,
            (Tool, "function") => Definition,
            (Call, "function") => FunctionCall,
            (Tool | Call, "type") => WrapperType,
            (Tool | Definition, "defer_loading" | "strict") => DefinitionFlag,
            (Tool | Definition, "parameters") => Parameters,
            (Block | PayloadBlock, "type") => BlockType,
            (Call | FunctionCall, "arguments") => Arguments,
            (Message, "reasoning_content") | (Message | Block | Call, "id" | "tool_call_id") => {
                OptionalNull
            }
            (Block | PayloadBlock, "text" | "name")
            | (Tool | Definition, "name" | "description")
            | (Call | FunctionCall, "name")
            | (Parameters, "properties" | "additionalProperties") => Authored,
            _ => return (Authored, false),
        };
        (field, true)
    }

    pub(crate) fn element(self) -> Self {
        match self {
            Self::Messages => Self::Message,
            Self::Content => Self::Block,
            Self::Payload => Self::PayloadBlock,
            Self::Tools => Self::Tool,
            Self::Calls => Self::Call,
            _ => Self::Authored,
        }
    }

    pub(crate) fn fixed_value(self, value: &JsonValue) -> bool {
        match self {
            Self::Role => matches!(
                value.as_str(),
                Some("system" | "user" | "assistant" | "tool")
            ),
            Self::Tools => value.is_null(),
            Self::Generation => value.as_bool().is_some(),
            _ => false,
        }
    }

    pub(crate) fn deferred_slot(
        self,
        value: &JsonValue,
        spelling: &str,
        slot: Option<SourceSlot>,
    ) -> Option<SourceSlot> {
        match self {
            Self::Arguments => value.as_str().map(SourceSlot::argument),
            Self::DefinitionFlag if matches!(spelling, "null" | "false" | "true" | "0" | "1") => {
                slot
            }
            Self::WrapperType if wrapper_type(value) => slot,
            Self::BlockType
                if value.is_null() || matches!(value.as_str(), Some("text" | "tool_reference")) =>
            {
                slot
            }
            Self::Block
            | Self::PayloadBlock
            | Self::Content
            | Self::Payload
            | Self::Calls
            | Self::OptionalNull
                if value.is_null() =>
            {
                slot
            }
            _ => None,
        }
    }
}

fn wrapper_type(value: &JsonValue) -> bool {
    value.is_null() || value.as_str() == Some("function")
}

type ToolDefinitions<'a> = BTreeMap<&'a str, Definition<'a>>;

struct Definition<'a> {
    fields: &'a BTreeMap<String, JsonValue>,
    conflicting: bool,
}

impl Tokenizer {
    /// Render text-only messages and function tools using the verified tokenizer
    /// bundle, checking the complete rendered token count before returning.
    pub fn render_chat(
        &self,
        messages: &[JsonValue],
        tools: &[JsonValue],
        add_generation_prompt: bool,
    ) -> Result<String> {
        validate_input(messages, tools)?;
        self.checked_render(render_chat(
            self.chat_output(None),
            messages,
            tools,
            add_generation_prompt,
            ChatMode::Whole,
        )?)
    }

    /// Parse and render a JSON object with `messages`, optional `tools` and
    /// optional Boolean `add_generation_prompt`. Spec 01 fixes the other options.
    pub fn render_chat_json(&self, input: &[u8]) -> Result<String> {
        self.checked_render(render_chat_json(
            input,
            self.chat_output(None),
            ChatMode::Whole,
        )?)
    }

    /// Render one isolated typed call frame, without chat prefix or stop.
    /// A call can be a function object or the §13 wrapper containing `function`.
    pub fn render_tool_call(&self, call: &JsonValue) -> Result<String> {
        self.checked_render(render_tool_call(call)?)
    }

    /// Render one isolated response frame, without an observation marker.
    pub fn render_tool_response(&self, text: &str) -> Result<String> {
        self.checked_render(render_tool_response(text)?)
    }

    /// Render and encode the entire chat in a single tokenizer invocation.
    pub fn encode_chat(
        &self,
        messages: &[JsonValue],
        tools: &[JsonValue],
        add_generation_prompt: bool,
    ) -> Result<Vec<u32>> {
        validate_input(messages, tools)?;
        self.encode(&render_chat(
            self.chat_output(None),
            messages,
            tools,
            add_generation_prompt,
            ChatMode::Whole,
        )?)
    }

    /// Return the exact rendered chat and its checked token IDs from a
    /// single encoding. The JSON input follows the same rules as render_chat_json.
    pub fn render_and_encode_chat_json(&self, input: &[u8]) -> Result<(String, Vec<u32>)> {
        render_and_encode_chat_json(input, self.chat_output(None), |rendered| {
            self.encode(rendered)
        })
    }

    /// Render and encode once, reporting nested field boundaries in rendered bytes.
    pub fn render_and_encode_chat_json_with_fields(
        &self,
        input: &[u8],
        mut field: impl FnMut(ChatBoundary) -> Result<()>,
    ) -> Result<(String, Vec<u32>)> {
        let mut report = |event, _: Option<&mut RenderBudget>| match event {
            ChatTrace::Rendered(boundary) => field(boundary),
            _ => unreachable!("field-only trace"),
        };
        let out = self.chat_output(None).with_chat_trace(&mut report);
        render_and_encode_chat_json(input, out, |rendered| self.encode(rendered))
    }

    /// Render under the byte limit installed by `with_encoding_limits`.
    /// Debit visits and copies before doing rendering work. The caller can
    /// admit the encoder and ID copy after rendering has succeeded.
    pub fn render_chat_json_with_budget(
        &self,
        input: &[u8],
        budget: &mut RenderBudget,
    ) -> Result<String> {
        self.render_chat_json_metered(input, ChatMode::Whole, budget, None)
    }

    /// Render a chat or continuation under the caller's shared work allowance.
    /// The optional field consumer can debit the same allowance.
    pub fn render_chat_json_metered(
        &self,
        input: &[u8],
        mode: ChatMode,
        budget: &mut RenderBudget,
        field: Option<&mut ChatFieldVisitor<'_>>,
    ) -> Result<String> {
        let mut field = field;
        let traced = field.is_some();
        let mut report = |event, work: Option<&mut RenderBudget>| match event {
            ChatTrace::Rendered(boundary) => {
                field.as_mut().expect("field consumer")(boundary, work.expect("render budget"))
            }
            _ => unreachable!("field-only trace"),
        };
        let out = self.chat_output(Some(budget));
        let out = if traced {
            out.with_chat_trace(&mut report)
        } else {
            out
        };
        render_chat_json(input, out, mode)
    }

    /// Render once, reporting the original spelling of authored JSON fields
    /// and the same rendered boundaries as the field-only entry point.
    pub fn render_chat_json_traced(
        &self,
        input: &[u8],
        mode: ChatMode,
        budget: &mut RenderBudget,
        trace: &mut dyn FnMut(ChatTrace, &mut RenderBudget) -> Result<()>,
    ) -> Result<String> {
        let mut sources = ReplaySources::new(input);
        let tree = parse_chat_source(input, &mut |range, slot| {
            if let Some(slot) = slot {
                sources.defer(slot, range.clone())?;
                trace(ChatTrace::DeferredSource(range), budget)
            } else {
                trace(ChatTrace::AuthoredSource(range), budget)
            }
        })?;
        let mut report =
            |event, work: Option<&mut RenderBudget>| trace(event, work.expect("render budget"));
        let out = self
            .chat_output(Some(budget))
            .with_chat_trace(&mut report)
            .with_sources(&mut sources);
        render_chat_input(&tree, out, mode)
    }

    fn chat_output<'a>(&self, budget: Option<&'a mut RenderBudget>) -> Text<'a> {
        Text::new(self.review.as_ref().map(|review| review.bytes), budget)
    }

    /// Strict JSON ingress for chat input, including duplicate-key rejection.
    pub fn encode_chat_json(&self, input: &[u8]) -> Result<Vec<u32>> {
        self.render_and_encode_chat_json(input).map(|(_, ids)| ids)
    }

    /// Encode a call frame without its enclosing chat or terminal stop.
    pub fn encode_tool_call(&self, call: &JsonValue) -> Result<Vec<u32>> {
        self.encode(&render_tool_call(call)?)
    }

    /// Encode a response frame only, retaining the already committed
    /// observation stop in the generation record.
    pub fn encode_tool_response(&self, text: &str) -> Result<Vec<u32>> {
        self.encode(&render_tool_response(text)?)
    }

    fn checked_render(&self, rendered: String) -> Result<String> {
        self.checked_encoding(&rendered)?;
        Ok(rendered)
    }
}

fn render_and_encode_chat_json(
    input: &[u8],
    out: Text<'_>,
    encode: impl FnOnce(&str) -> Result<Vec<u32>>,
) -> Result<(String, Vec<u32>)> {
    let rendered = render_chat_json(input, out, ChatMode::Whole)?;
    let ids = encode(&rendered)?;
    Ok((rendered, ids))
}

fn render_chat_json(input: &[u8], out: Text<'_>, mode: ChatMode) -> Result<String> {
    let input = parse_json(input)?;
    render_chat_input(&input, out, mode)
}

fn render_chat_input(input: &JsonValue, out: Text<'_>, mode: ChatMode) -> Result<String> {
    let object = object(input)?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "messages" | "tools" | "add_generation_prompt"))
    {
        return Err(Error::Invalid("unknown chat input field"));
    }
    let messages = array(
        object
            .get("messages")
            .ok_or(Error::Invalid("missing messages"))?,
    )?;
    let tools = optional_array(object.get("tools"))?;
    let generation = match object.get("add_generation_prompt") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or(Error::Invalid("generation prompt flag"))?,
    };
    render_chat(out, messages, tools, generation, mode)
}

// Render the validated tree with reasoning_effort=max and clear_thinking=false.
// Public callers check the raw or typed input before entering this function.
fn render_chat(
    mut out: Text<'_>,
    messages: &[JsonValue],
    tools: &[JsonValue],
    add_generation_prompt: bool,
    mode: ChatMode,
) -> Result<String> {
    validate_counts(messages, tools)?;
    let whole = mode == ChatMode::Whole;
    if whole {
        out.chat_field(ChatField::Instruction, |out| {
            out.push("[gMASK]<sop><|system|>Reasoning Effort: Max")
        })?;
    }
    let mut definitions = ToolDefinitions::new();
    if !tools.is_empty() {
        if whole {
            out.chat_field(ChatField::Instruction, |out| out.push(TOOL_HEADER))?;
        }
        for tool in tools {
            out.visit(1)?;
            let function = selected_function(&mut out, tool)?;
            if whole && !truthy(out.read_member(function, "defer_loading", |_| true)) {
                write_tool(&mut out, function)?;
                out.push("\n")?;
            }
            if let Some(name) = function.get("name").and_then(JsonValue::as_str) {
                out.visit(name.len())?;
                match definitions.entry(name) {
                    Entry::Vacant(slot) => {
                        slot.insert(Definition {
                            fields: function,
                            conflicting: false,
                        });
                    }
                    Entry::Occupied(mut slot) => {
                        let definition = slot.get_mut();
                        if !definition.conflicting {
                            definition.conflicting =
                                !out.equal_objects(definition.fields, function)?;
                        }
                    }
                }
            }
        }
        if whole {
            out.chat_field(ChatField::Instruction, |out| out.push(TOOL_FOOTER))?;
        }
    }

    if mode == ChatMode::AfterObservation
        && messages
            .first()
            .and_then(|message| message.get("role"))
            .and_then(JsonValue::as_str)
            != Some("tool")
    {
        return Err(Error::Invalid("expected a tool response after observation"));
    }
    let mut i = 0;
    while i < messages.len() {
        out.visit(1)?;
        let message = object(&messages[i])?;
        let role = field_str(message, "role")?;
        match role {
            "system" | "user" => {
                out.chat_field(ChatField::MessageFrame, |out| {
                    out.push(if role == "system" {
                        "<|system|>"
                    } else {
                        "<|user|>"
                    })?;
                    let content = out.read_member(message, "content", JsonValue::is_null);
                    write_visible(out, content, ChatField::Message, None)
                })?;
            }
            "assistant" => {
                let observation = messages
                    .get(i + 1)
                    .and_then(|next| next.get("role"))
                    .and_then(JsonValue::as_str)
                    == Some("tool");
                out.chat_field(ChatField::MessageFrame, |out| {
                    write_assistant(out, message, &definitions, observation)
                })?;
            }
            "tool" => {
                let mut end = i + 1;
                while end < messages.len() {
                    out.visit(1)?;
                    if messages[end].get("role").and_then(JsonValue::as_str) != Some("tool") {
                        break;
                    }
                    end += 1;
                }
                let previous = i.checked_sub(1).map(|p| &messages[p]);
                write_tool_block(
                    &mut out,
                    tools,
                    previous,
                    &messages[i..end],
                    i == 0 && mode == ChatMode::AfterObservation,
                )?;
                i = end;
                continue;
            }
            _ => return Err(Error::Invalid("message role")),
        }
        i += 1;
    }
    if add_generation_prompt {
        out.push("<|assistant|><think>")?;
    }
    out.finish_sources()?;
    Ok(out.finish())
}

fn render_tool_call(call: &JsonValue) -> Result<String> {
    Text::default().compact_json_at(call, 0)?;
    let argument_depth = if call.get("function").is_some() { 2 } else { 1 };
    let mut out = Text::default();
    write_call(
        &mut out,
        function(call)?,
        argument_depth,
        &ToolDefinitions::new(),
    )?;
    Ok(out.finish())
}

fn render_tool_response(text: &str) -> Result<String> {
    if text.len() > crate::MAX_BYTES {
        return Err(Error::Invalid("response bytes"));
    }
    let mut out = Text::default();
    out.push("<tool_response>")?;
    reject_delimiters(text)?;
    out.push(text)?;
    out.push("</tool_response>")?;
    Ok(out.finish())
}

fn validate_input(messages: &[JsonValue], tools: &[JsonValue]) -> Result<()> {
    validate_counts(messages, tools)?;
    // The local JSON envelope contributes one object plus its array fields.
    let mut budget = Text::default();
    budget.push("{\"messages\":[")?;
    for (i, message) in messages.iter().enumerate() {
        if i != 0 {
            budget.push(",")?;
        }
        budget.compact_json_at(message, 2)?;
    }
    budget.push("],\"tools\":[")?;
    for (i, tool) in tools.iter().enumerate() {
        if i != 0 {
            budget.push(",")?;
        }
        budget.compact_json_at(tool, 2)?;
    }
    budget.push("]}")
}

fn validate_counts(messages: &[JsonValue], tools: &[JsonValue]) -> Result<()> {
    if messages.len() > MAX_MESSAGES || tools.len() > MAX_TOOLS {
        return Err(Error::Invalid("message or tool count"));
    }
    Ok(())
}

fn object(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>> {
    value
        .as_object()
        .ok_or(Error::Invalid("expected JSON object"))
}

fn array(value: &JsonValue) -> Result<&[JsonValue]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or(Error::Invalid("expected JSON array"))
}

fn optional_array(value: Option<&JsonValue>) -> Result<&[JsonValue]> {
    match value {
        None | Some(JsonValue::Null) => Ok(&[]),
        Some(value) => array(value),
    }
}

fn field_str<'a>(object: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str> {
    object
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or(Error::Invalid("missing or non-string field"))
}

fn truthy(value: Option<&JsonValue>) -> bool {
    match value {
        None | Some(JsonValue::Null | JsonValue::Bool(false)) => false,
        Some(JsonValue::String(s)) => !s.is_empty(),
        Some(JsonValue::Array(a)) => !a.is_empty(),
        Some(JsonValue::Object(o)) => !o.is_empty(),
        Some(JsonValue::Number(n)) => !matches!(n.as_str(), "0" | "0.0" | "-0.0"),
        Some(JsonValue::Bool(true)) => true,
    }
}

fn function(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>> {
    let fields = object(value)?;
    match fields.get("function") {
        Some(value) => object(value),
        None => Ok(fields),
    }
}

fn selected_function<'a>(out: &mut Text<'_>, value: &'a JsonValue) -> Result<&'a Fields> {
    let fields = function(value)?;
    if let Some(wrapper) = value
        .as_object()
        .filter(|wrapper| wrapper.contains_key("function"))
    {
        out.read_member(wrapper, "type", wrapper_type);
    }
    Ok(fields)
}

type Fields = BTreeMap<String, JsonValue>;
type Member<'a> = (&'a String, &'a JsonValue);

fn member<'a>(value: &'a JsonValue, key: &str) -> Option<Member<'a>> {
    value.as_object()?.get_key_value(key)
}

fn write_tool(out: &mut Text<'_>, tool: &BTreeMap<String, JsonValue>) -> Result<()> {
    out.chat_field(ChatField::ToolDefinition, |out| {
        write_tool_definition(out, tool)
    })
}

fn write_tool_definition(out: &mut Text<'_>, tool: &BTreeMap<String, JsonValue>) -> Result<()> {
    out.push("{")?;
    let mut first = true;
    for (key, value) in tool {
        out.visit(1)?;
        if matches!(key.as_str(), "defer_loading" | "strict") {
            out.fixed_slot(SourceSlot::member(key));
            continue;
        }
        if !first {
            out.push(", ")?;
        }
        first = false;
        out.json_key(key)?;
        // The template interpolates this top-level key directly between quotes.
        out.visit(key.len())?;
        if key.contains(['"', '\\']) || key.chars().any(|c| c < ' ') {
            return Err(Error::Invalid("tool definition key"));
        }
        out.push(": ")?;
        out.json(value)?;
    }
    out.push("}")
}

fn visible_block<'a>(
    out: &mut Text<'_>,
    item: &'a JsonValue,
    field: ChatField,
) -> Result<Option<&'a str>> {
    if let Some(text) = item.as_str() {
        return Ok(Some(text));
    }
    let kind = item.as_object().and_then(|object| {
        out.read_member(object, "type", |value| {
            value.is_null() || value.as_str() == Some("text")
        })
    });
    match kind.and_then(JsonValue::as_str) {
        Some("text") => Ok(Some(field_str(object(item)?, "text")?)),
        Some(
            "image" | "image_url" | "video" | "video_url" | "audio" | "audio_url" | "input_audio",
        ) => Err(Error::Invalid("non-text content block")),
        // The template handles references and grouped outputs separately.
        _ if field == ChatField::ReplyPayload => Ok(None),
        _ => Err(Error::Invalid("non-text content block")),
    }
}

fn write_visible(
    out: &mut Text<'_>,
    content: Option<&JsonValue>,
    field: ChatField,
    slot: Option<SourceSlot>,
) -> Result<()> {
    out.chat_field(field, |out| match content {
        None | Some(JsonValue::Null) => Ok(()),
        Some(JsonValue::String(s)) => out.push(s),
        Some(JsonValue::Array(items)) => {
            for (index, item) in items.iter().enumerate() {
                out.visit(1)?;
                if let Some(text) = visible_block(out, item, field)? {
                    out.chat_field(ChatField::ContentBlock, |out| out.push(text))?;
                } else if let Some(slot) = slot.filter(|_| item.is_null()) {
                    out.fixed_slot(slot.item(index));
                }
            }
            Ok(())
        }
        _ => Err(Error::Invalid("non-text content")),
    })
}

// Assistant rendering removes thinking delimiters and trims the joined visible
// payload. Project each source block through those same slice boundaries.
fn write_assistant_field(
    out: &mut Text<'_>,
    field: ChatField,
    items: Option<&[JsonValue]>,
    text: &str,
    start: usize,
    selected: std::ops::Range<usize>,
) -> Result<()> {
    out.chat_field(field, |out| {
        let Some(items) = items.filter(|_| out.traces_chat()) else {
            return out.push(text);
        };
        let end = start + text.len();
        let mut at = 0;
        for item in items {
            out.visit(1)?;
            let block = visible_block(out, item, ChatField::Message)?.unwrap_or_default();
            let next = at + block.len();
            let selected_block = if at == next {
                selected.start <= at && at <= selected.end
            } else {
                at.max(selected.start) < next.min(selected.end)
            };
            if selected_block {
                let left = start.clamp(at, next) - at;
                let right = end.clamp(at, next) - at;
                out.chat_field(ChatField::ContentBlock, |out| out.push(&block[left..right]))?;
            }
            at = next;
        }
        Ok(())
    })
}

fn python_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}

fn write_assistant(
    out: &mut Text<'_>,
    message: &BTreeMap<String, JsonValue>,
    definitions: &ToolDefinitions<'_>,
    observation: bool,
) -> Result<()> {
    const OPEN_THINK: &str = "<think>";
    const CLOSE_THINK: &str = "</think>";

    out.push("<|assistant|>")?;
    out.push(OPEN_THINK)?;
    let explicit_reasoning = match out.read_member(message, "reasoning_content", JsonValue::is_null)
    {
        Some(JsonValue::String(reasoning)) => Some(reasoning.as_str()),
        None | Some(JsonValue::Null) => None,
        _ => return Err(Error::Invalid("reasoning content type")),
    };
    let content = out.read_member(message, "content", JsonValue::is_null);
    if explicit_reasoning.is_some()
        || !matches!(content, None | Some(JsonValue::Null | JsonValue::String(_)))
    {
        // These bytes are required even if all the content parts trim to empty.
        out.require_remaining(explicit_reasoning.map_or(0, str::len) + CLOSE_THINK.len())?;
    }
    let visible = match content {
        None | Some(JsonValue::Null) => Cow::Borrowed(""),
        Some(JsonValue::String(text)) => Cow::Borrowed(text.as_str()),
        content => {
            let mut visible = out.scratch();
            write_visible(&mut visible, content, ChatField::Message, None)?;
            Cow::Owned(visible.finish())
        }
    };
    let (reasoning, content) = match explicit_reasoning {
        Some(reasoning) => (reasoning, visible.as_ref()),
        None => {
            out.visit(visible.len())?;
            if let Some((before, after)) = visible.split_once(CLOSE_THINK) {
                // Normal generation starts after an opening <think>, so
                // a saved assistant completion can omit that opening token.
                // The pinned template also discards any prefix before the
                // explicit opening tag when extracting reasoning.
                out.visit(before.len())?;
                let reasoning = before
                    .split_once(OPEN_THINK)
                    .map_or(before, |(_, reasoning)| reasoning);
                (reasoning, after)
            } else {
                ("", visible.as_ref())
            }
        }
    };
    let items = content_items(message);
    let offset = visible.len() - content.len();
    let reasoning_blocks = items.filter(|_| explicit_reasoning.is_none() && offset != 0);
    let reasoning_start = offset.saturating_sub(CLOSE_THINK.len() + reasoning.len());
    write_assistant_field(
        out,
        ChatField::Reasoning,
        reasoning_blocks,
        reasoning,
        reasoning_start,
        reasoning_start..reasoning_start + reasoning.len(),
    )?;
    out.visit(reasoning.len() + content.len())?;
    if [OPEN_THINK, CLOSE_THINK]
        .iter()
        .any(|tag| reasoning.contains(tag) || content.contains(tag))
    {
        return Err(Error::Invalid("unmatched or nested thinking tag"));
    }
    out.push(CLOSE_THINK)?;
    out.visit(content.len())?;
    reject_delimiters(content)?;
    out.visit(content.len())?;
    let body = content.trim_start_matches(python_whitespace);
    let body_start = offset + content.len() - body.len();
    write_assistant_field(
        out,
        ChatField::Message,
        items,
        body.trim_end_matches(python_whitespace),
        body_start,
        offset..visible.len(),
    )?;
    let calls = optional_array(out.read_member(message, "tool_calls", JsonValue::is_null))?;
    if calls.len() > MAX_CALLS {
        return Err(Error::Invalid("tool call count"));
    }
    for (index, call) in calls.iter().enumerate() {
        out.visit(1)?;
        let argument_depth = if call.get("function").is_some() { 6 } else { 5 };
        let call = selected_function(out, call)?;
        if observation && index + 1 == calls.len() {
            out.chat_field(ChatField::StoppedCall, |out| {
                write_call(out, call, argument_depth, definitions)?;
                out.push("<|observation|>")
            })?;
        } else {
            write_call(out, call, argument_depth, definitions)?;
        }
    }
    Ok(())
}

fn content_items(message: &BTreeMap<String, JsonValue>) -> Option<&[JsonValue]> {
    message.get("content")?.as_array().map(Vec::as_slice)
}

fn write_call(
    out: &mut Text<'_>,
    call: &BTreeMap<String, JsonValue>,
    argument_depth: usize,
    definitions: &ToolDefinitions<'_>,
) -> Result<()> {
    out.chat_field(ChatField::Call, |out| {
        write_call_body(out, call, argument_depth, definitions)
    })
}

fn write_call_body(
    out: &mut Text<'_>,
    call: &BTreeMap<String, JsonValue>,
    argument_depth: usize,
    definitions: &ToolDefinitions<'_>,
) -> Result<()> {
    let name = field_str(call, "name")?;
    if name.is_empty() {
        return Err(Error::Invalid("empty function name"));
    }
    out.visit(name.len())?;
    reject_delimiters(name)?;
    if definitions
        .get(name)
        .is_some_and(|definition| definition.conflicting)
    {
        return Err(Error::Invalid("conflicting function definitions"));
    }
    let supplied = call
        .get("arguments")
        .ok_or(Error::Invalid("missing call arguments"))?;
    // §13 carries arguments as JSON text. Convert strictly before rendering;
    // the template always receives an object, never a JSON string.
    let parsed;
    let arguments = if let Some(raw) = supplied.as_str() {
        parsed = out.parse_arguments(raw, argument_depth)?;
        object(&parsed)?
    } else {
        object(supplied)?
    };
    if arguments.len() > MAX_ARGUMENTS {
        return Err(Error::Invalid("argument count"));
    }
    if let Some(parameters) = definitions
        .get(name)
        .and_then(|definition| definition.fields.get("parameters"))
        && parameters.get("additionalProperties") == Some(&JsonValue::Bool(false))
    {
        let properties = parameters.get("properties").and_then(JsonValue::as_object);
        for key in arguments.keys() {
            out.visit(1 + key.len())?;
            if properties.is_none_or(|fields| !fields.contains_key(key)) {
                return Err(Error::Invalid("unknown argument key"));
            }
        }
    }
    out.push("<tool_call>")?;
    out.chat_field(ChatField::CallName, |out| out.push(name))?;
    for (key, value) in arguments {
        out.visit(1)?;
        if key.is_empty() {
            return Err(Error::Invalid("empty argument key"));
        }
        out.push("<arg_key>")?;
        let start = out.as_str().len();
        out.chat_field(ChatField::ArgumentKey, |out| out.push(key))?;
        check_delimiters(out, start)?;
        out.push("</arg_key><arg_value>")?;
        let start = out.as_str().len();
        out.chat_field(ChatField::ArgumentValue, |out| {
            if let Some(raw) = value.as_str() {
                out.push(raw)
            } else {
                out.json(value)
            }
        })?;
        check_delimiters(out, start)?;
        out.push("</arg_value>")?;
    }
    out.push("</tool_call>")
}

fn check_delimiters(out: &mut Text<'_>, start: usize) -> Result<()> {
    out.visit(out.as_str().len() - start)?;
    reject_delimiters(&out.as_str()[start..])
}

fn id_of<'a>(out: &mut Text<'_>, value: &'a JsonValue) -> Result<Option<&'a str>> {
    let Some(fields) = value.as_object() else {
        return Ok(None);
    };
    for key in ["tool_call_id", "id"] {
        if let Some(id) = out
            .read_member(fields, key, JsonValue::is_null)
            .filter(|v| !v.is_null())
        {
            let id = id
                .as_str()
                .ok_or(Error::Invalid("tool result or call ID"))?;
            if !id.is_empty() {
                return Ok(Some(id));
            }
        }
    }
    Ok(None)
}

fn output_list(content: Option<&JsonValue>) -> Option<&[JsonValue]> {
    let array = content?.as_array()?;
    array.first()?.get("output")?;
    Some(array)
}

enum Response<'a> {
    Message(&'a JsonValue),
    Grouped(&'a JsonValue),
}

fn sorted_responses<'a>(
    out: &mut Text<'_>,
    previous: Option<&JsonValue>,
    block: &'a [JsonValue],
) -> Result<Option<Vec<Option<Response<'a>>>>> {
    let Some(previous) =
        previous.filter(|m| m.get("role").and_then(JsonValue::as_str) == Some("assistant"))
    else {
        return Ok(None);
    };
    let calls = optional_array(previous.get("tool_calls"))?;
    if calls.is_empty() {
        return Ok(None);
    }
    let mut order = BTreeMap::new();
    let mut responses = Vec::new();
    for call in calls {
        out.visit(1)?;
        let Some(id) = id_of(out, call)? else {
            return Ok(None);
        };
        out.visit(id.len())?;
        if order.insert(id, responses.len()).is_some() {
            return Ok(None);
        }
        responses.push(None);
    }
    for message in block {
        out.visit(1)?;
        let grouped = output_list(message.get("content"));
        for entry in grouped.unwrap_or(std::slice::from_ref(message)) {
            out.visit(1)?;
            let Some(id) = id_of(out, entry)? else {
                return Ok(None);
            };
            out.visit(id.len())?;
            let Some(&index) = order.get(id) else {
                return Ok(None);
            };
            if responses[index].is_some() {
                return Ok(None);
            }
            responses[index] = Some(if grouped.is_some() {
                Response::Grouped(entry)
            } else {
                Response::Message(entry)
            });
        }
    }
    Ok(Some(responses))
}

fn reference_list<'a>(
    out: &mut Text<'_>,
    content: Option<&'a JsonValue>,
) -> Option<&'a [JsonValue]> {
    let items = content?.as_array()?;
    let fields = items.first()?.as_object()?;
    let kind = out.read_member(fields, "type", |value| {
        value.is_null() || value.as_str() == Some("tool_reference")
    });
    (kind?.as_str()? == "tool_reference").then_some(items)
}

fn write_tool_block(
    out: &mut Text<'_>,
    tools: &[JsonValue],
    previous: Option<&JsonValue>,
    block: &[JsonValue],
    after_observation: bool,
) -> Result<()> {
    let stopped_call = previous.is_some_and(|message| {
        message.get("role").and_then(JsonValue::as_str) == Some("assistant")
            && message
                .get("tool_calls")
                .and_then(JsonValue::as_array)
                .is_some_and(|calls| !calls.is_empty())
    });
    if !stopped_call && !after_observation {
        out.push("<|observation|>")?;
    }
    // Sorting uses the template's grouped output IDs even when the first
    // entry also declares itself a tool reference.
    if let Some(responses) = sorted_responses(out, previous, block)? {
        for response in responses.into_iter().flatten() {
            out.visit(1)?;
            match response {
                Response::Grouped(entry) => write_grouped(out, tools, entry)?,
                Response::Message(message) => {
                    write_response(out, tools, member(message, "content"))?
                }
            }
        }
        return Ok(());
    }

    for message in block {
        out.visit(1)?;
        let content = member(message, "content");
        if let Some((key, value)) = content
            && reference_list(out, Some(value)).is_none()
            && let Some(entries) = output_list(Some(value))
        {
            for (index, entry) in entries.iter().enumerate() {
                out.visit(1)?;
                if entry.is_null() {
                    out.fixed_slot(SourceSlot::member(key).item(index));
                }
                write_grouped(out, tools, entry)?;
            }
        } else {
            write_response(out, tools, content)?;
        }
    }
    Ok(())
}

fn write_grouped(out: &mut Text<'_>, tools: &[JsonValue], entry: &JsonValue) -> Result<()> {
    write_response(out, tools, member(entry, "output"))
}

fn write_response(
    out: &mut Text<'_>,
    tools: &[JsonValue],
    content: Option<Member<'_>>,
) -> Result<()> {
    // Grouped and sorted results are individual emitted tool messages.
    out.chat_field(ChatField::MessageFrame, |out| {
        out.chat_field(ChatField::Response, |out| {
            out.push("<tool_response>")?;
            write_response_payload(out, tools, content)?;
            out.push("</tool_response>")
        })
    })
}

fn write_response_payload(
    out: &mut Text<'_>,
    tools: &[JsonValue],
    content: Option<Member<'_>>,
) -> Result<()> {
    let value = content.map(|(_, value)| value);
    let slot = content.map(|(key, _)| SourceSlot::member(key));
    if let Some(slot) = slot.filter(|_| value.is_some_and(JsonValue::is_null)) {
        out.fixed_slot(slot);
    }
    if let Some(references) = reference_list(out, value) {
        // The pinned template defines the reference macro only with tools.
        if tools.is_empty() {
            return Err(Error::Invalid("tool reference requires tools"));
        }
        out.chat_field(ChatField::ReplyDefinitions, |out| {
            out.push("<tools>\n")?;
            for (index, reference) in references.iter().enumerate() {
                out.visit(1)?;
                if let Some(slot) = slot.filter(|_| reference.is_null()) {
                    out.fixed_slot(slot.item(index));
                }
                let Some(name) = reference.get("name") else {
                    continue;
                };
                let name = name
                    .as_str()
                    .ok_or(Error::Invalid("missing or non-string field"))?;
                for tool in tools {
                    out.visit(1)?;
                    let tool = function(tool)?;
                    if let Some(declared) = tool.get("name").and_then(JsonValue::as_str)
                        && out.equal_text(declared, name)?
                    {
                        write_tool(out, tool)?;
                        out.push("\n")?;
                    }
                }
            }
            out.push("</tools>")
        })?;
    } else {
        let start = out.as_str().len();
        write_visible(out, value, ChatField::ReplyPayload, slot)?;
        check_delimiters(out, start)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mark each expected authored range in place, including identical values
    /// in different fields. The rendered JSON never contains these markers.
    fn marked_source(input: &str) -> (String, Vec<Range<usize>>) {
        let mut parts = input.split('«');
        let mut json = parts.next().unwrap().to_owned();
        let mut expected = Vec::new();
        for part in parts {
            let (authored, rest) = part.split_once('»').unwrap();
            let start = json.len();
            json.push_str(authored);
            expected.push(start..json.len());
            json.push_str(rest);
        }
        (json, expected)
    }

    fn assert_authored_source(input: &str) -> String {
        let (json, expected) = marked_source(input);
        let mut sources = ReplaySources::new(json.as_bytes());
        let mut authored = Vec::new();
        let mut deferred = Vec::new();
        let tree = parse_chat_source(json.as_bytes(), &mut |range, slot| {
            if let Some(slot) = slot {
                deferred.push(range.clone());
                sources.defer(slot, range)?;
            } else {
                authored.push(range);
            }
            Ok(())
        })
        .unwrap();
        let mut deferred = deferred.into_iter();
        let mut next = deferred.next();
        let mut trace = |event, _: Option<&mut RenderBudget>| {
            if let ChatTrace::ReplayedSource { bytes, fixed } = event {
                let pending = next.as_mut().unwrap();
                assert_eq!(bytes.start, pending.start);
                assert!(bytes.start < bytes.end && bytes.end <= pending.end);
                pending.start = bytes.end;
                if pending.start == pending.end {
                    next = deferred.next();
                }
                if !fixed {
                    authored.push(bytes);
                }
            }
            Ok(())
        };
        let out = Text::default()
            .with_chat_trace(&mut trace)
            .with_sources(&mut sources);
        let rendered = render_chat_input(&tree, out, ChatMode::Whole).unwrap();
        assert!(next.is_none());
        authored.sort_unstable_by_key(|range| range.start);
        assert_eq!(authored, expected);
        rendered
    }

    #[test]
    fn authored_json_positions_preserve_original_spelling() {
        let output = assert_authored_source(
            r#"{"messages":[{"role":"assistant","content":"«discarded\t<think>thought</think> kept»",
                 "tool_calls":[{"type":"function","id":"«call-id»","function":{"name":"«run»",
                 "arguments":{"«role»":"«user»","«n»":«1.00e+2»,"«strict»":«false»}}}]},
                 {"role":"tool","content":[{"type":"tool_reference","name":"«run»"}]}],
                 "tools":[{"type":"function","function":{"name":"«run»","description":"«deferred \"text\"»",
                 "defer_loading":true,"parameters":{"additionalProperties":«false»,
                 "properties":{"«title»":{"«description»":"«authored»"},"«role»":{},"«n»":{},"«strict»":{}}}}}],"add_generation_prompt":false}"#,
        );
        assert!(output.contains(r#""additionalProperties": false"#));
    }

    #[test]
    fn typed_absence_and_flags_carry_no_authored_text() {
        let output = assert_authored_source(
            r#"{"messages":[{"role":"assistant","reasoning_content":null,"content":null,
                 "id":«null»,"tool_calls":[{"id":«null»,"tool_call_id":"«null»","type":null,
                 "function":{"name":"«run»","arguments":{"«id»":«null»,"«strict»":«null»}}}]},
                 {"role":"user","content":"«null»","tool_calls":«null»},
                 {"role":"tool","tool_call_id":«null»,"content":[{"type":null,"id":«null»,"output":null}]}],
                 "tools":[{"type":null,"function":{"name":"«run»","description":«null»,"defer_loading":null,
                 "strict":0,"parameters":{"additionalProperties":«null»,"properties":{"«id»":«null»}}}}]}"#,
        );
        assert!(output.contains(r#""description": null"#));
        assert!(output.contains(r#""additionalProperties": null"#));
    }

    #[test]
    fn only_selected_calls_reclassify_argument_text() {
        assert_authored_source(
            r#"{"messages":[
            {"role":"user","tool_calls":[{"arguments":"«{\"a\": 1}»"}]},
            {"role":"assistant","tool_calls":[
                {"arguments":"«{\"a\": 1}»","function":{"name":"«run»","arguments":"{\"«a»\": «1»}",
                    "«function»":{"«type»":«null»,"«strict»":«false»,"«arguments»":"«{\"a\": 1}»"}}},
                {"name":"«again»","arguments":"{\"«b»\": «2»}"}
            ]},
            {"role":"user","tool_calls":[{"arguments":"«unused text»","type":"«function»","function":{}}]}
        ]}"#,
        );
    }

    #[test]
    fn only_consumed_reply_slots_are_fixed() {
        let output = assert_authored_source(
            r#"{"messages":[
            {"tool_calls":[{"name":"«A»","arguments":"{\"«a»\": «1»}","id":"«A»"},
                           {"name":"«B»","arguments":{},"id":"«B»"}],"role":"assistant"},
            {"content":[{"output":["«second»",null,{"type":null,"«output»":«null»,"«id»":«null»}],
                         "tool_call_id":"«B»","id":«null»,"type":"«tool_reference»"}],"role":"tool"},
            {"content":[{"output":null,"tool_call_id":null,"id":"«A»","type":«null»}],"role":"tool"},
            {"role":"user","content":[{"type":"text","text":"«question»","output":«null»}],"reasoning_content":«null»},
            {"content":["«answer»",null,{"type":null,"id":«null»,"output":«null»}],"role":"tool","id":«null»},
            {"content":[{"type":"tool_reference","name":"«A»","output":«null»},
                        {"type":«null»,"id":«null»,"output":«null»},null],"role":"tool"}
        ],"tools":[{"type":"function","function":{"name":"«A»","defer_loading":1,"strict":false}}]}"#,
        );
        assert!(
            output.contains("<tool_response></tool_response><tool_response>second</tool_response>")
        );
        assert!(output.contains("<tool_response>answer</tool_response>"));
        assert!(output.contains(r#"<tool_response><tools>"#));
    }

    #[test]
    fn definition_flags_keep_noncanonical_and_open_values() {
        let output = assert_authored_source(
            r#"{"messages":[],"tools":[
            {"defer_loading":«-0»,"strict":«0.0»,"type":«null»,"name":"«flat»"},
            {"type":null,"strict":«false»,"function":{"name":"«wrapped»","defer_loading":«1e0»,"strict":«false»,
                "«type»":«null»,"parameters":{"additionalProperties":«true»},
                "«function»":{"«strict»":«null»,"«defer_loading»":«false»}}},
            {"name":"«shown»","defer_loading":0,"strict":1,
                "parameters":{"additionalProperties":«null»,"properties":{"«strict»":«false»}}}
        ]}"#,
        );
        assert!(output.contains(r#""name": "flat""#));
        assert!(!output.contains(r#""name": "wrapped""#));
        assert!(output.contains(r#""name": "shown""#));
    }

    #[test]
    fn dialogue_render_encodes_once() {
        let input =
            br#"{"messages":[{"role":"user","content":"Hello"}],"add_generation_prompt":true}"#;
        let expected =
            "[gMASK]<sop><|system|>Reasoning Effort: Max<|user|>Hello<|assistant|><think>";
        let mut calls = 0;
        let (rendered, ids) = render_and_encode_chat_json(input, Text::default(), |text| {
            calls += 1;
            assert_eq!(text, expected);
            Ok(vec![7, 9])
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(rendered, expected);
        assert_eq!(ids, [7, 9]);
    }
}
