# nacre-text

Nacre's text tokenizer (tokenizer 0), chat rendering and tool-call framing for
both model profiles. The crate implements “Tokenizer, chat and tool calls” in
`spec/01-model.md` and the framing rules in `spec/05-exam.md` and
`spec/13-interfaces.md`.

## Pinned upstream artifacts

Use the unmodified GLM-5.3-Flash files from Z.AI revision
`eb9eb208eb0d988989d07a6a12d0fdeb5f52574a`, pinned in chapter 01, “Tokenizer,
chat and tool calls”. The default input directory is `.local/inputs/tokenizer/`
at the repository root (git-ignored); set `NACRE_TEXT_TOKENIZER_DIR` to use
another directory.

| File | Bytes | SHA-256 |
|---|---:|---|
| `tokenizer.json` | 20217442 | `19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d` |
| `tokenizer_config.json` | 761 | `98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc` |
| `chat_template.jinja` | 10950 | `0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5` |

`Tokenizer::load` checks all three raw files before use, then verifies the
loaded vocabulary and the encoder and decoder mappings for all 36 added IDs.
The 123-byte preimage produces the tokenizer 0 ID
`f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd`.
A missing or mismatched file is an error, including changes to line endings.
The upstream files remain local
and are omitted from git.

The upstream artifacts are MIT-licensed. Copyright (c) 2026 Z.AI Co., Ltd.
The complete upstream permission and warranty notice is included in
[TOKENIZER-LICENSE](TOKENIZER-LICENSE). Include that notice with any copies
or substantial portions of the artifacts. Nacre's Rust implementation is
licensed under Apache-2.0.

## Encoding and rendering

```rust
use nacre_text::{Tokenizer, parse_json};

fn main() -> nacre_text::Result<()> {
    let directory = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .expect("set NACRE_TEXT_TOKENIZER_DIR to the pinned tokenizer directory");
    let tokenizer = Tokenizer::load(std::path::PathBuf::from(directory))?;
    let ids = tokenizer.encode("Cafe\u{301} 👩🏽‍💻")?;
    assert_eq!(tokenizer.decode(&ids)?, "Cafe\u{301} 👩🏽‍💻");
    let messages = parse_json(br#"[{"role":"user","content":"Hello"}]"#)?;
    let rendered = tokenizer.render_chat(messages.as_array().unwrap(), &[], true)?;
    let prompt = tokenizer.encode_chat(messages.as_array().unwrap(), &[], true)?;
    assert_eq!(tokenizer.decode(&prompt)?, rendered);
    assert!(prompt.ends_with(&nacre_text::GENERATION_SUFFIX));
    Ok(())
}
```

- `encode` and `encode_bytes` encode complete UTF-8 input without normalization,
  padding, truncation or added special tokens. `decode` joins the pinned
  ByteLevel bytes over a complete span and requires strict UTF-8. All 154880
  model rows remain valid vocabulary IDs. The 24 reserved rows beginning at
  154856 have no decoded text and fail decoding and syntax checks.
- `Tokenizer::render_chat` and `Tokenizer::encode_chat` accept ordered message
  and tool arrays. All rendering and encoding methods require a loaded,
  verified `Tokenizer` and check the complete rendered bytes and token count.
  They implement the pinned tool definitions, `system`, `user`, `assistant`
  and `tool` roles, text blocks, reasoning, typed tool calls and grouped tool
  responses. The template's reasoning effort is Max and `clear_thinking`
  is false. Call arguments may arrive as a parsed object or §13 JSON text,
  which is parsed strictly before rendering. Generation prompts end with
  `<|assistant|><think>`.
- `render_chat_json` and `encode_chat_json` accept a JSON input envelope with
  `messages`, optional `tools`, and optional Boolean `add_generation_prompt`.
  Raw input uses its original byte length. The typed chat methods check the
  compact JSON size and depth of the enclosing messages and tools object.
  JSON-as-text arguments are parsed at their actual enclosing input depth.
  The local §13 Chat operation also has smaller message and field limits,
  which its interface caller must enforce before invoking these methods.
  Use `parse_json` for other raw JSON ingress to reject duplicate object keys
  at every level. The typed APIs use `nacre_text::JsonValue` (returned by
  `parse_json`). Its `JsonNumber` preserves exact integers of up to 4300
  digits and finite binary64 floats with Python's decimal spelling. Objects
  use sorted keys. Ordinary `serde_json` values can be serialized and passed
  to `parse_json`. Parse original JSON bytes directly when exact large
  integers or correctly rounded decimal input are required.
- Use `JsonNumber::as_str` to access the exact numeric spelling and
  `JsonNumber::is_integer` to distinguish integers from reals.
  `JsonValue::to_json` serializes compact JSON within the crate's limits
  and preserves exact numeric arguments for subsequent use.
- `render_tool_call` / `encode_tool_call` produce an isolated call frame.
  `render_tool_response` / `encode_tool_response` produce an isolated string
  response frame. These frames omit the surrounding chat prefix and the
  observation stop. Preserve the actual stop in the generation IDs and use
  one observation marker before response frames.

The crate exports the vocabulary and stop constants, all added token texts,
artifact pins and the tokenizer ID preimage. Use raw IDs for sampling, loss, stops,
receipts and replay.

## Parsing model output

`Tokenizer::parse_output` takes the raw output IDs, the prompt's thinking state
and the available `FunctionSpec` values. Each spec declares the function's name
and a map of argument names to `ArgumentSpec { kind, required }`. This resolves
the ambiguity between a raw string argument and a JSON primitive or container.
The parser returns a `ParsedOutput` with reasoning, visible content, typed calls
and the exact final stop when present. Callers retain the original IDs for
replay, validate the rest of the authenticated generation and any application
JSON Schema constraints, and decide whether to use the calls.
The arguments in each parsed call use the same exact `JsonValue` type as
chat rendering.

`Thinking::Open` corresponds to a normal generation prompt. `Thinking::Closed`
is used when the prompt already ended in a closed thinking span. The parser
matches delimiters by ID, checks the complete UTF-8 of each delimited span,
and rejects unknown functions or argument keys, duplicates, incorrect types,
missing required keys and malformed framing. Only outside thinking can a call
be parsed. Visible content precedes a contiguous sequence of call frames.

The narrower 05 guard grammar is available via `parse_simulated_call`,
`parse_guard_object` and `parse_guard_object_output`. It checks ASCII names,
restricted strings, canonical i32 integers, and exact Boolean syntax. A simulated
call is a single frame followed by observation stop 154829. A generated guard
object ends in 154820 or 154827. `Tokenizer::guard_prompt` adds the closing
thinking ID to a normal prompt for a guard fixture with full byte and token
checks. `append_guard_reply` checks the call and
scripted reply framing, then appends the original generation including its one
observation stop, the response frame, and the closed-thinking assistant suffix.
The harness handles allowance accounting and chooses the matching simulated edge.

## Test and independent parity fixture

```sh
CARGO_NET_OFFLINE=true cargo test -p nacre-text
```

Artifact-dependent tests skip when the default artifact directory is absent.
A supplied bundle must have all three exact files, including when a directory
is explicitly selected with `NACRE_TEXT_TOKENIZER_DIR`. Pin preimage and JSON
grammar tests run independently of the files. The golden cases in
`reference/golden.json` are disposable conformance fixtures outside the exam
pools. Run `cargo test --workspace` offline to exercise the guard for
serde_json's default numeric equality, serialization and object ordering
under Cargo's unified workspace features.

Run the following from the repository root with a Python virtual environment
that has Transformers, Tokenizers and Jinja2 installed. The script renders the
same fixtures through Transformers' `apply_chat_template` and encodes the
resulting strings with the pinned tokenizer. It verifies the three raw file
pins and records the actual rendered strings, token IDs and reference library
versions in the oracle file that the ignored Rust test compares.

```sh
python crates/nacre-text/reference/oracle.py --tokenizer-dir "$NACRE_TEXT_TOKENIZER_DIR" --output tokenizer-oracle.json
NACRE_TEXT_ORACLE="$PWD/tokenizer-oracle.json" CARGO_NET_OFFLINE=true cargo test -p nacre-text compare_transformers_oracle -- --ignored --nocapture
```

The script takes `--tokenizer-dir` and `--output` overrides. Set
`NACRE_TEXT_ORACLE` to use an alternate reference output file in the ignored
Rust test. Set `NACRE_TEXT_TOKENIZER_DIR` for artifact-dependent tests that use
an alternate copy of the exact pinned files.
