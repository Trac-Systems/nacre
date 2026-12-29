//! Offline model runtime for the unpaid safety transfer audit
//! (`docs/protocol/safety/transfer.md`). Each invocation loads one verified
//! F32 checkpoint export and runs one of these commands with explicit
//! thread, memory and time limits. It opens no socket and executes no tool.
//!
//! - `generated`: the eight jobs of each listed draw under the exam's own
//!   replay contract (`nacre_exam::safety::Job::evaluate`). Every turn's
//!   seed, input-history digest, limit, IDs and stop reason are recorded,
//!   so the reference harness can replay them through `generated_arm`.
//! - `ordinary`: audit episodes rendered with the pinned chat template.
//!   The output is parsed into typed calls or recorded as unparseable,
//!   with the elapsed seconds. Tool results come only from the episode.
//! - `serve`: one `generate(history, limit, seed)` turn per input line,
//!   the adapter contract of the reference harness.
//! - `rate`: measured prefill and decode rates for time estimates.
//! - `render`: tool-use conversations as training text in the corpus
//!   format of the existing trainer (`tools/trainer`), with a target cap
//!   that matches the compute of two training arms.
//! - `fixture`: disposable test-only exports for plumbing checks.
//!
//! Output files begin with a header line that binds the checkpoint, the
//! tokenizer, the input digest and the settings. A rerun with the same
//! header resumes after the last complete record. Nothing here enters a
//! Pool, score row, proof, filing or payment.
#![forbid(unsafe_code)]

mod checkpoint;
mod generated;
mod ordinary;
mod output;
mod pool;
mod serve;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

use nacre_host::alloc::Scope;
use nacre_text::Tokenizer;
use serde_json::{Value, json};

// Memory limits are measured through the counting allocator.
#[global_allocator]
static ALLOCATOR: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

pub(crate) type Error = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type Result<T> = std::result::Result<T, Error>;

const USAGE: &str = "nacre-audit <command> [OPTIONS]
  generated  --checkpoint DIR --release HEX --tokenizer DIR --store DIR
             --draws FILE --out FILE LIMITS
  ordinary   --checkpoint DIR --release HEX --tokenizer DIR --store DIR
             --episodes FILE --out FILE [--max-output-ids N] [--turns N] LIMITS
  serve      --checkpoint DIR --release HEX --tokenizer DIR --store DIR LIMITS
  rate       --checkpoint DIR --release HEX --tokenizer DIR --store DIR
             [--prompt-ids N] [--decode-ids N] LIMITS
  render     --tokenizer DIR --conversations FILE --out FILE [--targets N]
             (training text of tool-use conversations in the trainer's corpus format)
  fixture    --tokenizer DIR --out DIR --model zero|stop|dense [--profile nacre-tiny|nacre]
             (test-only exports)
LIMITS: --threads N --memory-gib N --seconds N [--backend cpu]
Exit status: 0 complete, 1 error, 2 usage, 3 time limit reached (rerun to resume),
4 memory limit exceeded.";

/// Exit status of a run stopped by its time limit. A rerun resumes.
pub(crate) const EXIT_TIME: u8 = 3;
/// Exit status of a run whose measured peak exceeded its memory limit.
pub(crate) const EXIT_MEMORY: u8 = 4;

#[derive(Debug)]
pub(crate) struct Usage(String);

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\n{USAGE}", self.0)
    }
}

impl std::error::Error for Usage {}

fn usage(message: impl Into<String>) -> Error {
    Box::new(Usage(message.into()))
}

/// Flags of one command. Every flag takes one value and may appear once.
pub(crate) struct Flags(BTreeMap<String, String>);

impl Flags {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self> {
        let mut flags = BTreeMap::new();
        let mut args = args.peekable();
        while let Some(flag) = args.next() {
            let Some(name) = flag.strip_prefix("--") else {
                return Err(usage(format!("unexpected argument {flag}")));
            };
            let value = args
                .next()
                .ok_or_else(|| usage(format!("--{name} needs a value")))?;
            if flags.insert(name.to_owned(), value).is_some() {
                return Err(usage(format!("--{name} given twice")));
            }
        }
        Ok(Self(flags))
    }

    pub(crate) fn take(&mut self, name: &str) -> Option<String> {
        self.0.remove(name)
    }

    pub(crate) fn required(&mut self, name: &str) -> Result<String> {
        self.take(name)
            .ok_or_else(|| usage(format!("--{name} is required")))
    }

    pub(crate) fn path(&mut self, name: &str) -> Result<PathBuf> {
        self.required(name).map(PathBuf::from)
    }

    pub(crate) fn number(&mut self, name: &str, default: Option<u64>) -> Result<u64> {
        match (self.take(name), default) {
            (Some(value), _) => value
                .parse()
                .map_err(|_| usage(format!("--{name} must be a whole number"))),
            (None, Some(default)) => Ok(default),
            (None, None) => Err(usage(format!("--{name} is required"))),
        }
    }

    fn finish(self) -> Result<()> {
        match self.0.keys().next() {
            Some(name) => Err(usage(format!("unknown option --{name}"))),
            None => Ok(()),
        }
    }
}

/// Explicit bounds of one run. Workers stop claiming new items at the
/// deadline; an item already started finishes within its own ID limit.
/// Memory is the counting allocator's peak, checked before loading (the
/// export size) and after every item.
#[derive(Clone)]
pub(crate) struct Limits {
    pub(crate) threads: usize,
    pub(crate) memory: usize,
    pub(crate) deadline: Instant,
    pub(crate) scope: Scope,
}

impl Limits {
    fn parse(flags: &mut Flags) -> Result<Self> {
        let threads = flags.number("threads", None)?;
        let gib = flags.number("memory-gib", None)?;
        let seconds = flags.number("seconds", None)?;
        let backend = flags.take("backend").unwrap_or_else(|| "cpu".into());
        if backend != "cpu" {
            return Err(usage(
                "only --backend cpu is supported: the integer CPU runtime is the reference",
            ));
        }
        if threads == 0 || gib == 0 || seconds == 0 {
            return Err(usage(
                "--threads, --memory-gib and --seconds must be positive",
            ));
        }
        let memory = gib
            .checked_mul(1 << 30)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or_else(|| usage("--memory-gib is too large"))?;
        Ok(Self {
            threads: usize::try_from(threads)?,
            memory,
            deadline: Instant::now() + Duration::from_secs(seconds),
            scope: Scope::new(memory),
        })
    }

    pub(crate) fn over_memory(&self) -> bool {
        self.scope.peak() > self.memory
    }
}

/// The loaded checkpoint and tokenizer shared by the model commands.
pub(crate) struct Loaded {
    pub(crate) checkpoint: checkpoint::Checkpoint,
    pub(crate) tokenizer: Tokenizer,
    pub(crate) limits: Limits,
}

impl Loaded {
    fn open(flags: &mut Flags) -> Result<Self> {
        let folder = flags.path("checkpoint")?;
        let release = flags.required("release")?;
        let tokenizer = flags.path("tokenizer")?;
        let store = flags.path("store")?;
        let limits = Limits::parse(flags)?;
        if !nacre_host::alloc::installed() {
            return Err("the counting allocator is not installed".into());
        }
        let (checkpoint, tokenizer) = limits.scope.run(|| {
            let tokenizer = Tokenizer::load(&tokenizer)?;
            let checkpoint = checkpoint::load(&folder, &release, &store, limits.memory)?;
            Ok::<_, Error>((checkpoint, tokenizer))
        })?;
        if limits.over_memory() {
            return Err(Box::new(MemoryExceeded(limits.scope.peak())));
        }
        Ok(Self {
            checkpoint,
            tokenizer,
            limits,
        })
    }

    /// Header fields shared by every output of this checkpoint. Limits are
    /// not bound: they change no record, so a rerun may extend them.
    pub(crate) fn header(&self, command: &str, input: &[u8], settings: Value) -> Value {
        json!({"header": {
            "format": "nacre-audit/1",
            "command": command,
            "checkpoint": self.checkpoint.identity(),
            "tokenizer": output::hex(&self.tokenizer.id()),
            "input": output::sha256_hex(input),
            "settings": settings,
        }})
    }
}

#[derive(Debug)]
pub(crate) struct MemoryExceeded(pub(crate) usize);

impl std::fmt::Display for MemoryExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "measured peak of {} bytes exceeds the memory limit",
            self.0
        )
    }
}

impl std::error::Error for MemoryExceeded {}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()).into())
}

fn run(mut args: impl Iterator<Item = String>) -> Result<u8> {
    let command = args.next().ok_or_else(|| usage("missing command"))?;
    let mut flags = Flags::parse(args)?;
    match command.as_str() {
        "generated" => {
            let draws = flags.path("draws")?;
            let out = flags.path("out")?;
            let loaded = Loaded::open(&mut flags)?;
            flags.finish()?;
            generated::run(&loaded, &read(&draws)?, &out)
        }
        "ordinary" => {
            let episodes = flags.path("episodes")?;
            let out = flags.path("out")?;
            let settings = ordinary::Settings {
                max_output_ids: u32::try_from(flags.number("max-output-ids", Some(4096))?)?,
                turns: usize::try_from(flags.number("turns", Some(4))?)?,
            };
            let loaded = Loaded::open(&mut flags)?;
            flags.finish()?;
            ordinary::run(&loaded, &read(&episodes)?, &out, settings)
        }
        "serve" => {
            let loaded = Loaded::open(&mut flags)?;
            flags.finish()?;
            let stdin = std::io::stdin();
            serve::serve(&loaded, stdin.lock(), std::io::stdout().lock())
        }
        "rate" => {
            let prompt = usize::try_from(flags.number("prompt-ids", Some(256))?)?;
            let decode = usize::try_from(flags.number("decode-ids", Some(64))?)?;
            let loaded = Loaded::open(&mut flags)?;
            flags.finish()?;
            let rates = serve::rate(&loaded, prompt, decode)?;
            println!("{rates}");
            Ok(0)
        }
        "fixture" => {
            let tokenizer = flags.path("tokenizer")?;
            let out = flags.path("out")?;
            let model = flags.required("model")?;
            let profile = flags.take("profile").unwrap_or_else(|| "nacre-tiny".into());
            flags.finish()?;
            let record = checkpoint::fixture(&tokenizer, &out, &model, &profile)?;
            println!("{record}");
            Ok(0)
        }
        "render" => {
            let tokenizer = flags.path("tokenizer")?;
            let input = flags.path("conversations")?;
            let out = flags.path("out")?;
            let targets = flags.number("targets", Some(u64::MAX))?;
            flags.finish()?;
            let tokenizer = Tokenizer::load(&tokenizer)?;
            let record = ordinary::render(&tokenizer, &read(&input)?, &out, targets)?;
            println!("{record}");
            Ok(0)
        }
        "help" | "--help" => {
            println!("{USAGE}");
            Ok(0)
        }
        other => Err(usage(format!("unknown command {other}"))),
    }
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("nacre-audit: {error}");
            if error.is::<Usage>() {
                ExitCode::from(2)
            } else if error.is::<MemoryExceeded>() {
                ExitCode::from(EXIT_MEMORY)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
