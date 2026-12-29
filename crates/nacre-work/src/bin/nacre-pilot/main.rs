//! Offline verification fixture. No external models, data or submissions.
#![forbid(unsafe_code)]

mod builders;
mod fixture;
mod gate;
mod score;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use nacre_codec::{Hash, HashContext, h};
use nacre_edit::Limits;
use nacre_scorer::F;

use builders::{Build, Builder};
use gate::{Comparison, Gate, GateMeasurement};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "nacre-pilot [--profile nacre-tiny] [--seed 7] [--build-tokens 262144] [--exam-tokens 16384] [--rounds 5]
Sizes count targets, excluding initial context, up to 1048576 per stream.
Exam size must be a multiple of 128 (at least 256).
JSONL goes to stdout and the summary to stderr. Exact kept loss in nats per target
is loss_q32_sum / loss_denominator. gain_q32 and se_q32 are paired Q32.32 ticks.
accepted_gain_q32 is zero for rejected attempts.";

struct Options {
    seed: u64,
    build: usize,
    exam: usize,
    rounds: u32,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut options = Self {
            seed: 7,
            build: 262144,
            exam: 16384,
            rounds: 5,
        };
        while let Some(flag) = args.next() {
            let value = args.next().ok_or(USAGE)?;
            match flag.as_str() {
                "--profile" if value == "nacre-tiny" => {}
                "--profile" => return Err("only nacre-tiny is supported".into()),
                "--seed" => options.seed = value.parse()?,
                "--rounds" => options.rounds = value.parse()?,
                "--build-tokens" => options.build = value.parse()?,
                "--exam-tokens" => options.exam = value.parse()?,
                _ => return Err(USAGE.into()),
            }
        }
        if options.rounds == 0 {
            return Err("expected at least one round".into());
        }
        Ok(options)
    }
}

fn hex(hash: Hash) -> String {
    let mut s = String::with_capacity(64);
    for byte in hash {
        write!(s, "{byte:02x}").unwrap();
    }
    s
}

fn nats(sum: u64, targets: usize) -> f64 {
    sum as f64 / (targets as f64 * F as f64)
}

fn ms(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1000.0
}

// Keep timing outside the deterministic transcript.
#[derive(Debug, PartialEq, Eq)]
struct Round {
    builder: Builder,
    parent: Hash,
    parent_sum: u64,
    edit: Hash,
    edit_bytes: usize,
    comparison: Option<Comparison>,
    model: Hash,
    sum: u64,
}

impl Round {
    fn run(build: &Build, gate: &mut Gate, builder: Builder) -> Result<(Self, GateMeasurement)> {
        let parent = gate.parent().manifest().model_hash();
        let parent_sum = gate.sum();
        let bytes = build
            .edit(builder, gate.parent())?
            .encode(&Limits::default())?;
        let (comparison, measurement) = gate.consider(&bytes)?;
        Ok((
            Self {
                builder,
                parent,
                parent_sum,
                edit: h(HashContext::EditPayload, &bytes),
                edit_bytes: bytes.len(),
                comparison,
                model: gate.parent().manifest().model_hash(),
                sum: gate.sum(),
            },
            measurement,
        ))
    }

    fn emit(
        &self,
        round: u32,
        targets: usize,
        measured: GateMeasurement,
        wall: Duration,
    ) -> String {
        let builder = self.builder.name();
        let accepted_gain = self
            .comparison
            .as_ref()
            .filter(|c| c.accepted)
            .map_or(0, |c| c.paired.gain);
        let accepted = accepted_gain > 0;
        let loss = nats(self.sum, targets);
        let details = match &self.comparison {
            Some(c) => format!(
                r#""candidate_hash":"{}","candidate_loss_q32_sum":{},"gain_q32":{},"se_q32":{}"#,
                hex(c.candidate), c.candidate_sum, c.paired.gain, c.paired.se
            ),
            None => r#""candidate_hash":null,"candidate_loss_q32_sum":null,"gain_q32":null,"se_q32":null"#.into(),
        };
        let status = match &self.comparison {
            None => "invalid",
            Some(_) if accepted => "accepted",
            Some(_) => "rejected",
        };
        println!(
            concat!(
                r#"{{"round":{},"builder":"{}","accepted":{},"status":"{}","#,
                r#""parent_hash":"{}","parent_loss_q32_sum":{},"model_hash":"{}","#,
                r#""targets":{},"loss_q32_sum":{},"loss_denominator":{},"loss_nats":{:.12},"#,
                r#"{},"accepted_gain_q32":{},"#,
                r#""edit_hash":"{}","edit_bytes":{},"input_validation_ms":{:.3},"registration_preflight_ms":{:.3},"edit_validation_ms":{:.3},"#,
                r#""initialization_ms":{:.3},"ordinary_writes_ms":{:.3},"footprint_verification_ms":{:.3},"overlay_bytes":{},"#,
                r#""field_input_ms":{:.3},"quantization_ms":{:.3},"field_input_bytes":{},"packed_bytes":{},"resident_weight_bytes":{},"#,
                r#""scorer_ms":{:.3},"wall_ms":{:.3}}}"#
            ),
            round,
            builder,
            accepted,
            status,
            hex(self.parent),
            self.parent_sum,
            hex(self.model),
            targets,
            self.sum,
            targets as u64 * F,
            loss,
            details,
            accepted_gain,
            hex(self.edit),
            self.edit_bytes,
            ms(measured.input_validation),
            ms(measured.registration_preflight),
            ms(measured.application.validation),
            ms(measured.application.initialization),
            ms(measured.application.ordinary_writes),
            ms(measured.application.footprint_verification),
            measured.overlay_bytes,
            ms(measured.quantization.field_input),
            ms(measured.quantization.quantization),
            measured.quantization.raw_field_bytes,
            measured.quantization.packed_bytes,
            measured.quantization.resident_weight_bytes,
            ms(measured.scoring),
            ms(wall)
        );
        format!(
            "{round:5} {builder:9} {status:8} {loss:13.9} {:10.3} {:10.3}",
            ms(measured.scoring),
            ms(wall)
        )
    }
}

fn main() -> Result<()> {
    #[cfg(windows)]
    if let Err(error) = nacre_host::windows::security::own_new_objects() {
        eprintln!("nacre-pilot: could not set the process default owner: {error}");
        std::process::exit(1);
    }
    if std::env::args().skip(1).any(|s| s == "--help" || s == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let opts = Options::parse(std::env::args().skip(1))?;
    let (ids, panel) = fixture::generate(opts.seed, opts.build, opts.exam)?;
    let build = Build::new(&ids)?;
    let (mut gate, baseline) = Gate::new(panel)?;
    let zero = nats(gate.sum(), opts.exam);
    let mut table = std::collections::VecDeque::new();
    for round in 1..=opts.rounds {
        let start = Instant::now();
        let builder = match round {
            1 => Builder::Unigram,
            2 => Builder::Bigram,
            _ => Builder::Optimizer,
        };
        let (result, measured) = Round::run(&build, &mut gate, builder)?;
        table.push_back(result.emit(round, opts.exam, measured, start.elapsed()));
        if table.len() > 12 {
            table.pop_front();
        }
    }
    let (unigram, rate) = fixture::entropies();
    eprintln!(
        "nacre-tiny seed={}  build={}  exam={}  H(Y)={unigram:.9}  H(Y|X)={rate:.9}",
        opts.seed, opts.build, opts.exam
    );
    eprintln!(
        "Bigram rank <= {}  pooled logit RMSE={:.6}",
        fixture::KEYS,
        build.bigram_rmse()
    );
    eprintln!("round builder   status      nats/token  scorer ms    wall ms");
    eprintln!("    0 genesis   baseline {zero:13.9} {:10.3}", ms(baseline));
    if opts.rounds > 12 {
        eprintln!("  ...");
    }
    for line in table {
        eprintln!("{line}");
    }
    Ok(())
}
