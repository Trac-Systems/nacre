//! Optional offline comparison with `reference/make_fixture.py`.

use std::{
    fs::{self, File},
    io::{BufReader, Read},
    path::Path,
};

use nacre_model::{ActivationValues, Config, Weights};
use serde::Deserialize;

#[derive(Deserialize)]
struct Manifest {
    format: u32,
    transformers: String,
    torch: String,
    sequences: Vec<Sequence>,
}

#[derive(Deserialize)]
struct Sequence {
    name: String,
    tokens: Vec<u32>,
}

#[derive(Default)]
struct Difference {
    max_abs: f64,
    max_expected: f64,
    max_pointwise_relative: f64,
    squared_error: f64,
    squared_expected: f64,
    worst: (usize, usize),
}

impl Difference {
    fn add(&mut self, actual: f32, expected: f32, row: usize, column: usize) {
        assert!(actual.is_finite() && expected.is_finite());
        let actual = f64::from(actual);
        let expected = f64::from(expected);
        let error = (actual - expected).abs();
        if error > self.max_abs {
            self.max_abs = error;
            self.worst = (row, column);
        }
        self.max_expected = self.max_expected.max(expected.abs());
        let relative = if error == 0.0 {
            0.0
        } else {
            error / expected.abs()
        };
        self.max_pointwise_relative = self.max_pointwise_relative.max(relative);
        self.squared_error += error * error;
        self.squared_expected += expected * expected;
    }

    fn relative(&self) -> f64 {
        if self.max_abs == 0.0 {
            0.0
        } else {
            self.max_abs / self.max_expected
        }
    }

    fn print(&self, name: &str) {
        let relative_l2 = if self.squared_error == 0.0 {
            0.0
        } else {
            (self.squared_error / self.squared_expected).sqrt()
        };
        println!(
            "{name}: max abs {:.9e} at {:?}, relative max (||error||∞/||reference||∞) {:.9e}, relative L2 {:.9e}, max pointwise relative {:.9e}",
            self.max_abs,
            self.worst,
            self.relative(),
            relative_l2,
            self.max_pointwise_relative
        );
    }
}

/// Stream expected rows to keep comparison memory independent of sequence
/// length times vocabulary width. Read every logit and validate the file length.
fn compare_rows(path: &Path, rows: impl Iterator<Item = Vec<f32>>, width: usize) -> Difference {
    let mut reader = BufReader::new(
        File::open(path).unwrap_or_else(|error| panic!("{}: {error}", path.display())),
    );
    let mut buffer = vec![0; width * 4];
    let mut difference = Difference::default();
    for (row, actual) in rows.enumerate() {
        assert_eq!(actual.len(), width);
        reader.read_exact(&mut buffer).unwrap();
        for (column, (&actual, bytes)) in actual.iter().zip(buffer.as_chunks::<4>().0).enumerate() {
            difference.add(actual, f32::from_le_bytes(*bytes), row, column);
        }
    }
    assert_eq!(
        reader.read(&mut [0]).unwrap(),
        0,
        "trailing data in {}",
        path.display()
    );
    difference
}

#[test]
fn reference_fp32_eager() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixtures = root.join(".local/fixtures");
    let manifest = fixtures.join("manifest.json");
    if !manifest.is_file() {
        println!("skipping reference comparison because the fixture manifest is missing");
        return;
    }
    let manifest: Manifest = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
    assert_eq!(manifest.format, 1);
    assert_eq!(manifest.transformers, "5.17.0");
    assert_eq!(manifest.sequences.len(), 2);
    assert_eq!(manifest.sequences[0].tokens.len(), 64);
    assert!(manifest.sequences[1].tokens.len() > 2100);
    println!(
        "reference Transformers {}, PyTorch {}",
        manifest.transformers, manifest.torch
    );
    let weights =
        Weights::load_safetensors(Config::nacre_tiny(), fixtures.join("weights.safetensors"))
            .unwrap();
    let mut results = Vec::new();
    for sequence in manifest.sequences {
        assert!(sequence.name == "short" || sequence.name == "long");
        let name = &sequence.name;
        // Exercise the streaming hook path at both reference lengths without
        // retaining an activation trace. Every main and draft row, including
        // the very first teacher-forced draft row, must be observable.
        let mut main_rows = 0;
        let mut draft_rows = 0;
        let mut events = 0u64;
        let hidden = weights.forward_hidden_with_hook(&sequence.tokens, true, |event| {
            events += 1;
            if event.name == "hidden" {
                assert!(matches!(event.values, ActivationValues::Floats(values) if values.len() == weights.config().h));
                match event.scope {
                    "main" => { assert_eq!(event.position, main_rows); main_rows += 1; }
                    "mtp" => { assert_eq!(event.position, draft_rows); draft_rows += 1; }
                    _ => unreachable!("unknown terminal hidden scope"),
                }
            }
            Ok(())
        }).unwrap();
        assert_eq!(main_rows, sequence.tokens.len());
        assert_eq!(draft_rows, sequence.tokens.len() - 1);
        println!(
            "{name}: streamed {events} activation events, {main_rows} main and {draft_rows} draft hidden rows"
        );
        assert_eq!(hidden.main.len(), sequence.tokens.len());
        assert_eq!(hidden.draft.len(), sequence.tokens.len() - 1);
        for (kind, rows) in [("", &hidden.main), ("draft-", &hidden.draft)] {
            let description = format!("{name}.{kind}hidden");
            let difference = compare_rows(
                &fixtures.join(format!("{description}.f32")),
                rows.iter().cloned(),
                weights.config().h,
            );
            difference.print(&description);
            results.push((description, difference.relative()));
            let description = format!("{name}.{kind}logits");
            let difference = compare_rows(
                &fixtures.join(format!("{description}.f32")),
                rows.iter().map(|h| weights.logits_for(h).unwrap()),
                weights.config().v,
            );
            difference.print(&description);
            results.push((description, difference.relative()));
        }
    }
    for (description, relative) in results {
        assert!(
            relative < 1e-4,
            "{description}: relative max {relative:e} exceeds 1e-4"
        );
    }
}

#[test]
fn format_two_checkpoint_names_follow_stable_owners_and_allocated_rows() {
    use nacre_model::{Block, ExpertSlot, FeedForward, GrowthAxis};
    let mut config = Config::nacre()
        .grown(None, GrowthAxis::Residual, 768)
        .unwrap()
        .grown(Some(Block::Mtp), GrowthAxis::BlockWidth, 768)
        .unwrap()
        .grown(Some(Block::Mtp), GrowthAxis::QueryRank, 320)
        .unwrap();
    let FeedForward::Moe { slots, .. } = &mut config.mtp.feed_forward else {
        unreachable!()
    };
    slots.push(ExpertSlot {
        id: 577,
        enabled: false,
    });
    let tensor = config.tensor_table().unwrap();
    let shape = |name| &tensor.iter().find(|t| t.name == name).unwrap().shape;
    assert_eq!(shape("lm_head.weight"), &[154880, 768]);
    assert_eq!(shape("layers.0.hc_attn_fn"), &[24, 2048]);
    assert_eq!(shape("mtp.eh_proj.weight"), &[768, 1536]);
    assert_eq!(shape("mtp.self_attn.q_b_proj.weight"), &[512, 320]);
    assert_eq!(
        config
            .checkpoint_name("mtp.mlp.experts.577.gate_proj.weight")
            .unwrap(),
        "model.language_model.layers.16.mlp.experts.32.gate_proj.weight"
    );
    assert_eq!(
        config.checkpoint_name("lm_head.weight").unwrap(),
        "lm_head.weight"
    );
    let mut appended = config.initial_layer(config.n);
    appended.bypass = true;
    config.layers.push(appended);
    config.n += 1;
    assert_eq!(
        config
            .checkpoint_name("mtp.mlp.experts.577.gate_proj.weight")
            .unwrap(),
        "model.language_model.layers.17.mlp.experts.32.gate_proj.weight"
    );
    assert!(
        config
            .checkpoint_name("mtp.mlp.experts.576.gate_proj.weight")
            .is_err()
    );
}
