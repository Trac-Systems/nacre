//! One fixed checkpoint: an F32 model-folder export (spec 02, 12 §5) whose
//! index names the expected Release. Every shard and chunk is verified on
//! import into a scratch store before the integer scorer is built.

use std::path::Path;

use nacre_export::{Codec, ExportOptions, ObjectLimit};
use nacre_model::{Config, Profile, Weights};
use nacre_scorer::Scorer;
use nacre_store::{Point, Release, Store};
use serde_json::{Value, json};

use crate::{
    Result,
    output::{hex, unhex},
};

pub(crate) struct Checkpoint {
    pub(crate) scorer: Scorer,
    release: Release,
    profile: Profile,
    export_bytes: u128,
}

impl Checkpoint {
    /// The checkpoint fields every output header binds.
    pub(crate) fn identity(&self) -> Value {
        json!({
            "release": hex(&self.release.encode()),
            "model": hex(&self.release.point.model),
            "height": self.release.point.height,
            "profile": profile_name(self.profile),
            "export_bytes": self.export_bytes.to_string(),
        })
    }
}

fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Nacre => "nacre",
        Profile::NacreTiny => "nacre-tiny",
    }
}

/// Load the export only if its index names exactly the expected Release.
/// The export's total size must fit the memory limit before anything is
/// imported; the measured peak is checked again by the caller.
pub(crate) fn load(
    folder: &Path,
    release: &str,
    store: &Path,
    memory: usize,
) -> Result<Checkpoint> {
    let expected = Release::decode(&unhex(release)?)?;
    let index = nacre_export::read_index(folder)?;
    if index.release != expected {
        return Err(format!(
            "{} holds release {}, not the expected one",
            folder.display(),
            hex(&index.release.encode())
        )
        .into());
    }
    if index.codec != Codec::F32 {
        return Err("only lossless F32 exports are accepted".into());
    }
    let export_bytes: u128 = index
        .files
        .as_slice()
        .iter()
        .map(|file| u128::from(file.length))
        .sum();
    if export_bytes > memory as u128 {
        return Err(format!(
            "the export holds {export_bytes} bytes, more than the memory limit of {memory}"
        )
        .into());
    }
    let store = Store::open(store)?;
    let pin = match store.pin(&expected, |_| Ok(())) {
        Ok(pin) => pin,
        Err(_) => {
            nacre_export::import_f32(folder, &store, &expected, ObjectLimit::INITIAL, |_| Ok(()))?;
            store.pin(&expected, |_| Ok(()))?
        }
    };
    let profile = pin.manifest().config().profile;
    Ok(Checkpoint {
        scorer: Scorer::from_pinned(&pin)?,
        release: expected,
        profile,
        export_bytes,
    })
}

/// Test-only exports for plumbing checks and rate probes. `zero` is the genesis model:
/// greedy output is ID 0 forever. `stop` writes one embedding channel, the
/// matching final gain and one head entry so that greedy output is the
/// observation stop at once. `dense` fills every cell for rate probes.
/// None is a trained or audited checkpoint.
pub(crate) fn fixture(tokenizer: &Path, out: &Path, model: &str, profile: &str) -> Result<Value> {
    let config = match profile {
        "nacre-tiny" => Config::nacre_tiny(),
        // The founding architecture at its genesis values, for rate probes.
        "nacre" => Config::nacre(),
        other => return Err(format!("unknown profile {other}; use nacre-tiny or nacre").into()),
    };
    let zero = Weights::zero(config.clone())?;
    let weights = match model {
        "zero" => zero,
        "stop" => {
            let h = config.h;
            let mut tensors = zero.tensors().to_vec();
            for (spec, values) in zero.table().iter().zip(&mut tensors) {
                match spec.name.as_str() {
                    "embed_tokens.weight" => values.iter_mut().step_by(h).for_each(|x| *x = 1.0),
                    "norm.weight" => values[0] = 1.0,
                    "lm_head.weight" => values[nacre_text::OBSERVATION as usize * h] = 1.0,
                    _ => {}
                }
            }
            Weights::from_tensors(config, tensors)?
        }
        "dense" => {
            // Small exactly representable values from an integer xorshift in
            // every cell, norm gains near one: no zero block can be skipped,
            // so rate probes see the cost of a trained checkpoint.
            let mut state = 0xc13f_4c89u32;
            let mut tensors = zero.tensors().to_vec();
            for (spec, values) in zero.table().iter().zip(&mut tensors) {
                let (base, divisor) = if spec.name.ends_with("norm.weight") {
                    (1.0, 2048.0)
                } else if spec.name.ends_with("_scale") {
                    (0.5, 2048.0)
                } else {
                    (0.0, 512.0)
                };
                for value in values.iter_mut() {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    *value = base + ((state % 257) as i32 - 128) as f32 / divisor;
                }
            }
            Weights::from_tensors(config, tensors)?
        }
        other => {
            return Err(format!("unknown fixture model {other}; use zero, stop or dense").into());
        }
    };
    if out.exists() {
        return Err(format!(
            "{} exists; fixtures are written to a new directory",
            out.display()
        )
        .into());
    }
    std::fs::create_dir_all(out)?;
    std::fs::write(
        out.join("TEST-ONLY"),
        "Disposable tiny-profile fixture for plumbing checks. Never audit evidence.\n",
    )?;
    let store = Store::open(out.join("source-store"))?;
    let manifest = store.ingest(&weights)?;
    let model_hash = manifest.model_hash();
    let height = u64::from(model == "stop");
    let release = Release::new(
        3_232_846,
        0,
        model_hash,
        Point {
            height,
            model: model_hash,
        },
    )?;
    store.publish(&release, &manifest, |_| Ok(()))?;
    let version = store.pin(&release, |_| Ok(()))?;
    let folder = out.join("checkpoint");
    nacre_export::export(&folder, &version, tokenizer, ExportOptions::new(Codec::F32))?;
    Ok(json!({
        "test_only": true,
        "fixture": model,
        "profile": profile,
        "checkpoint": folder.display().to_string(),
        "release": hex(&release.encode()),
        "model": hex(&model_hash),
    }))
}
