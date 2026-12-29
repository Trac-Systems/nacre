use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use super::{Scratch, root};
use nacre_codec::{Decode, Encode, Hash, HashContext, Reader, h};
use nacre_edit::{
    AdmissionLocks, AdmittedDeclaration, Candidate, Declaration, DeliveryExponents, EditPayload,
    Error, Limits, Mode, Prefix, PrefixUsage, Result, TrialContext,
};
use nacre_model::{AttentionShape, Config, ExpertSlot, FeedForward};
use nacre_scorer::delivery::{DataDelivery, observe_data, score_numerator};
use nacre_scorer::vector::Vector;
use nacre_scorer::{QuantizedWeights, Scorer, ScorerDefinitions};
use nacre_store::{
    Layout, Manifest, Patch, PinnedVersion, Point, Release, ShapeMap, Store, zero_hash,
};
use serde_json::{Value, json};

const D21B_EDIT_SELECTOR: u16 = 5;

struct Fixtures {
    directory: PathBuf,
    index: Value,
}

impl Fixtures {
    fn new() -> Self {
        let directory = std::env::var_os("NACRE_FORMAT2_FIXTURES").map_or_else(
            || root().join("reference/py/tests/fixtures/format2"),
            PathBuf::from,
        );
        let index =
            serde_json::from_slice(&fs::read(directory.join("d21b.index.json")).unwrap()).unwrap();
        Self { directory, index }
    }

    fn read(&self, name: &str) -> Vec<u8> {
        let path = self.directory.join(format!("d21b.{name}.nbe"));
        fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn declaration(&self, name: &str, limits: &Limits) -> Declaration {
        let raw = self.read(&format!("{name}.declaration"));
        let declaration = Declaration::decode(&raw, limits).unwrap();
        assert_eq!(declaration.encode(limits).unwrap(), raw, "{name}");
        assert_eq!(
            declaration.id(limits).unwrap(),
            h(HashContext::EditDeclaration, &raw),
            "{name}"
        );
        declaration
    }

    fn opening(
        &self,
        name: &str,
        anchor: &PinnedVersion,
        prefix: &Prefix,
        limits: Limits,
    ) -> Result<Candidate> {
        let raw = self.read(&format!("{name}.payload"));
        let edit = EditPayload::decode(&raw, &limits).unwrap();
        assert_eq!(edit.encode(&limits).unwrap(), raw, "{name}");
        let id = edit.id(&limits).unwrap();
        assert_eq!(id, h(HashContext::EditPayload, &raw), "{name}");
        let declaration = self.declaration(name, &limits);
        assert_eq!(
            edit.declaration(100, &limits).unwrap(),
            declaration,
            "{name}"
        );
        let context = prefix.context();
        let checked =
            declaration.check_under_selector(anchor, context, D21B_EDIT_SELECTOR, &limits)?;
        let selected = AdmissionLocks::select(context, limits, [checked])?;
        let candidate = prefix.apply_revealed(&selected[0], &edit, id, raw.len() as u64)?;
        if let Some(expected) = self.index.get(name) {
            let usage = candidate.usage();
            let charge = candidate.charge();
            assert_eq!(
                json!({
                    "Cfg": charge.config, "cells": usage.destination_cells,
                    "declaration_bytes": selected[0].checked().encoded_bytes(),
                    "model": hex(candidate.manifest().model_hash()),
                    "operations": usage.operations, "payload_bytes": usage.bytes, "payload_id": hex(id),
                    "positions": charge.positions().unwrap(), "products": usage.products,
                    "rank": usage.max_rank, "raw_bytes": charge.bytes,
                    "source_cells": usage.max_source_cells,
                    "structural_cells": selected[0].checked().structural_cells(),
                    "uses": declaration.uses.len(), "values": usage.values,
                }),
                *expected,
                "{name}"
            );
        }
        Ok(candidate)
    }

    fn model(&self, name: &str, manifest: &Manifest, height: u64) -> Release {
        let raw = self.read(&format!("{name}.manifest"));
        assert_eq!(manifest.encode().unwrap(), raw, "{name}");
        assert_eq!(
            manifest.model_hash(),
            h(HashContext::Manifest, &raw),
            "{name}"
        );
        let release = release(manifest, height);
        let raw = self.read(&format!("{name}.release"));
        assert_eq!(release.encode().as_slice(), raw, "{name}");
        assert_eq!(Release::decode(&raw).unwrap(), release);
        release
    }

    fn loss(&self, name: &str, store: &Store, manifest: &Manifest) {
        let raw = self.read(&format!("{name}.loss"));
        let vector = Vector::decode_exact(&raw).unwrap();
        assert_eq!(vector.encode_to_vec(), raw, "{name}");
        vector
            .verify(
                &Scorer::from_store_with_definitions(
                    store,
                    manifest,
                    ScorerDefinitions::FILES_3_5_5,
                )
                .unwrap(),
            )
            .unwrap();
    }

    fn observation(&self, name: &str, prefix: &Prefix) {
        let inputs = prefix.delivery_inputs().unwrap();
        let (data, _) = observe_data(inputs.manifest(), inputs.destinations(), |i, j| {
            inputs.changed_field(i, j)
        })
        .unwrap();
        let addresses = data
            .positions
            .iter()
            .map(|pos| (&pos.tensor, pos.chunk))
            .collect::<Vec<_>>();
        assert_eq!(
            json!({
                "words": data.changed_words, "bytes": data.changed_bytes(),
                "positions": addresses.len(), "addresses": addresses,
                "entries": data.contributing_registrations,
                "productive_destinations": data.productive_destinations,
            }),
            self.index[name],
            "{name}"
        );
    }
}

fn hex(id: Hash) -> String {
    id.iter().fold(String::new(), |mut output, byte| {
        write!(output, "{byte:02x}").unwrap();
        output
    })
}

fn release(manifest: &Manifest, height: u64) -> Release {
    let mut block_id = [0; 32];
    block_id
        .as_chunks_mut::<4>()
        .0
        .fill((height as u32).to_le_bytes());
    Release::new(
        4,
        0,
        block_id,
        Point {
            height,
            model: manifest.model_hash(),
        },
    )
    .unwrap()
}

fn materialize(store: &Store, prefix: &Prefix) {
    for (&digest, field) in prefix.fields() {
        assert_eq!(store.put_field(field).unwrap(), digest);
    }
    store.put_manifest(prefix.manifest()).unwrap();
}

fn pin(store: &Store, manifest: &Manifest, endpoint: Release) -> PinnedVersion {
    store.put_manifest(manifest).unwrap();
    store.pin(&endpoint, |_| Ok(())).unwrap()
}

fn trial_context(anchor: &PinnedVersion) -> TrialContext {
    TrialContext {
        anchor: *anchor.release(),
        rules: [5; 32],
        start: 101,
        trial: 0,
        first_inclusion: 118,
        last_inclusion: 118,
    }
}

fn start(anchor: &PinnedVersion, limits: Limits) -> Prefix {
    let context = trial_context(anchor);
    Prefix::new(
        anchor,
        context,
        context.first_inclusion,
        limits,
        anchor.manifest().stats().parameters,
    )
    .unwrap()
}

fn count(store: &Store, prefix: &Prefix) -> u128 {
    materialize(store, prefix);
    QuantizedWeights::from_store_with_definitions(
        store,
        prefix.manifest(),
        ScorerDefinitions::FILES_3_5_5,
    )
    .unwrap()
    .active_nonzero_coefficients()
}

fn check_reveal_cores(f: &Fixtures, anchor: &PinnedVersion, prefix: &Prefix, limits: Limits) {
    let payload = f.read("neutral.payload");
    let edit = EditPayload::decode(&payload, &limits).unwrap();
    let context = prefix.context();
    let checked = f
        .declaration("neutral", &limits)
        .check_under_selector(anchor, context, D21B_EDIT_SELECTOR, &limits)
        .unwrap();
    let selected = AdmissionLocks::select(context, limits, [checked]).unwrap();
    let mut draws = Vec::new();
    for label in ["assigned", "other"] {
        let raw = f.read(&format!("{label}.reveal-core"));
        let mut reader = Reader::new(&raw);
        // 06 supplies the authenticated draw. The model consumes the public
        // payload ID and length, which must stay fixed across those draws.
        reader.take(122).unwrap();
        let draw = Hash::decode(&mut reader).unwrap();
        draws.push(draw);
        let payload_id = Hash::decode(&mut reader).unwrap();
        let payload_length = u64::decode(&mut reader).unwrap();
        let candidate = prefix
            .apply_revealed(&selected[0], &edit, payload_id, payload_length)
            .unwrap();
        assert_eq!(
            hex(candidate.manifest().model_hash()),
            f.index["neutral"]["model"].as_str().unwrap()
        );
        let mut expected = Vec::new();
        4u16.encode(&mut expected);
        4u32.encode(&mut expected);
        0u32.encode(&mut expected);
        [1u8; 32].encode(&mut expected);
        101u64.encode(&mut expected);
        1u64.encode(&mut expected);
        [2u8; 32].encode(&mut expected);
        [3u8; 32].encode(&mut expected);
        draw.encode(&mut expected);
        h(HashContext::EditPayload, &payload).encode(&mut expected);
        (candidate.usage().bytes as u64).encode(&mut expected);
        0u32.encode(&mut expected);
        assert_eq!(expected, raw, "{label}");
        assert_eq!(raw.len(), 198);
    }
    assert_ne!(draws[0], draws[1]);
}

#[test]
fn python_d21b_neutral_append_releases_patches_and_loss() {
    let f = Fixtures::new();
    let scratch = Scratch::new();
    let store = Store::open(scratch.join("store")).unwrap();
    let limits = Limits {
        edits: 8,
        ..Limits::production()
    };
    let config = Manifest::decode(&f.read("anchor.manifest"))
        .unwrap()
        .config()
        .clone();
    // Model.three_unit has one 1.0 word at coordinate zero in each field.
    let base = Manifest::build(config, |spec, geometry, j| {
        let length = geometry.chunk_elements(j)?;
        if j == 0
            && matches!(
                spec.name.as_str(),
                "embed_tokens.weight" | "lm_head.weight" | "norm.weight"
            )
        {
            let mut field = vec![0; length * 4];
            field[..4].copy_from_slice(&1f32.to_le_bytes());
            store.put_field(&field)
        } else {
            zero_hash(length)
        }
    })
    .unwrap();
    let anchor = pin(&store, &base, f.model("anchor", &base, 100));

    let mut branch = start(&anchor, limits);
    for name in ["height101", "height117"] {
        let candidate = f.opening(name, &anchor, &branch, limits).unwrap();
        branch.accept(candidate, 1).unwrap();
    }
    materialize(&store, &branch);
    let parent = pin(
        &store,
        branch.manifest(),
        f.model("parent", branch.manifest(), 117),
    );
    f.loss("parent", &store, parent.manifest());

    let mut live = Prefix::from_live_parent(
        &anchor,
        &parent,
        branch.context(),
        limits,
        base.stats().parameters,
        false,
        branch.accepted_writes().to_vec(),
    )
    .unwrap();
    assert!(matches!(
        f.opening("moved-overlap", &anchor, &live, limits),
        Err(Error::Stale(
            "intervening write intersects mapped destination"
        ))
    ));
    for name in ["stale-ordinal", "stale-slot", "strict"] {
        assert!(f.opening(name, &anchor, &live, limits).is_err(), "{name}");
    }
    assert!(
        f.declaration("neutral", &limits)
            .check_under_selector(&anchor, live.context(), 4, &limits)
            .is_err()
    );

    let quiet = start(&anchor, limits);
    let strict = f.opening("strict", &anchor, &quiet, limits).unwrap();
    for field in strict.fields().values() {
        store.put_field(field).unwrap();
    }
    f.loss("quiet", &store, strict.manifest());

    let candidate = f.opening("neutral", &anchor, &live, limits).unwrap();
    check_reveal_cores(&f, &anchor, &live, limits);
    live.accept(candidate, 1).unwrap();
    materialize(&store, &live);
    let landed = f.model("neutral", live.manifest(), 118);
    f.loss("neutral", &store, live.manifest());
    f.observation("neutral_observation", &live);
    let parent_count = QuantizedWeights::from_store_with_definitions(
        &store,
        parent.manifest(),
        ScorerDefinitions::FILES_3_5_5,
    )
    .unwrap()
    .active_nonzero_coefficients();
    assert_eq!(
        json!([parent_count, count(&store, &live)]),
        f.index["neutral_counts"]
    );

    store
        .publish(parent.release(), parent.manifest(), |_| Ok(()))
        .unwrap();
    for (name, source, target, before, after) in [
        (
            "neutral.patch",
            *parent.release(),
            landed,
            parent.manifest(),
            live.manifest(),
        ),
        (
            "neutral.reverse",
            landed,
            *parent.release(),
            live.manifest(),
            parent.manifest(),
        ),
    ] {
        let actual = Patch::build(source, target, before, after.clone()).unwrap();
        let raw = f.read(name);
        assert_eq!(actual.encode().unwrap(), raw, "{name}");
        assert_eq!(actual.id(), h(HashContext::Patch, &raw), "{name}");
        let decoded = Patch::decode(&raw).unwrap();
        let verified = decoded.verify(before, |_, _| Ok(())).unwrap();
        store
            .install(&verified, |digest, length| {
                store.transfer_chunk(digest, length)
            })
            .unwrap();
        assert_eq!(store.current().unwrap(), Some(target));
    }

    // The following two model transitions use a fresh anchor each, as in the
    // fixture generator, since an intervening structural edit invalidates A.
    let mut counts = vec![count(&store, &live)];
    for (name, observation) in [
        ("dormant", "dormant_observation"),
        ("activate", "activation_observation"),
    ] {
        let manifest = live.manifest();
        let fresh = pin(&store, manifest, release(manifest, 100));
        live = start(&fresh, limits);
        let candidate = f.opening(name, &fresh, &live, limits).unwrap();
        live.accept(candidate, 1).unwrap();
        f.observation(observation, &live);
        counts.push(count(&store, &live));
    }
    assert_eq!(json!(counts), f.index["flag_counts"]);
}

#[test]
fn python_d21b_final_groups_padding_score_and_cache_keys() {
    let f = Fixtures::new();
    let scratch = Scratch::new();
    let store = Store::open(scratch.join("store")).unwrap();
    let limits = Limits {
        edits: 8,
        ..Limits::production()
    };
    let config = Manifest::decode(&f.read("anchor.manifest"))
        .unwrap()
        .config()
        .clone();
    let zero = Manifest::zero(config).unwrap();
    let anchor = pin(&store, &zero, release(&zero, 100));
    let mut prefix = start(&anchor, limits);
    let before = count(&store, &prefix);
    let first = f.opening("first-scale", &anchor, &prefix, limits).unwrap();
    prefix.accept(first, 1).unwrap();
    f.observation("before_second_scale", &prefix);
    let middle = count(&store, &prefix);

    let mut padded = start(&anchor, limits);
    let first = f.opening("first-scale", &anchor, &padded, limits).unwrap();
    padded.accept(first, 1).unwrap();
    let extra = f.opening("padded", &anchor, &padded, limits).unwrap();
    padded.accept(extra, 1).unwrap();
    f.observation("padding_observation", &padded);

    let second = f.opening("second-scale", &anchor, &prefix, limits).unwrap();
    prefix.accept(second, 1).unwrap();
    f.observation("after_second_scale", &prefix);
    let inputs = prefix.delivery_inputs().unwrap();
    let (erased, _) = observe_data(inputs.manifest(), &inputs.destinations()[..1], |i, j| {
        inputs.changed_field(i, j)
    })
    .unwrap();
    assert_eq!(erased, DataDelivery::default());
    assert_eq!(padded.manifest(), prefix.manifest());
    let after = count(&store, &prefix);
    assert_eq!(
        json!(score_numerator(160 + 8, &[before, middle, after], &[true, true]).unwrap()),
        f.index["scoring_observation"]
    );

    let [shape, manifest, scorer] = ScorerDefinitions::FILES_3_5_5.selectors();
    assert_eq!(
        json!({"shape": shape, "manifest": manifest, "scorer": scorer, "edits": D21B_EDIT_SELECTOR}),
        f.index["selectors"]
    );
    // The index names the two Python measurements. Check the equivalent
    // measured Rust path and its deterministic field-byte accounting.
    assert_eq!(
        f.index["measurement_fields"],
        json!({
            "timing": "elapsed_ns", "memory": "peak_python_bytes",
        })
    );
    let (current, measured) = QuantizedWeights::from_store_measured(
        &store,
        prefix.manifest(),
        ScorerDefinitions::FILES_3_5_5,
    )
    .unwrap();
    assert_eq!(
        (measured.raw_field_bytes, measured.peak_raw_field_bytes),
        (262144, 262144)
    );
    let archive = QuantizedWeights::from_store_with_definitions(
        &store,
        prefix.manifest(),
        ScorerDefinitions::FILES_3_4_4,
    )
    .unwrap();
    let current = current.blocks("lm_head.weight").unwrap()[0].key();
    let archive = archive.blocks("lm_head.weight").unwrap()[0].key();
    assert_eq!(current.definitions.selectors(), [shape, manifest, scorer]);
    assert_eq!(archive.definitions.selectors(), [3, 4, 4]);
    assert_eq!(current.digest, archive.digest);
    assert_eq!(
        current.digest,
        prefix.manifest().tensor("lm_head.weight").unwrap().chunks()[0]
    );
    let mut same_key = archive.clone();
    same_key.definitions = ScorerDefinitions::FILES_3_5_5;
    assert_eq!(&same_key, current);
    assert_ne!(current, archive);
}

#[test]
fn python_d21b_registration_and_dense_profile_arithmetic() {
    let f = Fixtures::new();
    let scratch = Scratch::new();
    let store = Store::open(scratch.join("store")).unwrap();
    let limits = Limits::production();
    let mut config = Config::nacre();
    config.h = 4096;
    config.layers = (0..config.n).map(|i| config.initial_layer(i)).collect();
    config.mtp.h = config.h;
    for block in config.layers.iter_mut().chain([&mut config.mtp]) {
        if let FeedForward::Moe { width, .. } = &mut block.feed_forward {
            *width = 2048;
        }
    }
    let base = Manifest::zero(config).unwrap();
    let anchor = pin(&store, &base, release(&base, 100));
    let context = trial_context(&anchor);
    let entries = ["registration-1", "registration-2"].map(|name| {
        f.declaration(name, &limits)
            .check_under_selector(&anchor, context, D21B_EDIT_SELECTOR, &limits)
            .unwrap()
    });
    let selected = AdmissionLocks::select(context, limits, entries.clone()).unwrap();
    let charges = |entries: &[AdmittedDeclaration]| {
        let mut total = PrefixUsage::default();
        for entry in entries {
            let checked = entry.checked();
            total
                .charge
                .accumulate(checked.charge(), limits.chunks)
                .unwrap();
            total.destination_cells += checked.destination_cells();
            total.declaration_bytes += checked.encoded_bytes();
            total.uses += checked.declaration().uses.len() as u128;
            total.operations += checked.declaration().changes.len() as u128
                + checked
                    .declaration()
                    .uses
                    .iter()
                    .filter(|u| u.mode == Mode::Write)
                    .count() as u128;
            total.structural_cells += checked.structural_cells();
        }
        total
    };
    let charge_json = |total: PrefixUsage| {
        json!({
            "cells": total.destination_cells, "declaration_bytes": total.declaration_bytes,
            "operations": total.operations, "payload_bytes": total.payload_bytes,
            "positions": total.charge.positions().unwrap(), "products": total.products,
            "rank": total.max_rank, "raw_bytes": total.charge.bytes, "source_cells": total.max_source_cells,
            "structural_cells": total.structural_cells, "uses": total.uses, "values": total.values,
        })
    };
    let admission = &f.index["admission"];
    for entry in entries {
        let alone = AdmissionLocks::select(context, limits, [entry]).unwrap();
        assert_eq!(charge_json(charges(&alone)), admission["each"]);
    }
    let both = charges(&selected);
    assert_eq!(charge_json(both), admission["both_with_data_exponent_1"]);
    // The artifacts contain declarations only. Both fit the frozen admission
    // counters. Their declared destination cells already exceed the live cap
    // at multiplier one, irrespective of how either payload is opened.
    assert_eq!(admission["both_at_one"], "selected cells");
    assert!(both.destination_cells > limits.cells);
    assert!(
        both.destination_cells
            <= limits
                .scale_delivery(DeliveryExponents {
                    data: 1,
                    ..DeliveryExponents::default()
                })
                .cells
    );

    let mut config = base.config().clone();
    config.n = 45;
    config.layers = (0..config.n).map(|i| config.initial_layer(i)).collect();
    for block in config.layers.iter_mut().chain([&mut config.mtp]) {
        block.shape = match block.shape {
            AttentionShape::Linear { .. } => AttentionShape::Linear { b: 64, c: 128 },
            AttentionShape::Sparse { .. } => AttentionShape::Sparse {
                a: 64,
                u: 256,
                w: 256,
                q: 1536,
                k: 512,
                j: 32,
                i: 128,
            },
        };
        match &mut block.feed_forward {
            FeedForward::Dense { width } => *width = 12288,
            FeedForward::Moe { width, slots } => {
                *width = 2048;
                *slots = (0..288)
                    .map(|id| ExpertSlot { id, enabled: true })
                    .collect();
            }
        }
    }
    let panel = config.worst_panel_work().unwrap();
    let service = config.service_work().unwrap();
    let shape = ShapeMap::new(config).unwrap();
    let stats = shape.stats();
    let mut operations = 0u128;
    for (name, geometry) in shape.geometries() {
        operations += if name.contains(".mlp.gate.") {
            geometry.shape()[0] as u128
        } else {
            1
        };
    }
    let minimum = |used: u128, unit: u128| u128::BITS - (used.div_ceil(unit) - 1).leading_zeros();
    assert_eq!(
        json!({
            "panel": panel, "service": service,
            "forward": 2 * panel + (1u128 << 30) + service,
            "full_replace_work": 2 * panel + (1u128 << 30) * stats.chunk_references as u128,
            "full_replace_minimum_exponents": {
                "data": minimum(stats.parameters, limits.cells),
                "positions": minimum(stats.chunk_references as u128, limits.chunks.positions),
                "registration": minimum(operations, limits.operations),
            }
        }),
        f.index["320B"]
    );
}
