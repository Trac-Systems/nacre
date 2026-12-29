use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use nacre_edit::{
    AdmissionLocks, DeliveryExponents, EditPayload, Kind, LayerRef, Limits, Op, Origin, Prefix,
    Recipe, Region, Span, TrialContext,
};
use nacre_model::{Config, FeedForward};
use nacre_scorer::QuantizedWeights;
use nacre_scorer::delivery::{ChunkAddress, DataDelivery, observe_data, score_numerator};
use nacre_store::{
    Layout, Manifest, PinnedVersion, Point, Release, ShapeMap, Store, StructuralChange, transition,
    zero_hash,
};

struct Fixture {
    root: PathBuf,
    pin: PinnedVersion,
    context: TrialContext,
    limits: Limits,
}

impl Fixture {
    fn new(config: Config, values: &[(&str, &[usize], f32)]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "nacre-d21b-delivery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let store = Store::open(&root).unwrap();
        let zero = Manifest::zero(config.clone()).unwrap();
        let mut fields = BTreeMap::new();
        for &(name, coords, value) in values {
            let geometry = zero.tensor(name).unwrap().geometry();
            let (j, offset) = geometry
                .locate(geometry.logical_index(coords).unwrap())
                .unwrap();
            let field = fields
                .entry((name, j))
                .or_insert_with(|| vec![0; geometry.chunk_elements(j).unwrap() * 4]);
            field[4 * offset..4 * offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let manifest = Manifest::build(config, |spec, geometry, j| {
            match fields.get(&(spec.name.as_str(), j)) {
                Some(field) => store.put_field(field),
                None => zero_hash(geometry.chunk_elements(j)?),
            }
        })
        .unwrap();
        let anchor = Release::new(
            42,
            0,
            [100; 32],
            Point {
                height: 100,
                model: manifest.model_hash(),
            },
        )
        .unwrap();
        store.publish(&anchor, &manifest, |_| Ok(())).unwrap();
        let pin = store.pin(&anchor, |_| Ok(())).unwrap();
        let context = TrialContext {
            anchor,
            rules: [5; 32],
            start: 101,
            trial: 0,
            first_inclusion: 118,
            last_inclusion: 118,
        };
        Self {
            root,
            pin,
            context,
            limits: Limits {
                edits: 8,
                ..Limits::production()
            },
        }
    }

    fn prefix(&self) -> Prefix {
        Prefix::new(
            &self.pin,
            self.context,
            118,
            self.limits,
            self.pin.manifest().stats().parameters,
        )
        .unwrap()
    }

    fn apply(&self, prefix: &mut Prefix, edit: &EditPayload, quality: i64) {
        let checked = edit
            .declaration(100, &self.limits)
            .unwrap()
            .check(&self.pin, self.context, &self.limits)
            .unwrap();
        let selected = AdmissionLocks::select(self.context, self.limits, [checked]).unwrap();
        let candidate = prefix.apply(&selected[0], edit).unwrap();
        prefix.accept(candidate, quality).unwrap();
    }

    fn snapshot(&self, prefix: &Prefix) -> QuantizedWeights {
        let store = self.pin.store();
        for field in prefix.fields().values() {
            store.put_field(field).unwrap();
        }
        QuantizedWeights::from_store(store, prefix.manifest()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

fn region(layout: &impl Layout, name: &str, slot: Option<u32>, axes: &[(u32, u32)]) -> Region {
    Region {
        tensor_id: layout.geometries().position(|(n, _)| n == name).unwrap() as u64,
        slot,
        axes: axes.iter().map(|&(lo, hi)| Span { lo, hi }).collect(),
    }
}

fn edit(kind: Kind, operations: Vec<Op>) -> EditPayload {
    EditPayload {
        rebase: false,
        kind,
        operations,
        recipe: Recipe {
            method: "delivery".into(),
            probes: vec![],
            data: vec![],
            optimizer: "none".into(),
            settings: vec![],
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "vector".into(),
            },
        },
    }
}

fn replace(dst: Region, values: &[f32]) -> Op {
    Op::Replace {
        dst,
        values: values.iter().map(|v| v.to_bits()).collect(),
    }
}

fn observe(prefix: &Prefix) -> DataDelivery {
    let input = prefix.delivery_inputs().unwrap();
    let (result, measurements) = observe_data(input.manifest(), input.destinations(), |i, j| {
        input.changed_field(i, j)
    })
    .unwrap();
    if result.changed_words != 0 {
        assert!(measurements.peak_field_pair_bytes > 0);
        assert!(measurements.peak_word_index_bytes > 0);
        assert!(measurements.field_bytes_compared >= measurements.peak_field_pair_bytes as u128);
    }
    result
}

fn hex(digest: [u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn d21b_delivery_requantizes_final_groups_and_credits_pooled_positions_once() {
    let f = Fixture::new(Config::nacre_tiny(), &[]);
    let manifest = f.pin.manifest();
    let head = |col| region(manifest, "lm_head.weight", None, &[(0, 1), (col, col + 1)]);
    let write = |col, v| edit(Kind::Replace, vec![replace(head(col), &[v])]);
    let baseline = f.snapshot(&f.prefix()).active_nonzero_coefficients();
    let mut prefix = f.prefix();
    f.apply(&mut prefix, &write(0, 1.0 / 256.0), 1);
    assert_eq!(observe(&prefix).changed_words, 1);
    let intermediate = f.snapshot(&prefix).active_nonzero_coefficients();
    f.apply(&mut prefix, &write(1, 1.0), 1);
    let final_count = f.snapshot(&prefix).active_nonzero_coefficients();
    let erased = observe(&prefix);
    assert_eq!(erased.changed_bytes(), 4);
    assert_eq!(
        erased.positions,
        [ChunkAddress {
            tensor: "lm_head.weight".into(),
            chunk: 0
        }]
        .into()
    );
    assert_eq!(erased.contributing_registrations, 1);
    assert_eq!(erased.productive_destinations, 1);
    assert_eq!(
        score_numerator(17, &[baseline, intermediate, final_count], &[true, true]).unwrap(),
        34
    );
    assert_eq!(
        score_numerator(17, &[baseline, intermediate, final_count], &[false, true]).unwrap(),
        34
    );
    assert_eq!(
        score_numerator(17, &[baseline, intermediate, final_count], &[false, false]).unwrap(),
        0
    );
    println!(
        "erased first={} second={} final={}",
        hex(write(0, 1.0 / 256.0).id(&f.limits).unwrap()),
        hex(write(1, 1.0).id(&f.limits).unwrap()),
        hex(prefix.manifest().model_hash())
    );

    let pooled = edit(
        Kind::Merge,
        vec![replace(head(1), &[1.0]), replace(head(2), &[0.5])],
    );
    let mut together = f.prefix();
    f.apply(&mut together, &pooled, 1);
    let mut split = f.prefix();
    f.apply(&mut split, &write(1, 1.0), 1);
    let middle = f.snapshot(&split).active_nonzero_coefficients();
    f.apply(&mut split, &write(2, 0.5), 1);
    let combined = observe(&together);
    let separate = observe(&split);
    let final_count = f.snapshot(&split).active_nonzero_coefficients();
    assert_eq!(together.manifest(), split.manifest());
    assert_eq!(combined.changed_bytes(), 8);
    assert_eq!(combined.changed_words, separate.changed_words);
    assert_eq!(combined.positions, separate.positions);
    assert_eq!(combined.productive_destinations, 1);
    assert_eq!(
        combined.productive_destinations,
        separate.productive_destinations
    );
    assert_eq!(
        (
            combined.contributing_registrations,
            separate.contributing_registrations
        ),
        (1, 2)
    );
    assert_eq!(
        score_numerator(17, &[baseline, final_count], &[true]).unwrap(),
        34
    );
    assert_eq!(
        score_numerator(17, &[baseline, middle, final_count], &[true, true]).unwrap(),
        51
    );
    println!(
        "pooled payload={} second split={} final={}",
        hex(pooled.id(&f.limits).unwrap()),
        hex(write(2, 0.5).id(&f.limits).unwrap()),
        hex(split.manifest().model_hash())
    );
}

#[test]
fn d21b_delivery_ignores_padding_but_charges_all_of_it() {
    let f = Fixture::new(
        Config::nacre_tiny(),
        &[("lm_head.weight", &[0, 0], 1.0 / 256.0)],
    );
    let base = f.pin.manifest();
    let head = |r, c| region(base, "lm_head.weight", None, &[(r, r + 1), (c, c + 1)]);
    let norm = |c| region(base, "norm.weight", None, &[(c, c + 1)]);
    let repair = replace(head(0, 1), &[1.0]); // Changes an unwritten neighbour's scale.
    let plain = edit(Kind::Replace, vec![repair.clone()]);
    let padded = edit(
        Kind::Merge,
        vec![
            repair,
            Op::LowRankAdd {
                dst: head(1, 0),
                rank: 1,
                left: vec![1.0f32.to_bits()],
                right: vec![1.0f32.to_bits()],
                scale: 0,
            },
            replace(norm(1), &[0.0]),
            replace(norm(2), &[-0.0]),
            replace(norm(3), &[f32::from_bits(1)]),
            replace(norm(4), &[1.0 / 131072.0]), // x changes to 128; direct-read tie stays zero.
            Op::Copy {
                src: norm(5),
                dst: norm(6),
            },
        ],
    );
    let mut clean = f.prefix();
    let mut enlarged = f.prefix();
    f.apply(&mut clean, &plain, 1);
    f.apply(&mut enlarged, &padded, 1);
    let clean_observation = observe(&clean);
    assert_eq!(clean_observation.changed_bytes(), 4);
    assert_eq!(clean_observation, observe(&enlarged));
    assert!(
        enlarged.usage().charge.positions().unwrap() > clean.usage().charge.positions().unwrap()
    );
    assert_eq!(enlarged.usage().products, 1);
    let a = f.snapshot(&clean);
    let b = f.snapshot(&enlarged);
    assert_eq!(a.active_nonzero_coefficients(), 1);
    assert_eq!(
        a.active_nonzero_coefficients(),
        b.active_nonzero_coefficients()
    );
    println!(
        "repair={} padded={} clean_model={} padded_model={}",
        hex(plain.id(&f.limits).unwrap()),
        hex(padded.id(&f.limits).unwrap()),
        hex(a.model_hash()),
        hex(b.model_hash())
    );
}

#[test]
fn d21b_moved_router_rows_dormant_storage_and_tiled_traversal() {
    let mut config = transition(&Config::nacre_tiny(), StructuralChange::AddLayer).unwrap();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        panic!()
    };
    for slot in slots {
        slot.id *= 2;
    }
    let router = "layers.1.mlp.gate.weight";
    let f = Fixture::new(config, &[(router, &[1, 0], 1.0)]);
    let mut prefix = f.prefix();
    let allocate = StructuralChange::Allocate(nacre_model::Block::Main(1), 1);
    let grown = ShapeMap::new(transition(f.pin.manifest().config(), allocate).unwrap()).unwrap();
    let packed = region(&grown, router, Some(2), &[(2, 3), (0, 2)]);
    let dormant = region(&grown, router, Some(1), &[(1, 2), (0, 1)]);
    let bypassed = region(&grown, "layers.4.input_layernorm.weight", None, &[(0, 1)]);
    let draft = region(&grown, "mtp.enorm.weight", None, &[(0, 1)]);
    let appended = edit(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Main(1),
                slot: 1,
            },
            replace(packed, &[1.0, 1.0]),
            replace(dormant, &[16.0]),
            replace(bypassed, &[1.0]),
            replace(draft, &[1.0]),
        ],
    );
    f.apply(&mut prefix, &appended, 1);
    let data = observe(&prefix);
    assert_eq!(data.changed_bytes(), 4);
    assert_eq!(
        data.positions,
        [ChunkAddress {
            tensor: router.into(),
            chunk: 0
        }]
        .into()
    );
    assert_eq!(f.snapshot(&prefix).active_nonzero_coefficients(), 2);
    println!(
        "router payload={} model={}",
        hex(appended.id(&f.limits).unwrap()),
        hex(prefix.manifest().model_hash())
    );

    let f = Fixture::new(Config::nacre(), &[]);
    let base = f.pin.manifest();
    let mut prefix = f.prefix();
    let embed = |axes| region(base, "embed_tokens.weight", None, axes);
    let crossing = edit(
        Kind::Merge,
        vec![
            replace(embed(&[(255, 257), (255, 257)]), &[0.0, 1.0, 1.0, 0.0]),
            replace(embed(&[(254, 255), (256, 257)]), &[1.0]),
        ],
    );
    f.apply(&mut prefix, &crossing, 1);
    let data = observe(&prefix);
    assert_eq!(data.changed_bytes(), 12);
    assert_eq!(
        data.positions.iter().map(|a| a.chunk).collect::<Vec<_>>(),
        [1, 605]
    );
    assert_eq!(data.productive_destinations, 1); // First in traversal is chunk 605.
    println!(
        "tiles payload={} model={}",
        hex(crossing.id(&f.limits).unwrap()),
        hex(prefix.manifest().model_hash())
    );
}

#[test]
fn d21b_launch_padding_and_independent_limit_vectors() {
    let manifest = Manifest::zero(Config::nacre()).unwrap();
    let limits = Limits::production();
    let launch = manifest.config().parameter_counts().unwrap().active - 512;
    assert_eq!(launch, 197_897_824);
    assert_eq!(
        score_numerator(404_352, &[launch, launch], &[true]).unwrap(),
        160_040_761_860_096
    );
    let dst = region(&manifest, "lm_head.weight", None, &[(0, 98_304), (0, 512)]);
    let padded = edit(
        Kind::Refine,
        vec![Op::LowRankAdd {
            dst,
            rank: 64,
            left: vec![0; 98_304 * 64],
            right: vec![0; 512 * 64],
            scale: 0,
        }],
    );
    let usage = padded.usage(&limits).unwrap();
    assert_eq!(usage.destination_cells, 50_331_648);
    assert_eq!(usage.products, 3_221_225_472);
    assert_eq!(4 * usage.values, 25_296_900);
    let Op::LowRankAdd { dst, .. } = &padded.operations[0] else {
        panic!()
    };
    let charge = nacre_store::ChargePlan::preflight_edit(
        &manifest,
        &manifest,
        None,
        std::slice::from_ref(dst),
        &[],
        limits.chunks,
    )
    .unwrap()
    .charge();
    assert_eq!(charge.positions().unwrap(), 768);
    assert_eq!(padded.declaration(100, &limits).unwrap().uses.len(), 1);
    println!(
        "launch padding payload={} wire_bytes={} charge={charge:?}",
        hex(padded.id(&limits).unwrap()),
        usage.bytes
    );
    let scaled = limits.scale_delivery(DeliveryExponents {
        data: 2,
        positions: 1,
        registration: 3,
    });
    assert_eq!(
        (
            scaled.payload_bytes,
            scaled.block_payload_bytes,
            scaled.values
        ),
        (1 << 34, 1 << 34, 1 << 32)
    );
    assert_eq!(
        (
            scaled.products,
            scaled.block_products,
            scaled.cells,
            scaled.rank,
            scaled.structural_cells
        ),
        (1 << 34, 1 << 34, 1 << 32, 256, 1 << 33)
    );
    assert_eq!(
        (scaled.chunks.positions, scaled.chunks.bytes),
        (1 << 16, 1 << 35)
    );
    assert_eq!(
        (
            scaled.uses,
            scaled.operations,
            scaled.declaration_bytes,
            scaled.winners,
            scaled.declared_uses
        ),
        (1 << 20, 1 << 19, 1 << 26, 64, 1 << 21)
    );
    assert_eq!(scaled.score_budget, limits.score_budget);
    assert_eq!(scaled.edits, limits.edits);
    let saturation = limits.scale_delivery(DeliveryExponents {
        data: 96,
        positions: u64::MAX,
        registration: 0,
    });
    assert_eq!(saturation.values, 1 << 126);
    assert_eq!(saturation.payload_bytes, u128::MAX);
    assert_eq!(saturation.chunks.bytes, u128::MAX);
    assert_eq!(padded.id(&scaled).unwrap(), padded.id(&limits).unwrap());
}

#[test]
fn d21b_size_only_gain_and_evidence_replay_contribute_no_delivery() {
    use nacre_edit::ZeroTarget;
    let f = Fixture::new(Config::nacre_tiny(), &[]);
    let base = f.pin.manifest();
    let changes = [10, 11].map(|id| StructuralChange::Release(nacre_model::Block::Main(1), id));
    let layout =
        nacre_store::StructuralPlan::preflight_batch(base, &changes, f.limits.structural_cells)
            .unwrap();
    let norm = region(layout.layout(), "norm.weight", None, &[(0, 1)]);
    let prune = edit(
        Kind::Prune,
        vec![
            Op::Zero {
                target: ZeroTarget::Release {
                    layer: LayerRef::Main(1),
                    slot: 10,
                },
            },
            Op::Zero {
                target: ZeroTarget::Release {
                    layer: LayerRef::Main(1),
                    slot: 11,
                },
            },
            replace(norm, &[1.0]),
        ],
    );
    let mut size_only = f.prefix();
    f.apply(&mut size_only, &prune, 0);
    assert_eq!(observe(&size_only), DataDelivery::default());
    let mut productive = f.prefix();
    f.apply(&mut productive, &prune, 1);
    assert_eq!(observe(&productive).changed_bytes(), 4);
    let mut evidence = f.prefix();
    let checked = prune
        .declaration(100, &f.limits)
        .unwrap()
        .check(&f.pin, f.context, &f.limits)
        .unwrap();
    let selected = AdmissionLocks::select(f.context, f.limits, [checked]).unwrap();
    let candidate = evidence.apply(&selected[0], &prune).unwrap();
    evidence.advance_for_evidence(candidate).unwrap();
    assert_eq!(evidence.manifest(), productive.manifest());
    assert_eq!(observe(&evidence), DataDelivery::default());
    println!(
        "size-only payload={} final={} credit=1",
        hex(prune.id(&f.limits).unwrap()),
        hex(size_only.manifest().model_hash())
    );
}
