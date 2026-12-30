use nacre_store::StructuralPlan;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use nacre_edit::*;
use nacre_model::{Block, Config, FeedForward, Profile};
use nacre_store::{
    ChargePlan, Layout, Manifest, Patch, PinnedVersion, Point, Release, ShapeMap, Store,
    StructuralChange, chunk_hash, transition, zero_hash,
};

/// A measured gain large enough to pay the 04 growth charge of the growth
/// fixtures here, which test application and not the price.
const GROWTH_PAID: i64 = 1 << 40;

const NORM: u32 = 218;
const ONE: u32 = 0x3f80_0000;
const NEG_ZERO: u32 = 0x8000_0000;

fn bits(value: f32) -> u32 {
    value.to_bits()
}
fn test_limits() -> Limits {
    Limits {
        edits: 4,
        ..Limits::default()
    }
}

fn vector(tensor_id: u32, lo: u32, hi: u32) -> Region {
    Region {
        tensor_id: tensor_id.into(),
        slot: None,
        axes: vec![Span { lo, hi }],
    }
}
fn rect(tensor_id: u32, rows: (u32, u32), cols: (u32, u32)) -> Region {
    Region {
        tensor_id: tensor_id.into(),
        slot: None,
        axes: vec![
            Span {
                lo: rows.0,
                hi: rows.1,
            },
            Span {
                lo: cols.0,
                hi: cols.1,
            },
        ],
    }
}
fn norm(lo: u32, hi: u32) -> Region {
    vector(NORM, lo, hi)
}
fn recipe() -> Recipe {
    Recipe {
        method: "test-vector".into(),
        probes: Vec::new(),
        data: Vec::new(),
        optimizer: "none".into(),
        settings: Vec::new(),
        seed: [0; 32],
        contributor: Origin::Script {
            builder_id: "test-only".into(),
        },
    }
}
fn payload(kind: Kind, operations: Vec<Op>) -> EditPayload {
    EditPayload {
        rebase: false,
        kind,
        operations,
        recipe: recipe(),
    }
}
fn replace(dst: Region, values: Vec<u32>) -> Op {
    Op::Replace { dst, values }
}
fn copy(src: Region, dst: Region) -> Op {
    Op::Copy { src, dst }
}
fn zero(dst: Region) -> Op {
    Op::Zero {
        target: ZeroTarget::Cells { dst },
    }
}
fn rank_one(dst: Region, scale: u32) -> Op {
    Op::LowRankAdd {
        dst,
        rank: 1,
        left: vec![ONE],
        right: vec![ONE],
        scale,
    }
}
fn replace_norm(index: u32, value: u32) -> EditPayload {
    payload(
        Kind::Replace,
        vec![replace(norm(index, index + 1), vec![value])],
    )
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "nacre-edit-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn trial_context(anchor: Release, rules: Hash, trial: u64) -> TrialContext {
    let start = anchor.point.height + 1;
    TrialContext {
        anchor,
        rules,
        start,
        trial,
        first_inclusion: start + 7,
        last_inclusion: start + 17,
    }
}

struct Harness {
    _scratch: Scratch,
    pin: PinnedVersion,
    context: TrialContext,
}
impl Harness {
    fn new(initial: &[(u32, u128, u32)]) -> Self {
        Self::with_config(Config::nacre_tiny(), initial)
    }
    fn with_config(config: Config, initial: &[(u32, u128, u32)]) -> Self {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let zero = Manifest::zero(config.clone()).unwrap();
        let mut chunks: BTreeMap<(&str, usize), Vec<u8>> = BTreeMap::new();
        for &(tensor, logical, bits) in initial {
            let tensor = &zero.tensors()[tensor as usize];
            let (j, offset) = tensor.geometry().locate(logical).unwrap();
            let bytes = chunks
                .entry((tensor.name(), j))
                .or_insert_with(|| vec![0; tensor.geometry().chunk_elements(j).unwrap() * 4]);
            bytes[4 * offset..4 * offset + 4].copy_from_slice(&bits.to_le_bytes());
        }
        let manifest = if chunks.is_empty() {
            zero
        } else {
            Manifest::build(config, |spec, geo, j| {
                if let Some(bytes) = chunks.get(&(spec.name.as_str(), j)) {
                    store.put_field(bytes)
                } else {
                    nacre_store::zero_hash(geo.chunk_elements(j)?)
                }
            })
            .unwrap()
        };
        let release = Release {
            network: nacre_codec::Network::from_id(42).unwrap(),
            fork: 1,
            block_id: [3; 32],
            point: Point {
                height: 7,
                model: manifest.model_hash(),
            },
        };
        store.publish(&release, &manifest, |_| Ok(())).unwrap();
        let pin = store.pin(&release, |_| Ok(())).unwrap();
        let context = trial_context(release, [4; 32], 0);
        Self {
            _scratch: scratch,
            pin,
            context,
        }
    }
    fn prefix(&self, limits: Limits) -> Prefix {
        Prefix::new(
            &self.pin,
            self.context,
            self.context.first_inclusion,
            limits,
            self.pin.manifest().stats().parameters,
        )
        .unwrap()
    }
    fn locks(&self, limits: Limits) -> AdmissionLocks {
        AdmissionLocks::new(self.context, limits).unwrap()
    }
    fn checked(&self, edit: &EditPayload, limits: &Limits) -> CheckedDeclaration {
        edit.declaration(self.context.anchor.point.height, limits)
            .unwrap()
            .check(&self.pin, self.context, limits)
            .unwrap()
    }
    fn admit(
        &self,
        locks: &mut AdmissionLocks,
        edit: &EditPayload,
        limits: &Limits,
    ) -> AdmittedDeclaration {
        locks.admit(self.checked(edit, limits)).unwrap().unwrap()
    }
}

fn words(
    manifest: &Manifest,
    region: &Region,
    mut read: impl FnMut(Hash) -> Arc<[u8]>,
) -> Vec<u32> {
    let mut result = Vec::new();
    let tensor = &manifest.tensors()[region.tensor_id as usize];
    region
        .visit_runs(manifest, |j, range| {
            let data = read(tensor.chunks()[j]);
            result.extend(
                data[range]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|b| u32::from_le_bytes(*b)),
            );
            Ok(())
        })
        .unwrap();
    result
}
fn candidate_words(candidate: &Candidate, region: &Region) -> Vec<u32> {
    words(candidate.manifest(), region, |d| {
        candidate.read_field(d).unwrap()
    })
}
fn prefix_words(prefix: &Prefix, region: &Region) -> Vec<u32> {
    words(prefix.manifest(), region, |d| prefix.read_field(d).unwrap())
}

fn named_region(
    layout: &impl Layout,
    name: &str,
    slot: Option<u32>,
    ranges: &[(u32, u32)],
) -> Region {
    Region {
        tensor_id: layout.geometries().position(|(n, _)| n == name).unwrap() as u64,
        slot,
        axes: ranges.iter().map(|&(lo, hi)| Span { lo, hi }).collect(),
    }
}

fn seeded(config: Config, values: &[(&str, u128, u32)]) -> Harness {
    let layout = ShapeMap::new(config.clone()).unwrap();
    let initial = values
        .iter()
        .map(|&(name, index, value)| {
            let ordinal = layout.geometries().position(|(n, _)| n == name).unwrap();
            (ordinal as u32, index, value)
        })
        .collect::<Vec<_>>();
    Harness::with_config(config, &initial)
}

fn record_hash(receipt: &mut String, label: &str, manifest: &Manifest) {
    write!(receipt, "{label} ").unwrap();
    for byte in manifest.model_hash() {
        write!(receipt, "{byte:02x}").unwrap();
    }
    writeln!(receipt).unwrap();
}

fn record_transition(
    receipt: &mut String,
    label: &str,
    before: &Manifest,
    candidate: &Candidate,
    admitted: &AdmittedDeclaration,
) {
    let mut destinations = Vec::new();
    let mut sources = Vec::new();
    for use_ in &admitted.checked().declaration().uses {
        match use_.mode {
            Mode::Read => sources.push(use_.region.clone()),
            Mode::Write => destinations.push(use_.region.clone()),
        }
    }
    let plan = ChargePlan::preflight_edit(
        before,
        before,
        None,
        &destinations,
        &sources,
        BudgetLimits::default(),
    )
    .unwrap();
    let charge = candidate.charge();
    assert_eq!(
        plan.verify(before, before, candidate.manifest()).unwrap(),
        charge
    );
    assert_eq!(charge, admitted.checked().charge());
    let length = |manifest: &Manifest, name: &str, j| {
        manifest
            .tensors()
            .iter()
            .find(|tensor| tensor.name() == name)
            .unwrap()
            .geometry()
            .chunk_elements(j)
            .unwrap()
            * 4
    };
    record_hash(receipt, label, candidate.manifest());
    write!(receipt, "D").unwrap();
    for (name, j) in plan.destination_addresses() {
        let old = length(before, name, j);
        let new = length(candidate.manifest(), name, j);
        write!(receipt, " {name}/{j}/{old}/{new}").unwrap();
    }
    write!(receipt, "\nR").unwrap();
    for (name, j) in plan.source_addresses() {
        write!(receipt, " {name}/{j}/{}", length(before, name, j)).unwrap();
    }
    writeln!(
        receipt,
        "\ncharge {} {} {} {}",
        charge.destinations, charge.sources, charge.config, charge.bytes
    )
    .unwrap();
}

#[test]
fn strict_replace_conflicts_with_prior_copy_read() {
    let h = seeded(Config::nacre(), &[("norm.weight", 0, ONE)]);
    let manifest = h.pin.manifest();
    let src = named_region(manifest, "norm.weight", None, &[(0, 1)]);
    let copy_dst = named_region(manifest, "norm.weight", None, &[(1, 2)]);
    let unshared = named_region(manifest, "norm.weight", None, &[(2, 3)]);
    let limits = test_limits();
    let store = h.pin.store();
    let release = |height, manifest: &Manifest| Release {
        block_id: [height as u8; 32],
        point: Point {
            height,
            model: manifest.model_hash(),
        },
        ..*h.pin.release()
    };
    let at_100 = release(100, manifest);
    store.publish(&at_100, manifest, |_| Ok(())).unwrap();
    let anchor = store.pin(&at_100, |_| Ok(())).unwrap();
    let context = trial_context(at_100, [4; 32], 0);
    let permit = |edit: &EditPayload| {
        let checked = edit
            .declaration(100, &limits)
            .unwrap()
            .check(&anchor, context, &limits)
            .unwrap();
        AdmissionLocks::new(context, limits)
            .unwrap()
            .admit(checked)
            .unwrap()
            .unwrap()
    };
    let minimum = manifest.stats().parameters;
    let mut earlier = Prefix::new(&anchor, context, 117, limits, minimum).unwrap();
    let earlier_copy = payload(Kind::Replace, vec![copy(src.clone(), copy_dst.clone())]);
    let candidate = earlier
        .apply(&permit(&earlier_copy), &earlier_copy)
        .unwrap();
    earlier.accept(candidate, 1).unwrap();
    for field in earlier.fields().values() {
        store.put_field(field).unwrap();
    }
    let at_117 = release(117, earlier.manifest());
    store
        .publish(&at_117, earlier.manifest(), |_| Ok(()))
        .unwrap();
    let parent = store.pin(&at_117, |_| Ok(())).unwrap();
    let later = Prefix::from_live_parent(
        &anchor,
        &parent,
        context,
        limits,
        minimum,
        false,
        earlier.accepted_writes().to_vec(),
    )
    .unwrap()
    .with_intervening_reads(earlier.accepted_reads().to_vec());

    let read_again = payload(Kind::Replace, vec![copy(src.clone(), unshared.clone())]);
    assert!(later.apply(&permit(&read_again), &read_again).is_ok());
    let read_prior_write = payload(Kind::Replace, vec![copy(copy_dst, unshared)]);
    assert!(
        later
            .apply(&permit(&read_prior_write), &read_prior_write)
            .is_err()
    );
    let write_prior_read = payload(Kind::Replace, vec![replace(src, vec![bits(2.0)])]);
    assert!(
        later
            .apply(&permit(&write_prior_read), &write_prior_read)
            .is_err()
    );
}

#[test]
fn frozen_copy_reads_and_disjoint_same_chunk_destinations() {
    let mut initial = (0..16)
        .map(|i| (NORM, i, bits(i as f32)))
        .collect::<Vec<_>>();
    initial[0].2 = NEG_ZERO;
    initial[1].2 = 1; // minimum positive subnormal
    initial[2].2 = 0x807f_ffff; // largest negative subnormal
    let h = Harness::new(&initial);
    let limits = test_limits();
    let edit = payload(
        Kind::Merge,
        vec![
            replace(norm(0, 2), vec![bits(4.0), NEG_ZERO]),
            copy(norm(0, 2), norm(4, 6)),
            copy(norm(1, 3), norm(6, 8)),
            copy(norm(0, 2), norm(8, 10)),
            zero(norm(10, 12)),
        ],
    );
    let declaration = edit.declaration(7, &limits).unwrap();
    assert_eq!(
        declaration
            .uses
            .iter()
            .filter(|u| u.mode == Mode::Read)
            .count(),
        2
    );
    assert_eq!(
        declaration
            .uses
            .iter()
            .filter(|u| u.mode == Mode::Write)
            .count(),
        5
    );
    assert_eq!(
        Declaration::decode(&declaration.encode(&limits).unwrap(), &limits).unwrap(),
        declaration
    );
    let mut locks = h.locks(limits);
    let admitted = h.admit(&mut locks, &edit, &limits);
    let mut prefix = h.prefix(limits);
    let candidate = prefix.apply(&admitted, &edit).unwrap();
    assert_eq!(
        candidate.charge(),
        Charge {
            destinations: 1,
            sources: 1,
            config: 0,
            bytes: 192
        }
    );
    assert_eq!(candidate.usage().destination_cells, 10);
    assert_eq!(candidate.usage().values, 2);
    assert_eq!(
        candidate_words(&candidate, &norm(0, 16)),
        vec![
            bits(4.0),
            NEG_ZERO,
            0x807f_ffff,
            bits(3.0),
            NEG_ZERO,
            1,
            1,
            0x807f_ffff,
            NEG_ZERO,
            1,
            0,
            0,
            bits(12.0),
            bits(13.0),
            bits(14.0),
            bits(15.0),
        ]
    );
    assert_eq!(
        prefix_words(&prefix, &norm(0, 3)),
        vec![NEG_ZERO, 1, 0x807f_ffff]
    );
    assert_eq!(prefix.accept(candidate, 42).unwrap(), 42);
    assert_eq!(prefix.accepted_writes().len(), 5);
    assert_eq!(prefix.usage().charge.bytes, 192);
    assert_eq!(h.pin.store().current().unwrap(), Some(h.context.anchor));
}

#[test]
fn copy_isolation_matches_reference_across_changed_prefixes() {
    let h = Harness::new(&[
        (0, 4095 * 16 + 14, ONE),
        (0, 4095 * 16 + 15, NEG_ZERO),
        (0, 4096 * 16 + 14, 1),
        (0, 4096 * 16 + 15, 0x807f_ffff),
        (0, 4095 * 16 + 12, bits(6.0)),
        (0, 4095 * 16 + 13, bits(7.0)),
        (0, 4096 * 16 + 12, bits(8.0)),
        (0, 4096 * 16 + 13, bits(9.0)),
        (0, 154879 * 16 + 11, ONE),
        (NORM, 0, NEG_ZERO),
        (NORM, 1, 1),
        (NORM, 2, 0x807f_ffff),
        (NORM, 10, NEG_ZERO),
    ]);
    let right = rect(0, (4095, 4097), (14, 16));
    let left = rect(0, (4095, 4097), (12, 14));
    let tail_right = rect(0, (154878, 154880), (14, 16));
    let tail_left = rect(0, (154878, 154880), (12, 14));
    let first = payload(
        Kind::Merge,
        vec![
            replace(right.clone(), [2.0, 3.0, 4.0, 5.0].map(bits).to_vec()),
            copy(right, tail_right.clone()),
            copy(norm(0, 2), norm(4, 6)),
            zero(norm(6, 7)), // bit-identical destination still reserved
        ],
    );
    let second = payload(
        Kind::Merge,
        vec![
            copy(left.clone(), tail_left.clone()),
            replace(left, [10.0, 11.0, 12.0, 13.0].map(bits).to_vec()),
            copy(norm(1, 3), norm(8, 10)),
            zero(norm(10, 11)),
        ],
    );
    let l = test_limits();
    let mut locks = h.locks(l);
    let a = h.admit(&mut locks, &first, &l);
    let b = h.admit(&mut locks, &second, &l);
    let stale_read = payload(Kind::Replace, vec![copy(norm(6, 7), norm(14, 15))]);
    assert!(locks.admit(h.checked(&stale_read, &l)).unwrap().is_none());
    let stale_winner = h.admit(&mut h.locks(l), &stale_read, &l);

    let mut prefix = h.prefix(l);
    let mut receipt = String::new();
    record_hash(&mut receipt, "parent", prefix.manifest());
    let old_b = prefix.apply(&b, &second).unwrap();
    let candidate = prefix.apply(&a, &first).unwrap();
    record_transition(&mut receipt, "first", prefix.manifest(), &candidate, &a);
    assert_eq!(
        candidate_words(&candidate, &tail_right),
        [ONE, NEG_ZERO, 1, 0x807f_ffff]
    );
    prefix.accept(candidate, 1).unwrap();
    assert!(matches!(prefix.accept(old_b, 1), Err(Error::Stale(_))));
    assert!(matches!(
        prefix.apply(&stale_winner, &stale_read),
        Err(Error::Stale(_))
    ));
    let first_fields = prefix.fields().keys().copied().collect::<Vec<_>>();
    let candidate = prefix.apply(&b, &second).unwrap();
    record_transition(&mut receipt, "second", prefix.manifest(), &candidate, &b);
    assert_eq!(
        candidate_words(&candidate, &tail_left),
        [6.0, 7.0, 8.0, 9.0].map(bits)
    );
    assert_eq!(
        candidate_words(&candidate, &tail_right),
        [ONE, NEG_ZERO, 1, 0x807f_ffff]
    );
    assert!(
        first_fields
            .iter()
            .all(|d| !candidate.fields().contains_key(d))
    );
    prefix.accept(candidate, 1).unwrap();
    assert_eq!(receipt, include_str!("fixtures/copy_prefixes.txt"));
    assert_eq!(prefix.accepted_writes().len(), 8);
    assert_eq!(
        prefix.usage().charge,
        Charge {
            destinations: 8,
            sources: 6,
            config: 0,
            bytes: 3_998_080,
        }
    );
    assert_eq!(h.pin.store().current().unwrap(), Some(h.context.anchor));
}

#[test]
fn digest_cancellation_keeps_charges_and_full_undo_requires_new_anchor() {
    let h = Harness::new(&[(0, 0, ONE), (0, 65536, bits(2.0))]);
    let a = rect(0, (0, 1), (0, 1));
    let b = rect(0, (4096, 4097), (0, 1));
    let first = payload(Kind::Replace, vec![replace(a.clone(), vec![bits(2.0)])]);
    let second = payload(Kind::Replace, vec![replace(b.clone(), vec![ONE])]);
    let undo = payload(Kind::Replace, vec![copy(a.clone(), b.clone()), copy(b, a)]);
    let l = test_limits();
    let mut locks = h.locks(l);
    let first_winner = h.admit(&mut locks, &first, &l);
    let second_winner = h.admit(&mut locks, &second, &l);
    assert!(locks.admit(h.checked(&undo, &l)).unwrap().is_none());
    let stale_undo = h.admit(&mut h.locks(l), &undo, &l);
    let mut prefix = h.prefix(l);
    let mut receipt = String::new();
    record_hash(&mut receipt, "parent", prefix.manifest());
    let candidate = prefix.apply(&first_winner, &first).unwrap();
    record_transition(
        &mut receipt,
        "first",
        prefix.manifest(),
        &candidate,
        &first_winner,
    );
    assert!(candidate.fields().is_empty());
    prefix.accept(candidate, 1).unwrap();
    let candidate = prefix.apply(&second_winner, &second).unwrap();
    record_transition(
        &mut receipt,
        "second",
        prefix.manifest(),
        &candidate,
        &second_winner,
    );
    prefix.accept(candidate, 1).unwrap();
    assert_eq!(prefix.manifest().fields(), h.pin.manifest().fields());
    assert_ne!(
        prefix.manifest().model_hash(),
        h.pin.manifest().model_hash()
    );
    assert!(prefix.fields().is_empty());
    assert_eq!(
        prefix.usage().charge,
        Charge {
            destinations: 2,
            sources: 0,
            config: 0,
            bytes: 1_048_576,
        }
    );
    assert!(matches!(
        prefix.apply(&stale_undo, &undo),
        Err(Error::Stale(_))
    ));

    // Swapping the contents of two logical addresses leaves no patch traffic,
    // but neither accepted transition's charge can cancel the other.
    let swapped = Release {
        block_id: [8; 32],
        point: Point {
            height: prefix.inclusion_height(),
            model: prefix.manifest().model_hash(),
        },
        ..h.context.anchor
    };
    let patch = Patch::build(
        h.context.anchor,
        swapped,
        h.pin.manifest(),
        prefix.manifest().clone(),
    )
    .unwrap();
    assert!(patch.missing().is_empty());
    assert_eq!(patch.raw_bytes(), 0);

    let store = h.pin.store();
    store
        .publish(&swapped, prefix.manifest(), |_| Ok(()))
        .unwrap();
    let pin = store.pin(&swapped, |_| Ok(())).unwrap();
    let context = trial_context(swapped, h.context.rules, 0);
    let mut next =
        Prefix::new(&pin, context, context.first_inclusion, l, prefix.minimum()).unwrap();
    assert!(matches!(
        next.apply(&stale_undo, &undo),
        Err(Error::Stale(_))
    ));
    let checked = undo
        .declaration(swapped.point.height, &l)
        .unwrap()
        .check(&pin, context, &l)
        .unwrap();
    let winner = AdmissionLocks::new(context, l)
        .unwrap()
        .admit(checked)
        .unwrap()
        .unwrap();
    let candidate = next.apply(&winner, &undo).unwrap();
    record_transition(&mut receipt, "undo", next.manifest(), &candidate, &winner);
    assert_eq!(candidate.manifest(), h.pin.manifest());
    assert!(candidate.fields().is_empty());
    next.accept(candidate, 1).unwrap();
    assert_eq!(receipt, include_str!("fixtures/copy_undo.txt"));
    assert_eq!(next.usage().charge.positions().unwrap(), 4);
    assert_eq!(next.usage().charge.bytes, 1_572_864);
    assert_eq!(
        next.manifest().encode().unwrap(),
        h.pin.manifest().encode().unwrap()
    );
    assert_eq!(store.current().unwrap(), Some(swapped));

    let restored = Release {
        block_id: [9; 32],
        point: Point {
            height: next.inclusion_height(),
            model: next.manifest().model_hash(),
        },
        ..swapped
    };
    let patch = Patch::build(swapped, restored, pin.manifest(), next.manifest().clone()).unwrap();
    assert!(patch.missing().is_empty());
    assert_eq!(patch.raw_bytes(), 0);
    store
        .publish(&restored, next.manifest(), |_| Ok(()))
        .unwrap();
    let restored_pin = store.pin(&restored, |_| Ok(())).unwrap();
    let restored_context = trial_context(restored, context.rules, 0);
    let restored_prefix = Prefix::new(
        &restored_pin,
        restored_context,
        restored_context.first_inclusion,
        l,
        next.minimum(),
    )
    .unwrap();
    // Returning to the original model bytes does not revive its reservations.
    assert_eq!(restored_prefix.manifest(), h.pin.manifest());
    assert!(matches!(
        restored_prefix.apply(&first_winner, &first),
        Err(Error::Stale(_))
    ));
    assert!(restored_prefix.accepted_writes().is_empty());
    assert_eq!(restored_prefix.usage(), PrefixUsage::default());
}

#[test]
fn charge_plan_counts_old_and_new_lengths_and_post_structure_reads() {
    let before = Manifest::genesis(Profile::NacreTiny).unwrap();
    let allocate = StructuralChange::Allocate(Block::Main(1), 12);
    let after = Manifest::zero(transition(before.config(), allocate).unwrap()).unwrap();
    let router = "layers.1.mlp.gate.weight";
    let expert = "layers.1.mlp.experts.12.gate_proj.weight";
    let ordinal = |name| {
        after
            .tensors()
            .iter()
            .position(|t| t.name() == name)
            .unwrap() as u32
    };
    let mut source = rect(ordinal(router), (12, 13), (0, 16));
    source.slot = Some(12);
    let mut dest = rect(ordinal(expert), (0, 1), (0, 16));
    dest.slot = Some(12);
    // Three added 16x16 matrices, a router growing from 12 to 13 rows,
    // and a bias growing from 12 to 13 words. R charges the new router
    // length even though it also belongs to D. The ordinary destination
    // is already covered by the structural addition and is counted once.
    let transition_bytes = 3 * 16 * 16 * 4 + (12 + 13) * 16 * 4 + (12 + 13) * 4;
    let limits = BudgetLimits {
        positions: 7,
        bytes: transition_bytes + 13 * 16 * 4,
    };
    let plan = ChargePlan::preflight_edit(
        &before,
        &after,
        Some(allocate),
        std::slice::from_ref(&dest),
        std::slice::from_ref(&source),
        limits,
    )
    .unwrap();
    let expected = [
        ("layers.1.mlp.experts.12.down_proj.weight", 0),
        (expert, 0),
        ("layers.1.mlp.experts.12.up_proj.weight", 0),
        ("layers.1.mlp.gate.e_score_correction_bias", 0),
        (router, 0),
    ];
    assert_eq!(plan.destination_addresses().collect::<Vec<_>>(), expected);
    assert_eq!(plan.source_addresses().collect::<Vec<_>>(), [(router, 0)]);
    assert_eq!(
        plan.verify(&before, &after, &after).unwrap(),
        Charge {
            destinations: 5,
            sources: 1,
            config: 1,
            bytes: 5604,
        }
    );
    for too_small in [
        BudgetLimits {
            positions: limits.positions - 1,
            ..limits
        },
        BudgetLimits {
            bytes: limits.bytes - 1,
            ..limits
        },
    ] {
        assert!(
            ChargePlan::preflight_edit(
                &before,
                &after,
                Some(allocate),
                std::slice::from_ref(&dest),
                std::slice::from_ref(&source),
                too_small,
            )
            .is_err()
        );
    }
    let release = StructuralChange::Release(Block::Main(1), 12);
    let restored = Manifest::zero(transition(after.config(), release).unwrap()).unwrap();
    assert_eq!(restored, before);
    let plan = ChargePlan::preflight_edit(
        &after,
        &restored,
        Some(release),
        &[],
        &[],
        BudgetLimits::default(),
    )
    .unwrap();
    assert_eq!(plan.destination_addresses().collect::<Vec<_>>(), expected);
    assert_eq!(
        plan.verify(&after, &restored, &restored).unwrap(),
        Charge {
            destinations: 5,
            sources: 0,
            config: 1,
            bytes: 4772,
        }
    );
}

#[test]
fn admission_is_atomic_and_compatible_reads_coexist() {
    let h = Harness::new(&[
        (NORM, 6, bits(6.0)),
        (NORM, 7, bits(7.0)),
        (NORM, 8, bits(8.0)),
    ]);
    let limits = test_limits();
    let a = payload(Kind::Replace, vec![copy(norm(6, 8), norm(0, 2))]);
    let b = payload(Kind::Replace, vec![copy(norm(7, 9), norm(2, 4))]);
    let loser = payload(
        Kind::Merge,
        vec![
            replace(norm(7, 8), vec![ONE]),
            replace(norm(12, 13), vec![ONE]),
        ],
    );
    let d = replace_norm(12, ONE);
    let read_conflict = payload(Kind::Replace, vec![copy(norm(0, 1), norm(14, 15))]);
    let mut locks = h.locks(limits);
    let a_winner = h.admit(&mut locks, &a, &limits);
    let b_winner = h.admit(&mut locks, &b, &limits);
    assert!(!a_winner.checked().conflicts(b_winner.checked()));
    assert!(locks.admit(h.checked(&loser, &limits)).unwrap().is_none());
    let d_winner = h.admit(&mut locks, &d, &limits); // losing reservation acquired no locks
    assert!(
        locks
            .admit(h.checked(&read_conflict, &limits))
            .unwrap()
            .is_none()
    );
    assert_eq!(locks.len(), 3);
    assert_eq!(locks.uses(), 5);
    let mut prefix = h.prefix(limits);
    let candidate_a = prefix.apply(&a_winner, &a).unwrap();
    let stale_b = prefix.apply(&b_winner, &b).unwrap();
    prefix.accept(candidate_a, 1).unwrap();
    assert!(matches!(prefix.accept(stale_b, 1), Err(Error::Stale(_))));
    let candidate_b = prefix.apply(&b_winner, &b).unwrap();
    prefix.accept(candidate_b, 1).unwrap();
    let candidate_d = prefix.apply(&d_winner, &d).unwrap();
    prefix.accept(candidate_d, 1).unwrap();
    assert_eq!(
        prefix_words(&prefix, &norm(0, 4)),
        vec![bits(6.0), bits(7.0), bits(7.0), bits(8.0)]
    );
    assert_eq!(prefix_words(&prefix, &norm(12, 13)), vec![ONE]);
    assert_eq!(prefix.usage().charge.positions().unwrap(), 5);
    // Omission, success, or dropping a winner's token does not free its admission locks.
    assert!(locks.admit(h.checked(&loser, &limits)).unwrap().is_none());
    assert!(
        locks
            .admit(h.checked(&read_conflict, &limits))
            .unwrap()
            .is_none()
    );
}

#[test]
fn declaration_independently_rejects_bad_regions_and_dependencies() {
    let h = Harness::new(&[]);
    let l = test_limits();
    let overlap = payload(Kind::Merge, vec![zero(norm(0, 3)), zero(norm(2, 4))]);
    assert!(
        overlap
            .declaration(7, &l)
            .unwrap()
            .check(&h.pin, h.context, &l)
            .is_err()
    );
    let duplicate = payload(Kind::Merge, vec![zero(norm(0, 2)), zero(norm(0, 2))]);
    assert!(duplicate.declaration(7, &l).is_err());
    let mut bad = replace_norm(0, ONE).declaration(7, &l).unwrap();
    bad.uses[0].expected = 6;
    assert!(matches!(
        bad.check(&h.pin, h.context, &l),
        Err(Error::Stale(_))
    ));
    bad.uses[0].expected = 7;
    bad.uses[0].region = norm(16, 17);
    assert!(bad.check(&h.pin, h.context, &l).is_err());
    bad.uses[0].region = norm(0, 1);
    bad.uses[0].region.slot = Some(0);
    assert!(bad.check(&h.pin, h.context, &l).is_err());
    bad.uses[0].region = rect(NORM, (0, 1), (0, 1));
    assert!(bad.check(&h.pin, h.context, &l).is_err());
    bad.uses[0].region = vector(u32::MAX, 0, 1);
    assert!(bad.check(&h.pin, h.context, &l).is_err());
    let source_without_fit = Declaration {
        rebase: false,
        layout_version: 7,
        changes: Vec::new(),
        uses: vec![
            Use {
                mode: Mode::Read,
                region: rect(0, (0, 1), (0, 2)),
                expected: 7,
            },
            Use {
                mode: Mode::Write,
                region: norm(0, 2),
                expected: 7,
            },
        ],
    };
    assert!(source_without_fit.check(&h.pin, h.context, &l).is_err());
    let l = Limits { cells: 2, ..l };
    let too_many = payload(Kind::Merge, vec![zero(norm(0, 2)), zero(norm(2, 3))]);
    let declaration = too_many.declaration(7, &test_limits()).unwrap();
    assert!(declaration.check(&h.pin, h.context, &l).is_err());
    let l = Limits {
        operations: 1,
        ..test_limits()
    };
    assert!(declaration.check(&h.pin, h.context, &l).is_err());
}

#[test]
fn retry_requires_a_new_anchor_even_when_the_model_is_unchanged() {
    let h = Harness::new(&[]);
    let l = test_limits();
    let minimum = h.pin.manifest().stats().parameters;
    let edit = payload(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Mtp,
                slot: u32::MAX,
            },
            replace(rect(0, (0, 1), (0, 1)), vec![ONE]),
        ],
    );
    let old = h.admit(&mut h.locks(l), &edit, &l);
    let anchor = Release {
        block_id: [5; 32],
        point: Point {
            height: h.context.last_inclusion,
            ..h.context.anchor.point
        },
        ..h.context.anchor
    };
    let store = h.pin.store();
    store
        .publish(&anchor, h.pin.manifest(), |_| Ok(()))
        .unwrap();
    let pin = store.pin(&anchor, |_| Ok(())).unwrap();
    let retry = trial_context(anchor, h.context.rules, 1);
    assert_eq!(pin.manifest(), h.pin.manifest());
    assert_eq!(
        (retry.start, retry.first_inclusion, retry.last_inclusion),
        (26, 33, 43)
    );
    let mut locks = AdmissionLocks::new(retry, l).unwrap();
    assert!(matches!(
        locks.can_admit(old.checked()),
        Err(Error::Stale(_))
    ));
    let stale = old.checked().declaration();
    assert!(matches!(
        stale.check(&pin, retry, &l),
        Err(Error::Stale("layout version"))
    ));
    let mut partial = stale.clone();
    partial.layout_version = 25;
    assert!(matches!(
        partial.check(&pin, retry, &l),
        Err(Error::Stale("region version"))
    ));

    let fresh = edit.declaration(25, &l).unwrap();
    assert_ne!(fresh.id(&l).unwrap(), stale.id(&l).unwrap());
    assert!(fresh.check(&h.pin, retry, &l).is_err());
    let wrong_start = TrialContext { start: 27, ..retry };
    assert!(fresh.check(&pin, wrong_start, &l).is_err());
    assert!(AdmissionLocks::new(wrong_start, l).is_err());
    let winner = locks
        .admit(fresh.check(&pin, retry, &l).unwrap())
        .unwrap()
        .unwrap();
    for height in [26, 32, 44] {
        assert!(Prefix::new(&pin, retry, height, l, minimum).is_err());
    }
    // Both ends of f..b use the same declaration and the same A, even though
    // the immediate parent of the carrying block has advanced.
    let mut after = None;
    for height in [33, 43] {
        let mut prefix = Prefix::new(&pin, retry, height, l, minimum).unwrap();
        assert_eq!(prefix.inclusion_height(), height);
        assert_eq!(prefix.context().anchor, anchor);
        assert!(matches!(prefix.apply(&old, &edit), Err(Error::Stale(_))));
        assert!(
            edit.declaration(height - 1, &l)
                .unwrap()
                .check(&pin, retry, &l)
                .is_err()
        );
        prefix
            .accept(prefix.apply(&winner, &edit).unwrap(), GROWTH_PAID)
            .unwrap();
        let model = prefix.manifest().model_hash();
        assert_eq!(*after.get_or_insert(model), model);
    }
}

#[test]
fn exact_anchor_rules_trial_and_prior_bit_identical_writes() {
    let h = Harness::new(&[(NORM, 0, ONE)]);
    let l = test_limits();
    let a = payload(
        Kind::Merge,
        vec![
            replace(norm(0, 1), vec![ONE]),
            replace(norm(1, 2), vec![ONE]),
        ],
    );
    let b = payload(Kind::Replace, vec![copy(norm(0, 1), norm(3, 4))]);
    let d = a.declaration(7, &l).unwrap();
    let other_anchor = TrialContext {
        anchor: Release {
            block_id: [9; 32],
            ..h.context.anchor
        },
        ..h.context
    };
    assert!(matches!(
        d.check(&h.pin, other_anchor, &l),
        Err(Error::Stale(_))
    ));
    let other_trial = TrialContext {
        trial: h.context.trial + 1,
        ..h.context
    };
    let other_rules = TrialContext {
        rules: [8; 32],
        ..h.context
    };
    let mut locks = h.locks(l);
    for context in [other_trial, other_rules] {
        let checked = d.check(&h.pin, context, &l).unwrap();
        assert!(matches!(locks.admit(checked.clone()), Err(Error::Stale(_))));
        let admitted = AdmissionLocks::new(context, l)
            .unwrap()
            .admit(checked)
            .unwrap()
            .unwrap();
        assert!(matches!(
            h.prefix(l).apply(&admitted, &a),
            Err(Error::Stale(_))
        ));
    }
    let a_winner = h.admit(&mut locks, &a, &l);
    let mut prefix = h.prefix(l);
    let candidate = prefix.apply(&a_winner, &a).unwrap();
    prefix.accept(candidate, 1).unwrap();
    assert_eq!(prefix_words(&prefix, &norm(0, 1)), vec![ONE]);
    let checked = h.checked(&b, &l);
    assert!(matches!(
        checked.rebind(prefix.manifest(), prefix.accepted_writes()),
        Err(Error::Stale(_))
    ));
    // Even an identical model hash cannot erase logical accepted write history.
    assert!(matches!(
        checked.rebind(h.pin.manifest(), prefix.accepted_writes()),
        Err(Error::Stale(_))
    ));
    // Inclusion independently defends against stale dependencies if supplied a
    // token from a separately reconstructed lock manager.
    let b_winner = h.admit(&mut h.locks(l), &b, &l);
    assert!(matches!(prefix.apply(&b_winner, &b), Err(Error::Stale(_))));
}

#[test]
fn logical_binding_re_resolves_shifted_ordinal_and_rejects_changed_shape() {
    let h = Harness::new(&[]);
    let l = test_limits();
    let checked = h.checked(&replace_norm(0, ONE), &l);
    let grown =
        Manifest::zero(transition(h.pin.manifest().config(), StructuralChange::AddLayer).unwrap())
            .unwrap();
    let rebound = checked.rebind(&grown, &[]).unwrap();
    assert_ne!(rebound[0].tensor_id, u64::from(NORM));
    assert_eq!(rebound[0].resolve(&grown).unwrap().name, "norm.weight");
    let name = "layers.0.mlp.gate_proj.weight";
    let ordinal = h
        .pin
        .manifest()
        .tensors()
        .iter()
        .position(|t| t.name() == name)
        .unwrap() as u32;
    let edit = payload(Kind::Replace, vec![zero(rect(ordinal, (0, 1), (0, 1)))]);
    let checked = h.checked(&edit, &l);
    let widened = Manifest::zero(
        transition(
            h.pin.manifest().config(),
            StructuralChange::Widen(Block::Main(0), 64),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        checked.rebind(&widened, &[]),
        Err(Error::Stale(_))
    ));
}

#[test]
fn unused_or_extra_reads_and_operations_fail_reveal() {
    let h = Harness::new(&[]);
    let l = test_limits();
    let wanted = replace_norm(0, ONE);
    let mut declaration = wanted.declaration(7, &l).unwrap();
    declaration.uses.insert(
        0,
        Use {
            mode: Mode::Read,
            region: norm(4, 5),
            expected: 7,
        },
    );
    let checked = declaration.check(&h.pin, h.context, &l).unwrap();
    let winner = h.locks(l).admit(checked).unwrap().unwrap();
    assert!(h.prefix(l).apply(&winner, &wanted).is_err());
    let winner = h.admit(&mut h.locks(l), &wanted, &l);
    let extra_read = payload(Kind::Replace, vec![copy(norm(4, 5), norm(0, 1))]);
    assert!(h.prefix(l).apply(&winner, &extra_read).is_err());
    let extra_write = payload(
        Kind::Merge,
        vec![
            replace(norm(0, 1), vec![ONE]),
            replace(norm(1, 2), vec![ONE]),
        ],
    );
    assert!(h.prefix(l).apply(&winner, &extra_write).is_err());
}

#[test]
fn rank_add_uses_local_matrix_order_across_chunks() {
    // Tiny's 16-wide embedding rows 4095 and 4096 lie either side of a chunk boundary.
    let region = rect(0, (4095, 4097), (14, 16));
    let h = Harness::new(&[
        (0, 4095 * 16 + 14, bits(0.5)),
        (0, 4095 * 16 + 15, bits(-1.0)),
        (0, 4096 * 16 + 14, bits(0.25)),
        (0, 4096 * 16 + 15, NEG_ZERO),
    ]);
    let l = test_limits();
    let edit = payload(
        Kind::Refine,
        vec![Op::LowRankAdd {
            dst: region.clone(),
            rank: 2,
            left: vec![ONE, bits(2.0), bits(-1.0), bits(0.5)],
            right: vec![bits(0.5), bits(-0.25), bits(0.75), bits(0.5)],
            scale: bits(0.5),
        }],
    );
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    let candidate = h.prefix(l).apply(&winner, &edit).unwrap();
    assert_eq!(
        candidate_words(&candidate, &region),
        vec![bits(1.5), bits(-0.625), bits(0.1875), bits(0.25)]
    );
    assert_eq!(candidate.usage().products, 8);
    assert_eq!(candidate.usage().values, 9);
    assert_eq!(
        candidate.charge(),
        Charge {
            destinations: 2,
            sources: 0,
            config: 0,
            bytes: 1_048_576
        }
    );
}

#[test]
fn rank_add_separate_rounding_and_negative_zero_reach_the_manifest() {
    let h = Harness::new(&[(0, 0, bits(-1.0)), (0, 2, ONE)]);
    let l = test_limits();
    let edit = payload(
        Kind::Merge,
        vec![
            Op::LowRankAdd {
                dst: rect(0, (0, 1), (0, 1)),
                rank: 3,
                left: vec![ONE, bits(-2f32.powi(-23)), bits(2f32.powi(-46))],
                right: vec![ONE; 3],
                scale: 0x3f80_0001,
            },
            Op::LowRankAdd {
                dst: rect(0, (0, 1), (1, 2)),
                rank: 1,
                left: vec![0x8000_0001],
                right: vec![ONE],
                scale: bits(0.5),
            },
            Op::LowRankAdd {
                dst: rect(0, (0, 1), (2, 3)),
                rank: 2,
                left: vec![0x7f7f_ffff, 0xff7f_ffff],
                right: vec![0x7f7f_ffff; 2],
                scale: 0x7f7f_ffff,
            },
        ],
    );
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    let candidate = h.prefix(l).apply(&winner, &edit).unwrap();
    // The first cell is exactly +0 under separate RN64 steps. A fused final
    // operation would produce 2^-69. The second rounds to negative zero.
    // The third uses legal large factors whose finite products cancel.
    assert_eq!(
        candidate_words(&candidate, &rect(0, (0, 1), (0, 3))),
        vec![0, NEG_ZERO, ONE]
    );
}

#[test]
fn tiled_vocabulary_copy_preserves_logical_order_and_physical_charge() {
    let config = Config::nacre();
    let width = config.h as u128;
    let init = [
        (0, 254 * width + 253, bits(2.0)),
        (0, 255 * width + 254, bits(3.0)),
        (0, 255 * width + 255, NEG_ZERO),
        (0, 255 * width + 256, 1),
        (0, 256 * width + 255, 0x807f_ffff),
        (0, 256 * width + 256, ONE),
    ];
    let h = Harness::with_config(config, &init);
    let head = h
        .pin
        .manifest()
        .tensors()
        .iter()
        .position(|t| t.name() == "lm_head.weight")
        .unwrap() as u32;
    let src = rect(0, (255, 257), (255, 257));
    let dst = rect(head, (255, 257), (255, 257));
    let extra_src = rect(0, (254, 256), (253, 255));
    let extra_dst = rect(head, (254, 256), (253, 255));
    let l = test_limits();
    let edit = payload(
        Kind::Merge,
        vec![
            copy(src.clone(), dst.clone()),
            copy(extra_src, extra_dst.clone()),
        ],
    );
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    let prefix = h.prefix(l);
    let candidate = prefix.apply(&winner, &edit).unwrap();
    assert_eq!(
        candidate.charge(),
        Charge {
            destinations: 4,
            sources: 4,
            config: 0,
            bytes: 3_145_728
        }
    );
    let expected = vec![NEG_ZERO, 1, 0x807f_ffff, ONE];
    assert_eq!(candidate_words(&candidate, &src), expected);
    assert_eq!(candidate_words(&candidate, &dst), expected);
    assert_eq!(
        candidate_words(&candidate, &extra_dst),
        [bits(2.0), 0, 0, bits(3.0)]
    );
    assert!(candidate.fields().is_empty()); // each copied physical field reuses source content
    let mut receipt = String::new();
    record_hash(&mut receipt, "parent", prefix.manifest());
    record_transition(&mut receipt, "copy", prefix.manifest(), &candidate, &winner);
    assert_eq!(receipt, include_str!("fixtures/copy_tiled.txt"));
}

#[test]
fn kinds_zeros_and_weight_bounds() {
    let h = Harness::new(&[(NORM, 0, NEG_ZERO), (NORM, 1, ONE)]);
    let l = test_limits();
    let noop = replace_norm(0, NEG_ZERO);
    let winner = h.admit(&mut h.locks(l), &noop, &l);
    assert!(h.prefix(l).apply(&winner, &noop).is_err());
    for (index, word) in [(0, 0), (1, bits(2.0))] {
        let add = payload(Kind::Add, vec![replace(norm(index, index + 1), vec![word])]);
        let winner = h.admit(&mut h.locks(l), &add, &l);
        assert!(h.prefix(l).apply(&winner, &add).is_err());
    }
    let signed = replace_norm(0, 0);
    let winner = h.admit(&mut h.locks(l), &signed, &l);
    assert_ne!(
        h.prefix(l)
            .apply(&winner, &signed)
            .unwrap()
            .manifest()
            .model_hash(),
        h.pin.manifest().model_hash()
    );
    let add = payload(Kind::Add, vec![replace(norm(0, 1), vec![1])]);
    let winner = h.admit(&mut h.locks(l), &add, &l);
    assert_eq!(
        candidate_words(&h.prefix(l).apply(&winner, &add).unwrap(), &norm(0, 1)),
        vec![1]
    );
    for word in [
        0x4180_0001,
        0xc180_0001,
        0x7f80_0000,
        0xff80_0000,
        0x7fc0_0000,
    ] {
        assert!(replace_norm(0, word).encode(&l).is_err());
    }
    assert!(replace_norm(0, 0x4180_0000).encode(&l).is_ok());
    assert!(
        payload(Kind::Refine, vec![copy(norm(0, 1), norm(2, 3))])
            .encode(&l)
            .is_err()
    );
    assert!(
        payload(Kind::Replace, vec![rank_one(rect(0, (0, 1), (0, 1)), ONE)])
            .encode(&l)
            .is_err()
    );
    assert!(
        payload(Kind::Merge, vec![zero(norm(0, 1))])
            .encode(&l)
            .is_err()
    );
    assert!(
        payload(Kind::Prune, vec![zero(norm(0, 1))])
            .encode(&l)
            .is_err()
    );
}

#[test]
fn disabled_allocated_weights_are_mutable_and_slot_bindings_are_exact() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        panic!("expected MoE");
    };
    slots.last_mut().unwrap().enabled = false;
    let slot = slots.last().unwrap().id;
    let h = Harness::with_config(config, &[]);
    let name = format!("layers.1.mlp.experts.{slot}.gate_proj.weight");
    let ordinal = h
        .pin
        .manifest()
        .tensors()
        .iter()
        .position(|t| t.name() == name)
        .unwrap() as u32;
    let mut dst = rect(ordinal, (0, 1), (0, 1));
    dst.slot = Some(slot);
    let l = test_limits();
    let edit = payload(Kind::Replace, vec![replace(dst.clone(), vec![ONE])]);
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    let candidate = h.prefix(l).apply(&winner, &edit).unwrap();
    assert_eq!(candidate_words(&candidate, &dst), vec![ONE]);
    assert_eq!(candidate.manifest().config(), h.pin.manifest().config());
    let mut bad = edit.declaration(7, &l).unwrap();
    for slot in [None, Some(u32::MAX), Some(slot - 1)] {
        bad.uses[0].region.slot = slot;
        assert!(bad.check(&h.pin, h.context, &l).is_err());
    }
    let router = h
        .pin
        .manifest()
        .tensors()
        .iter()
        .position(|t| t.name() == "layers.1.mlp.gate.weight")
        .unwrap() as u32;
    let mut row = rect(router, (0, 1), (0, 1));
    row.slot = Some(slot);
    bad.uses[0].region = row;
    assert!(bad.check(&h.pin, h.context, &l).is_err());
    assert!(
        payload(Kind::Replace, vec![replace(dst, vec![0x4180_0001])])
            .encode(&l)
            .is_err()
    );
}

#[test]
fn late_invalid_output_and_full_block_rollback() {
    let h = Harness::new(&[]);
    let l = test_limits();
    let first = replace_norm(0, ONE);
    let late = payload(
        Kind::Merge,
        vec![
            replace(norm(1, 2), vec![ONE]),
            rank_one(rect(0, (0, 1), (0, 1)), bits(17.0)),
        ],
    );
    let mut locks = h.locks(l);
    let a = h.admit(&mut locks, &first, &l);
    let b = h.admit(&mut locks, &late, &l);
    let initial_hash = h.pin.manifest().model_hash();
    let mut prefix = h.prefix(l);
    let c = prefix.apply(&a, &first).unwrap();
    let target_hash = c.manifest().model_hash();
    let new_hash = *c.fields().keys().next().unwrap();
    // Quality rejection leaves absolutely no accepted changes.
    assert!(prefix.accept(c, 0).is_err());
    assert_eq!(prefix.manifest().model_hash(), initial_hash);
    assert!(prefix.accepted_writes().is_empty() && prefix.fields().is_empty());
    let c = prefix.apply(&a, &first).unwrap();
    prefix.accept(c, 1).unwrap();
    let old_usage = prefix.usage();
    let old_minimum = prefix.minimum();
    assert!(prefix.apply(&b, &late).is_err());
    assert_eq!(prefix.manifest().model_hash(), target_hash);
    assert_eq!(prefix.usage(), old_usage);
    assert_eq!(prefix.minimum(), old_minimum);
    assert_eq!(prefix_words(&prefix, &norm(0, 2)), vec![ONE, 0]);
    assert_eq!(prefix.accepted_writes().len(), 1);
    assert_eq!(h.pin.store().current().unwrap(), Some(h.context.anchor));
    assert!(!h.pin.store().manifest_path(target_hash).exists());
    assert!(!h.pin.store().chunk_path(new_hash).exists());
    drop(prefix);
    drop(locks);
    let replay = h.prefix(l);
    assert_eq!(replay.manifest().model_hash(), initial_hash);
    assert!(replay.fields().is_empty() && replay.accepted_writes().is_empty());
    assert_eq!(replay.usage(), PrefixUsage::default());
    assert_eq!(
        h.pin.store().read_manifest(initial_hash).unwrap(),
        *h.pin.manifest()
    );
}

#[test]
fn limits_apply_together_to_declared_and_selected_transitions() {
    let h = Harness::new(&[]);
    let l = Limits {
        chunks: BudgetLimits {
            positions: 1,
            bytes: 1_048_576,
        },
        ..test_limits()
    };
    let a = replace_norm(0, ONE);
    let b = replace_norm(1, ONE);
    let mut locks = h.locks(l);
    let a_winner = h.admit(&mut locks, &a, &l);
    let b_winner = h.admit(&mut locks, &b, &l);
    let copy = payload(Kind::Replace, vec![copy(norm(4, 5), norm(6, 7))]);
    assert!(
        copy.declaration(7, &l)
            .unwrap()
            .check(&h.pin, h.context, &l)
            .is_err()
    );
    let mut prefix = h.prefix(l);
    let first = prefix.apply(&a_winner, &a).unwrap();
    prefix.accept(first, 1).unwrap();
    assert!(prefix.apply(&b_winner, &b).is_err());
    assert_eq!(prefix.usage().charge.positions().unwrap(), 1);
    let l = Limits {
        block_products: 1,
        ..test_limits()
    };
    let a = payload(Kind::Refine, vec![rank_one(rect(0, (0, 1), (0, 1)), ONE)]);
    let b = payload(Kind::Refine, vec![rank_one(rect(0, (0, 1), (1, 2)), ONE)]);
    let mut locks = h.locks(l);
    let a_winner = h.admit(&mut locks, &a, &l);
    let b_winner = h.admit(&mut locks, &b, &l);
    let mut prefix = h.prefix(l);
    let first = prefix.apply(&a_winner, &a).unwrap();
    prefix.accept(first, 1).unwrap();
    assert!(matches!(
        prefix.apply(&b_winner, &b),
        Err(Error::Limit("block products"))
    ));
    assert_eq!(prefix.usage().products, 1);
    let l = Limits {
        chunks: BudgetLimits {
            positions: 4096,
            bytes: 1_048_576,
        },
        ..test_limits()
    };
    let two_chunks = payload(Kind::Replace, vec![zero(rect(0, (0, 8192), (0, 16)))]);
    assert_eq!(h.checked(&two_chunks, &l).charge().bytes, 1_048_576);
    let third_chunk = payload(Kind::Replace, vec![zero(rect(0, (0, 8193), (0, 16)))]);
    assert!(
        third_chunk
            .declaration(7, &l)
            .unwrap()
            .check(&h.pin, h.context, &l)
            .is_err()
    );
}

#[test]
fn block_payload_and_raw_byte_boundaries() {
    let h = Harness::new(&[]);
    let default = test_limits();
    let cap = 1_048_576;
    let l = Limits {
        payload_bytes: cap,
        block_payload_bytes: cap,
        ..default
    };
    let mut large = payload(
        Kind::Replace,
        vec![replace(rect(0, (0, 16375), (0, 16)), vec![ONE; 262000])],
    );
    let unpadded = large.encode(&default).unwrap().len();
    let padding = cap as usize - unpadded - 1; // one extra byte for the settings count
    assert!((128..16_384).contains(&padding));
    large.recipe.settings.resize(padding, 0);
    let wire = large.encode(&l).unwrap();
    assert_eq!(wire.len() as u128, cap);
    assert_eq!(EditPayload::decode(&wire, &l).unwrap(), large);
    let mut oversized = large.clone();
    oversized.recipe.settings.push(0);
    assert!(oversized.encode(&l).is_err());
    assert!(EditPayload::decode(&oversized.encode(&default).unwrap(), &l).is_err());
    let b = replace_norm(0, ONE);
    let mut locks = h.locks(l);
    let a_winner = h.admit(&mut locks, &large, &l);
    let b_winner = h.admit(&mut locks, &b, &l);
    let mut prefix = h.prefix(l);
    let a = prefix.apply(&a_winner, &large).unwrap();
    prefix.accept(a, 1).unwrap();
    assert_eq!(prefix.usage().payload_bytes, cap);
    assert!(matches!(
        prefix.apply(&b_winner, &b),
        Err(Error::Limit("block payload bytes"))
    ));

    let l = Limits {
        chunks: BudgetLimits {
            positions: 4096,
            bytes: cap,
        },
        ..default
    };
    let large = payload(
        Kind::Replace,
        vec![replace(rect(0, (0, 8192), (0, 16)), vec![ONE; 131072])],
    );
    let mut locks = h.locks(l);
    let a_winner = h.admit(&mut locks, &large, &l);
    let b_winner = h.admit(&mut locks, &b, &l);
    let mut prefix = h.prefix(l);
    let a = prefix.apply(&a_winner, &large).unwrap();
    prefix.accept(a, 1).unwrap();
    assert_eq!(prefix.usage().charge.bytes, cap);
    assert!(prefix.apply(&b_winner, &b).is_err());
    assert_eq!(prefix.usage().charge.bytes, cap);
}

#[test]
fn admission_and_block_count_limits_are_inclusive() {
    let h = Harness::new(&[(NORM, 0, ONE)]);
    let a = payload(Kind::Replace, vec![copy(norm(0, 1), norm(1, 2))]);
    let b = replace_norm(2, ONE);
    for l in [
        Limits {
            winners: 1,
            ..test_limits()
        },
        Limits {
            declared_uses: 2,
            ..test_limits()
        },
    ] {
        let mut locks = h.locks(l);
        h.admit(&mut locks, &a, &l);
        assert!(locks.admit(h.checked(&b, &l)).unwrap().is_none());
        assert_eq!(locks.len(), 1);
        assert_eq!(locks.uses(), 2);
    }
    let l = Limits {
        edits: 1,
        ..test_limits()
    };
    let mut locks = h.locks(l);
    let a_winner = h.admit(&mut locks, &a, &l);
    let b_winner = h.admit(&mut locks, &b, &l);
    let mut prefix = h.prefix(l);
    let a = prefix.apply(&a_winner, &a).unwrap();
    prefix.accept(a, 1).unwrap();
    assert_eq!(prefix.usage().edits, 1);
    assert!(matches!(
        prefix.apply(&b_winner, &b),
        Err(Error::Limit("block edits"))
    ));
}

#[test]
fn historical_minimum_and_quality_credit() {
    let first = prune_credit(10_000_000, 10_000_000 - 5_507_073, 1281).unwrap();
    assert_eq!(
        first,
        PruneCredit {
            saved_cells: 5_507_073,
            credit: 4299,
            minimum: 4_492_927
        }
    );
    assert_eq!(first.saved_cells - u128::from(first.credit) * 1281, 54);
    assert_eq!(
        credited_gain(0, 10_000_000, first.minimum, first.credit, 0).unwrap(),
        4299
    );
    assert_eq!(
        prune_credit(first.minimum, 10_000_000, 1281)
            .unwrap()
            .credit,
        0
    );
    assert_eq!(
        prune_credit(first.minimum, first.minimum, 1281)
            .unwrap()
            .credit,
        0
    );
    assert_eq!(
        prune_credit(1000, 215, 1281).unwrap(),
        PruneCredit {
            saved_cells: 785,
            credit: 0,
            minimum: 215
        }
    );
    assert!(credited_gain(-1, 1000, 215, 1, 0).is_err());
    assert!(credited_gain(0, 1000, 215, 0, 0).is_err());
    assert!(credited_gain(0, 1000, 1000, 1, 0).is_err());
    assert!(credited_gain(0, 1000, 1001, 0, 1).is_err());
    assert!(credited_gain(i64::MAX, 1000, 999, u64::MAX, 0).is_err());
    assert!(prune_credit(u128::MAX, 0, 1).is_err());
    assert_eq!(credited_gain(10, 1000, 1000, 0, 0).unwrap(), 10);
    // Below GrowthCells growth pays K = ceil(added / 5124) out of D + C.
    const GC: u128 = 549_913_472;
    assert_eq!(growth_charge(1000, 1000 + 5124, GC, 5124).unwrap(), 1);
    assert_eq!(growth_charge(1000, 1000 + 5125, GC, 5124).unwrap(), 2);
    assert_eq!(growth_charge(1000, 999, GC, 5124).unwrap(), 0);
    assert_eq!(credited_gain(10, 1000, 1000 + 5125, 0, 2).unwrap(), 8);
    assert!(matches!(
        credited_gain(2, 1000, 1000 + 5125, 0, 2),
        Err(Error::Invalid(UNPAID_GROWTH))
    ));
    assert!(growth_charge(0, u128::MAX, GC, 5124).is_err());
}

struct TraceFixture {
    payload: &'static [u8],
    declaration: &'static [u8],
    manifest: &'static [u8],
    ids: &'static [u8],
    fields: &'static [u8],
    context: &'static [u8],
}
const TRACE_0: TraceFixture = TraceFixture {
    payload: include_bytes!("fixtures/trace_0_payload.bin"),
    declaration: include_bytes!("fixtures/trace_0_declaration.bin"),
    manifest: include_bytes!("fixtures/trace_0_manifest.bin"),
    ids: include_bytes!("fixtures/trace_0_ids.bin"),
    fields: include_bytes!("fixtures/trace_0_fields.bin"),
    context: include_bytes!("fixtures/trace_0_context.bin"),
};
const TRACE_1: TraceFixture = TraceFixture {
    payload: include_bytes!("fixtures/trace_1_payload.bin"),
    declaration: include_bytes!("fixtures/trace_1_declaration.bin"),
    manifest: include_bytes!("fixtures/trace_1_manifest.bin"),
    ids: include_bytes!("fixtures/trace_1_ids.bin"),
    fields: include_bytes!("fixtures/trace_1_fields.bin"),
    context: include_bytes!("fixtures/trace_1_context.bin"),
};
const TRACE_RETRY: TraceFixture = TraceFixture {
    context: include_bytes!("fixtures/trace_retry_context.bin"),
    ..TRACE_0
};
fn trace_context(f: &TraceFixture) -> (TrialContext, Release, Hash) {
    // These archived v1 patch endpoints check the bytes of a transformation.
    // Use a separate block inclusion window for the edit itself.
    let context = trial_context(
        Release::decode(&f.context[..82]).unwrap(),
        f.context[164..196].try_into().unwrap(),
        u64::from_le_bytes(f.context[196..204].try_into().unwrap()),
    );
    (
        context,
        Release::decode(&f.context[82..164]).unwrap(),
        f.context[204..].try_into().unwrap(),
    )
}
fn actual_trace_payload(channel: u32) -> EditPayload {
    let mut edit = payload(
        Kind::Replace,
        vec![
            replace(
                rect(0, (channel, channel + 1), (channel, channel + 1)),
                vec![ONE],
            ),
            replace(norm(channel, channel + 1), vec![ONE]),
            replace(
                rect(219, (channel, channel + 1), (channel, channel + 1)),
                vec![ONE],
            ),
        ],
    );
    edit.recipe = Recipe {
        method: "unit-diagonal".into(),
        settings: channel.to_le_bytes().to_vec(),
        contributor: Origin::Script {
            builder_id: "t1-test-only".into(),
        },
        ..recipe()
    };
    edit
}
fn verify_trace(store: &Store, fixture: &TraceFixture, channel: u32) -> (Prefix, Release) {
    let (context, target, patch_id) = trace_context(fixture);
    let pin = store.pin(&context.anchor, |_| Ok(())).unwrap();
    let l = test_limits();
    let edit = actual_trace_payload(channel);
    // The archived payload and declaration retain their original IDs. Apply
    // the same operation through the current edit wire format.
    use nacre_codec::{HashContext, h};
    assert_eq!(
        h(HashContext::EditPayload, fixture.payload),
        fixture.ids[..32]
    );
    assert_eq!(
        h(HashContext::EditDeclaration, fixture.declaration),
        fixture.ids[32..64]
    );
    let wire = edit.encode(&l).unwrap();
    assert_eq!(EditPayload::decode(&wire, &l).unwrap(), edit);
    let declaration = edit.declaration(context.anchor.point.height, &l).unwrap();
    assert_eq!(
        Declaration::decode(&declaration.encode(&l).unwrap(), &l).unwrap(),
        declaration
    );
    let checked = declaration.check(&pin, context, &l).unwrap();
    let mut locks = AdmissionLocks::new(context, l).unwrap();
    let winner = locks.admit(checked.clone()).unwrap().unwrap();
    assert!(locks.admit(checked).unwrap().is_none());
    let mut prefix = Prefix::new(
        &pin,
        context,
        context.first_inclusion,
        l,
        pin.manifest().stats().parameters,
    )
    .unwrap();
    let candidate = prefix.apply(&winner, &edit).unwrap();
    assert_eq!(candidate.manifest().encode().unwrap(), fixture.manifest);
    assert_eq!(candidate.manifest().model_hash(), fixture.ids[64..]);
    assert_eq!(candidate.manifest().model_hash(), target.point.model);
    assert_eq!(
        candidate.usage(),
        PayloadUsage {
            operations: 3,
            destination_cells: 3,
            values: 3,
            products: 0,
            bytes: 167,
            ..PayloadUsage::default()
        }
    );
    assert_eq!(
        candidate.charge(),
        Charge {
            destinations: 3,
            sources: 0,
            config: 0,
            bytes: 1_048_704
        }
    );
    let expected_fields = fixture
        .fields
        .as_chunks::<36>()
        .0
        .iter()
        .map(|x| {
            let digest: Hash = x[..32].try_into().unwrap();
            let length = u32::from_le_bytes(x[32..].try_into().unwrap()) as usize;
            (digest, length)
        })
        .collect::<BTreeMap<_, _>>();
    let actual = candidate
        .fields()
        .iter()
        .map(|(d, b)| {
            assert_eq!(chunk_hash(b).unwrap(), *d);
            (*d, b.len())
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(expected_fields, actual);
    let patch = Patch::build(
        context.anchor,
        target,
        pin.manifest(),
        candidate.manifest().clone(),
    )
    .unwrap();
    assert_eq!(patch.id(), patch_id);
    assert_eq!(patch.raw_bytes(), 262_208);
    assert_eq!(
        patch.missing(),
        expected_fields.keys().copied().collect::<Vec<_>>()
    );
    prefix.accept(candidate, 1).unwrap();
    (prefix, target)
}

#[test]
fn reference_trace_records_manifests_and_patch_charges() {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let genesis = Manifest::genesis(Profile::NacreTiny).unwrap();
    let (context, _, _) = trace_context(&TRACE_0);
    assert_eq!(context.anchor.point.model, genesis.model_hash());
    store
        .publish(&context.anchor, &genesis, |_| Ok(()))
        .unwrap();
    let (first, target1) = verify_trace(&store, &TRACE_0, 0);
    for (hash, bytes) in first.fields() {
        assert_eq!(store.put_field(bytes).unwrap(), *hash);
    }
    store
        .publish(&target1, first.manifest(), |_| Ok(()))
        .unwrap();
    let (second, target2) = verify_trace(&store, &TRACE_1, 1);
    for (hash, bytes) in second.fields() {
        assert_eq!(store.put_field(bytes).unwrap(), *hash);
    }
    store
        .publish(&target2, second.manifest(), |_| Ok(()))
        .unwrap();
    assert_eq!(store.current().unwrap(), Some(target2));
    let (retry, retry_target) = verify_trace(&store, &TRACE_RETRY, 0);
    assert_eq!(retry.manifest().model_hash(), target1.point.model);
    assert_ne!(retry_target.block_id, target1.block_id);
    assert_eq!(store.current().unwrap(), Some(target2));
    assert_eq!(
        store.pin(&context.anchor, |_| Ok(())).unwrap().manifest(),
        &genesis
    );
}

#[test]
fn allocate_before_active_rows_and_freeze_the_initialized_copy() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        panic!()
    };
    for slot in slots.iter_mut() {
        slot.id += 10;
    }
    slots[2].enabled = false;
    let original_slots = slots.clone();
    let router = "layers.1.mlp.gate.weight";
    let bias = "layers.1.mlp.gate.e_score_correction_bias";
    let old_expert = "layers.1.mlp.experts.10.gate_proj.weight";
    let shared = "layers.1.mlp.shared_experts.down_proj.weight";
    let gate = "layers.1.mlp.experts.0.gate_proj.weight";
    let up = "layers.1.mlp.experts.0.up_proj.weight";
    let h = seeded(
        config,
        &[
            (router, 0, NEG_ZERO),
            (router, 1, bits(2.0)),
            (router, 16, bits(3.0)),
            (bias, 0, NEG_ZERO),
            (bias, 1, bits(4.0)),
            (old_expert, 0, bits(5.0)),
            (shared, 0, NEG_ZERO),
        ],
    );
    let before = h.pin.manifest();
    let cfg = transition(
        before.config(),
        StructuralChange::Allocate(Block::Main(1), 0),
    )
    .unwrap();
    let layout = ShapeMap::new(cfg.clone()).unwrap();
    let moved_source = named_region(&layout, router, Some(10), &[(1, 2), (0, 2)]);
    let new_source = named_region(&layout, router, Some(0), &[(0, 1), (0, 2)]);
    let new_gate = named_region(&layout, gate, Some(0), &[(0, 1), (0, 2)]);
    let new_up = named_region(&layout, up, Some(0), &[(0, 1), (0, 2)]);
    let edit = payload(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Main(1),
                slot: 0,
            },
            replace(moved_source.clone(), vec![bits(6.0), bits(7.0)]),
            copy(moved_source.clone(), new_gate.clone()),
            copy(new_source.clone(), new_up.clone()),
        ],
    );
    let l = test_limits();
    let mut prefix = h.prefix(l);
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    assert_eq!(winner.checked().structural_cells(), 785 + 2 * 12 * 17);
    assert_eq!(winner.checked().charge().config, 1);
    for row in [0, 1] {
        assert!(winner.checked().implicit_writes().any(|binding| {
            binding.name == router && binding.slot == Some(10) && binding.slot_row == Some(row)
        }));
    }
    let candidate = prefix.apply(&winner, &edit).unwrap();
    assert_eq!(candidate.manifest().config(), &cfg);
    let FeedForward::Moe { slots, .. } = &candidate.manifest().config().layers[1].feed_forward
    else {
        panic!()
    };
    assert_eq!(
        slots[0],
        nacre_model::ExpertSlot {
            id: 0,
            enabled: false
        }
    );
    assert_eq!(&slots[1..], &original_slots);
    assert_eq!(
        candidate_words(&candidate, &new_gate),
        [NEG_ZERO, bits(2.0)]
    );
    assert_eq!(candidate_words(&candidate, &new_up), [0, 0]);
    assert_eq!(candidate_words(&candidate, &new_source), [0, 0]);
    assert_eq!(
        candidate_words(&candidate, &moved_source),
        [bits(6.0), bits(7.0)]
    );
    for (name, slot, range, expected) in [
        (router, Some(11), vec![(2, 3), (0, 1)], bits(3.0)),
        (bias, Some(0), vec![(0, 1)], 0),
        (bias, Some(10), vec![(1, 2)], NEG_ZERO),
        (bias, Some(11), vec![(2, 3)], bits(4.0)),
        (old_expert, Some(10), vec![(0, 1), (0, 1)], bits(5.0)),
        (shared, None, vec![(0, 1), (0, 1)], NEG_ZERO),
    ] {
        let region = named_region(&layout, name, slot, &range);
        assert_eq!(candidate_words(&candidate, &region), [expected]);
    }
    let down = candidate
        .manifest()
        .tensor("layers.1.mlp.experts.0.down_proj.weight")
        .unwrap();
    assert_eq!(down.chunks(), &[zero_hash(256).unwrap()]);
    assert_eq!(prefix.manifest(), before);
    assert_eq!(prefix.minimum(), before.stats().parameters);
    // 785 added cells below GrowthCells cost K = ceil(785 / 5124) = 1, and
    // the same growth is never a standalone repair.
    assert_eq!(candidate.price().charge, 1);
    assert!(matches!(
        candidate.gain(1),
        Err(Error::Invalid(UNPAID_GROWTH))
    ));
    assert_eq!(candidate.gain(2).unwrap(), 1);
    let grown = prefix.apply(&winner, &edit).unwrap();
    assert!(matches!(
        prefix.accept_repair(grown, 0),
        Err(Error::Invalid(REPAIR_GROWTH))
    ));
    assert_eq!(prefix.accept(candidate, 4296).unwrap(), 4295);
    assert_eq!(prefix.minimum(), before.stats().parameters);
    assert_eq!(
        prefix.manifest().stats().parameters,
        before.stats().parameters + 785
    );
    assert_eq!(
        words(
            before,
            &named_region(before, router, Some(10), &[(0, 1), (0, 2)]),
            |digest| {
                let length = before.fields()[&digest];
                h.pin.store().read_field(digest, length).unwrap().into()
            }
        ),
        [NEG_ZERO, bits(2.0)]
    );
}

#[test]
fn release_disabled_rows_preserves_ids_and_flags_and_updates_minimum_only_on_acceptance() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.mtp.feed_forward else {
        panic!()
    };
    *slots = (0..11)
        .map(|row| nacre_model::ExpertSlot {
            id: 10 + 2 * row,
            enabled: row != 0 && row != 2,
        })
        .collect();
    let retained = slots[1..].to_vec();
    let router = "mtp.mlp.gate.weight";
    let bias = "mtp.mlp.gate.e_score_correction_bias";
    let expert = "mtp.mlp.experts.12.down_proj.weight";
    let h = seeded(
        config,
        &[
            (router, 0, ONE),
            (router, 16, NEG_ZERO),
            (router, 32, bits(5.0)),
            (bias, 1, NEG_ZERO),
            (bias, 2, bits(3.0)),
            (expert, 0, bits(4.0)),
        ],
    );
    let edit = payload(
        Kind::Prune,
        vec![Op::Zero {
            target: ZeroTarget::Release {
                layer: LayerRef::Mtp,
                slot: 10,
            },
        }],
    );
    let l = test_limits();
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    assert_eq!(winner.checked().destination_cells(), 0);
    assert_eq!(winner.checked().structural_cells(), 785 + 2 * 10 * 17);
    let mut prefix = h.prefix(l);
    let candidate = prefix.apply(&winner, &edit).unwrap();
    let after = candidate.manifest();
    let FeedForward::Moe { slots, .. } = &after.config().mtp.feed_forward else {
        panic!()
    };
    assert_eq!(slots, &retained);
    assert!(
        after
            .tensor("mtp.mlp.experts.10.down_proj.weight")
            .is_none()
    );
    for (name, slot, range, expected) in [
        (router, 12, vec![(0, 1), (0, 1)], NEG_ZERO),
        (router, 14, vec![(1, 2), (0, 1)], bits(5.0)),
        (bias, 12, vec![(0, 1)], NEG_ZERO),
        (bias, 14, vec![(1, 2)], bits(3.0)),
        (expert, 12, vec![(0, 1), (0, 1)], bits(4.0)),
    ] {
        assert_eq!(
            candidate_words(&candidate, &named_region(after, name, Some(slot), &range)),
            [expected]
        );
    }
    assert_eq!(candidate.credit().saved_cells, 785);
    assert_eq!(candidate.credit().credit, 0); // Python test_model.py: floor(785 / 1281).
    assert!(candidate.gain(0).is_err());
    assert!(prefix.accept(candidate, -1).is_err());
    assert_eq!(prefix.manifest(), h.pin.manifest());
    assert_eq!(prefix.minimum(), h.pin.manifest().stats().parameters);
    let candidate = prefix.apply(&winner, &edit).unwrap();
    prefix.accept(candidate, 1).unwrap();
    assert_eq!(prefix.minimum(), h.pin.manifest().stats().parameters - 785);

    // Exactly eight enabled slots may remain. A disabled allocated slot can
    // still be removed at that boundary, but an enabled slot cannot.
    let eight = transition(
        prefix.manifest().config(),
        StructuralChange::Release(Block::Mtp, 12),
    )
    .unwrap();
    assert!(transition(&eight, StructuralChange::Release(Block::Mtp, 16)).is_err());
    assert!(transition(&eight, StructuralChange::Release(Block::Mtp, 14)).is_ok());
    let eight = Harness::with_config(eight, &[]);
    for slot in [16, u32::MAX] {
        let edit = payload(
            Kind::Prune,
            vec![Op::Zero {
                target: ZeroTarget::Release {
                    layer: LayerRef::Mtp,
                    slot,
                },
            }],
        );
        assert!(
            edit.declaration(7, &l)
                .unwrap()
                .check(&eight.pin, eight.context, &l)
                .is_err()
        );
    }
    let shared = named_region(
        eight.pin.manifest(),
        "mtp.mlp.shared_experts.down_proj.weight",
        Some(14),
        &[(0, 1), (0, 1)],
    );
    assert!(shared.resolve(eight.pin.manifest()).is_err());
    let exact = Limits {
        cells_per_tick: 1,
        ..l
    };
    let winner = h.admit(&mut h.locks(exact), &edit, &exact);
    let mut prefix = h.prefix(exact);
    let candidate = prefix.apply(&winner, &edit).unwrap();
    assert_eq!(prefix.accept(candidate, 0).unwrap(), 785);
}

#[test]
fn flag_only_operations_require_real_flag_changes_and_scoring() {
    let config = transition(
        &Config::nacre_tiny(),
        StructuralChange::Allocate(Block::Mtp, u32::MAX),
    )
    .unwrap();
    let config = transition(&config, StructuralChange::AddLayer).unwrap();
    let h = Harness::with_config(config, &[]);
    let l = test_limits();
    let enable = payload(
        Kind::Add,
        vec![Op::Enable {
            layer: LayerRef::Mtp,
            slot: u32::MAX,
        }],
    );
    let clear = payload(Kind::Add, vec![Op::ClearBypass { index: 4 }]);
    for edit in [&enable, &clear] {
        let mut prefix = h.prefix(l);
        let winner = h.admit(&mut h.locks(l), edit, &l);
        assert_eq!(winner.checked().structural_cells(), 0);
        assert!(winner.checked().declaration().uses.is_empty());
        let candidate = prefix.apply(&winner, edit).unwrap();
        assert_eq!(
            candidate.charge(),
            Charge {
                config: 1,
                ..Charge::default()
            }
        );
        assert_eq!(candidate.manifest().tensors(), h.pin.manifest().tensors());
        assert_ne!(
            candidate.manifest().model_hash(),
            h.pin.manifest().model_hash()
        );
        assert_eq!(candidate.credit().credit, 0);
        assert!(candidate.gain(0).is_err());
        assert!(prefix.accept(candidate, 0).is_err());
        assert_eq!(prefix.manifest(), h.pin.manifest());
        let candidate = prefix.apply(&winner, edit).unwrap();
        assert_eq!(prefix.accept(candidate, 4295).unwrap(), 4295);
        if edit == &enable {
            let FeedForward::Moe { slots, .. } = &prefix.manifest().config().mtp.feed_forward
            else {
                panic!()
            };
            assert!(slots.last().unwrap().enabled);
            assert!(
                transition(
                    prefix.manifest().config(),
                    StructuralChange::Enable(Block::Mtp, u32::MAX)
                )
                .is_err()
            );
        } else {
            assert!(!prefix.manifest().config().layers[4].bypass);
            assert!(
                transition(prefix.manifest().config(), StructuralChange::ClearBypass(4)).is_err()
            );
        }
        assert_eq!(prefix.minimum(), h.pin.manifest().stats().parameters);
    }
    for operation in [
        Op::Enable {
            layer: LayerRef::Mtp,
            slot: 0,
        },
        Op::ClearBypass { index: 0 },
        Op::Enable {
            layer: LayerRef::Mtp,
            slot: 99,
        },
        Op::ClearBypass { index: 5 },
    ] {
        let edit = payload(Kind::Add, vec![operation]);
        assert!(
            edit.declaration(7, &l)
                .unwrap()
                .check(&h.pin, h.context, &l)
                .is_err()
        );
    }
}

#[test]
fn widen_moe_preserves_disabled_and_shared_columns_across_chunks() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { width, slots } = &mut config.mtp.feed_forward else {
        panic!()
    };
    *width = 4096;
    slots[1].enabled = false;
    let down = "mtp.mlp.experts.1.down_proj.weight";
    let gate = "mtp.mlp.experts.1.gate_proj.weight";
    let shared_down = "mtp.mlp.shared_experts.down_proj.weight";
    let shared_up = "mtp.mlp.shared_experts.up_proj.weight";
    let h = seeded(
        config,
        &[
            (down, 0, NEG_ZERO),
            (down, 4095, bits(2.0)),
            (down, 4096, bits(3.0)),
            (down, 65535, bits(4.0)),
            (gate, 65535, NEG_ZERO),
            (shared_down, 4096, NEG_ZERO),
            (shared_down, 65535, bits(5.0)),
            (shared_up, 65535, bits(6.0)),
        ],
    );
    let after_config = transition(
        h.pin.manifest().config(),
        StructuralChange::Widen(Block::Mtp, 4112),
    )
    .unwrap();
    let layout = ShapeMap::new(after_config.clone()).unwrap();
    let src = named_region(&layout, down, Some(1), &[(1, 2), (0, 1)]);
    let dst = named_region(&layout, down, Some(1), &[(0, 1), (4096, 4097)]);
    let edit = payload(
        Kind::Add,
        vec![
            Op::Widen {
                layer: LayerRef::Mtp,
                new_intermediate: 4112,
            },
            rank_one(src.clone(), bits(0.5)),
            copy(src.clone(), dst.clone()),
        ],
    );
    let l = test_limits();
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    assert_eq!(
        winner.checked().structural_cells(),
        13 * (3 * 16 * 16 + 2 * 15 * 4096)
    );
    let candidate = h.prefix(l).apply(&winner, &edit).unwrap();
    assert_eq!(candidate.manifest().config(), &after_config);
    let FeedForward::Moe { slots, width } = &candidate.manifest().config().mtp.feed_forward else {
        panic!()
    };
    assert!(!slots[1].enabled);
    assert_eq!(*width, 4112);
    assert_eq!(candidate_words(&candidate, &src), [bits(3.5)]);
    assert_eq!(candidate_words(&candidate, &dst), [bits(3.0)]);
    for (name, slot, row, col, value) in [
        (down, Some(1), 0, 0, NEG_ZERO),
        (down, Some(1), 0, 4095, bits(2.0)),
        (down, Some(1), 0, 4097, 0),
        (down, Some(1), 15, 4095, bits(4.0)),
        (down, Some(1), 15, 4096, 0),
        (gate, Some(1), 4095, 15, NEG_ZERO),
        (gate, Some(1), 4096, 15, 0),
        (shared_down, None, 1, 0, NEG_ZERO),
        (shared_down, None, 15, 4095, bits(5.0)),
        (shared_down, None, 15, 4111, 0),
        (shared_up, None, 4095, 15, bits(6.0)),
        (shared_up, None, 4096, 15, 0),
    ] {
        let region = named_region(&layout, name, slot, &[(row, row + 1), (col, col + 1)]);
        assert_eq!(
            candidate_words(&candidate, &region),
            [value],
            "{name} [{row},{col}]"
        );
    }
    // The widened down projection's last old row crosses into chunk 1.
    let tensor = candidate.manifest().tensor(down).unwrap();
    assert_eq!(
        tensor.geometry().locate(15 * 4112 + 4095).unwrap(),
        (1, 239)
    );
    assert_eq!(tensor.chunks().len(), 2);
}

#[test]
fn append_linear_and_sparse_layers_keeps_mtp_logical_owner() {
    let mut config = Config::nacre_tiny();
    for n in 4..=7 {
        let next = transition(&config, StructuralChange::AddLayer).unwrap();
        if n == 4 || n == 7 {
            let mtp = "mtp.enorm.weight";
            let h = seeded(
                config.clone(),
                &[(mtp, 0, NEG_ZERO), ("norm.weight", 0, ONE)],
            );
            let layout = ShapeMap::new(next.clone()).unwrap();
            let name = format!("layers.{n}.input_layernorm.weight");
            let dst = named_region(&layout, &name, None, &[(0, 1)]);
            let edit = payload(
                Kind::Add,
                vec![Op::AddLayer, replace(dst.clone(), vec![NEG_ZERO])],
            );
            let l = test_limits();
            let winner = h.admit(&mut h.locks(l), &edit, &l);
            let mut prefix = h.prefix(l);
            let candidate = prefix.apply(&winner, &edit).unwrap();
            let after = candidate.manifest();
            let layer = &after.config().layers[n];
            assert!(layer.bypass);
            assert_eq!(
                layer.attention,
                if n == 7 {
                    nacre_model::AttentionKind::Sparse
                } else {
                    nacre_model::AttentionKind::Linear
                }
            );
            let FeedForward::Moe { slots, width } = &layer.feed_forward else {
                panic!()
            };
            assert_eq!(*width, config.f);
            assert_eq!(slots.len(), config.e);
            assert!(
                slots
                    .iter()
                    .enumerate()
                    .all(|(i, s)| s.enabled && s.id == i as u32)
            );
            assert_eq!(after.config().mtp, config.mtp);
            let old = named_region(h.pin.manifest(), mtp, None, &[(0, 1)]);
            let new = named_region(after, mtp, None, &[(0, 1)]);
            assert_ne!(old.tensor_id, new.tensor_id);
            assert_eq!(
                old.resolve(h.pin.manifest()).unwrap(),
                new.resolve(after).unwrap()
            );
            assert_eq!(candidate_words(&candidate, &new), [NEG_ZERO]);
            assert_eq!(
                nacre_model::export_name(mtp, n + 1),
                format!("model.language_model.layers.{}.enorm.weight", n + 1)
            );
            assert_eq!(candidate_words(&candidate, &dst), [NEG_ZERO]);
            for tensor in after
                .tensors()
                .iter()
                .filter(|t| t.name().starts_with(&format!("layers.{n}.")) && t.name() != name)
            {
                for (j, digest) in tensor.chunks().iter().enumerate() {
                    assert_eq!(
                        *digest,
                        zero_hash(tensor.geometry().chunk_elements(j).unwrap()).unwrap()
                    );
                }
            }
            assert_eq!(
                winner.checked().structural_cells(),
                after.stats().parameters - h.pin.manifest().stats().parameters
            );
            prefix.accept(candidate, GROWTH_PAID).unwrap();
            assert_eq!(prefix.minimum(), h.pin.manifest().stats().parameters);
        }
        config = next;
    }
}

#[test]
fn structural_admission_locks_both_layouts_and_does_not_promote_losers() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        panic!()
    };
    for slot in slots.iter_mut() {
        slot.id += 1;
    }
    let h = Harness::with_config(config, &[]);
    let old = h.pin.manifest();
    let new = ShapeMap::new(
        transition(old.config(), StructuralChange::Allocate(Block::Main(1), 0)).unwrap(),
    )
    .unwrap();
    let l = test_limits();
    let new_expert = named_region(
        &new,
        "layers.1.mlp.experts.0.gate_proj.weight",
        Some(0),
        &[(0, 1), (0, 1)],
    );
    let allocate = payload(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Main(1),
                slot: 0,
            },
            replace(new_expert, vec![ONE]),
        ],
    );
    let router = named_region(old, "layers.1.mlp.gate.weight", Some(1), &[(0, 1), (0, 1)]);
    let loser = payload(
        Kind::Merge,
        vec![
            replace(router.clone(), vec![ONE]),
            replace(norm(0, 1), vec![ONE]),
        ],
    );
    let other_structure = payload(
        Kind::Prune,
        vec![Op::Zero {
            target: ZeroTarget::Release {
                layer: LayerRef::Main(2),
                slot: 0,
            },
        }],
    );
    let read_shared = payload(
        Kind::Replace,
        vec![copy(
            named_region(
                old,
                "layers.1.mlp.shared_experts.down_proj.weight",
                None,
                &[(0, 1), (0, 1)],
            ),
            named_region(
                old,
                "layers.2.mlp.shared_experts.down_proj.weight",
                None,
                &[(0, 1), (0, 1)],
            ),
        )],
    );
    let mut locks = h.locks(l);
    let winner = h.admit(&mut locks, &allocate, &l);
    for conflict in [&loser, &read_shared] {
        let checked = h.checked(conflict, &l);
        assert!(winner.checked().conflicts(&checked));
        assert!(checked.conflicts(winner.checked()));
        assert!(locks.admit(checked).unwrap().is_none());
    }
    assert_eq!(locks.len(), 1);
    // The failed multi-use declaration never acquired the disjoint norm lock.
    let disjoint = replace_norm(0, bits(2.0));
    let disjoint_winner = h.admit(&mut locks, &disjoint, &l);
    assert_eq!(locks.len(), 2);
    // A withheld/failed winner keeps all of its locks for this trial.
    assert!(!locks.can_admit(&h.checked(&loser, &l)).unwrap());
    assert!(locks.can_admit(&h.checked(&other_structure, &l)).unwrap());

    let mut prefix = h.prefix(l);
    let candidate = prefix.apply(&winner, &allocate).unwrap();
    prefix.accept(candidate, GROWTH_PAID).unwrap();
    assert!(matches!(
        h.checked(&loser, &l)
            .rebind(prefix.manifest(), prefix.accepted_writes()),
        Err(Error::Stale(_))
    ));
    // Inclusion must still reject stale reservations from a separately restored
    // admission manager, even if they had been winners there.
    for conflict in [&loser, &read_shared] {
        let admitted = h.admit(&mut h.locks(l), conflict, &l);
        assert!(matches!(
            prefix.apply(&admitted, conflict),
            Err(Error::Stale(_))
        ));
    }
    let other_winner = h.admit(&mut locks, &other_structure, &l);
    let independent = prefix.apply(&other_winner, &other_structure).unwrap();
    assert!(
        independent
            .manifest()
            .tensor("layers.2.mlp.experts.0.gate_proj.weight")
            .is_none()
    );
    let rebound_norm = named_region(prefix.manifest(), "norm.weight", None, &[(0, 1)]);
    assert_ne!(rebound_norm.tensor_id, u64::from(NORM));
    let candidate = prefix.apply(&disjoint_winner, &disjoint).unwrap();
    prefix.accept(candidate, GROWTH_PAID).unwrap();
    assert_eq!(prefix_words(&prefix, &rebound_norm), [bits(2.0)]);

    // The same admitted disjoint write is also legal before the structure.
    // A staged field must survive structural initialization in that order.
    let mut earlier = h.prefix(l);
    let candidate = earlier.apply(&disjoint_winner, &disjoint).unwrap();
    earlier.accept(candidate, GROWTH_PAID).unwrap();
    let candidate = earlier.apply(&winner, &allocate).unwrap();
    earlier.accept(candidate, GROWTH_PAID).unwrap();
    assert_eq!(earlier.manifest(), prefix.manifest());
    assert_eq!(earlier.fields(), prefix.fields());

    let conflicting = payload(Kind::Replace, vec![replace(router, vec![ONE])]);
    let admitted = h.admit(&mut h.locks(l), &conflicting, &l);
    let mut earlier = h.prefix(l);
    let candidate = earlier.apply(&admitted, &conflicting).unwrap();
    earlier.accept(candidate, GROWTH_PAID).unwrap();
    assert!(matches!(
        earlier.apply(&winner, &allocate),
        Err(Error::Stale(_))
    ));
}

#[test]
fn widening_appending_and_mtp_flags_reserve_their_dependencies() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.mtp.feed_forward else {
        panic!()
    };
    slots[0].enabled = false;
    let h = Harness::with_config(config, &[]);
    let old = h.pin.manifest();
    let l = test_limits();
    let norm_edit = replace_norm(0, ONE);
    let embed_edit = payload(
        Kind::Replace,
        vec![replace(rect(0, (0, 1), (0, 1)), vec![ONE])],
    );
    let head_edit = payload(
        Kind::Replace,
        vec![replace(
            named_region(old, "lm_head.weight", None, &[(0, 1), (0, 1)]),
            vec![ONE],
        )],
    );
    let enable = payload(
        Kind::Add,
        vec![Op::Enable {
            layer: LayerRef::Mtp,
            slot: 0,
        }],
    );
    let checked = h.checked(&enable, &l);
    assert!(!checked.conflicts(&h.checked(&embed_edit, &l)));
    assert!(!checked.conflicts(&h.checked(&head_edit, &l)));
    assert!(!checked.conflicts(&h.checked(&norm_edit, &l)));
    for (op, change) in [
        (
            Op::Widen {
                layer: LayerRef::Main(0),
                new_intermediate: 64,
            },
            StructuralChange::Widen(Block::Main(0), 64),
        ),
        (Op::AddLayer, StructuralChange::AddLayer),
    ] {
        let layout = ShapeMap::new(transition(old.config(), change).unwrap()).unwrap();
        let dst = named_region(&layout, "layers.0.input_layernorm.weight", None, &[(0, 1)]);
        let edit = payload(Kind::Add, vec![op, replace(dst, vec![ONE])]);
        let checked = h.checked(&edit, &l);
        for conflict in [&norm_edit, &embed_edit, &head_edit, &enable] {
            assert_eq!(
                checked.conflicts(&h.checked(conflict, &l)),
                change == StructuralChange::AddLayer
            );
        }
        // Layer addition reserves the full model. A local widening reserves one layer.
        for (name, _) in old.geometries().chain(layout.geometries()) {
            assert_eq!(
                checked
                    .implicit_writes()
                    .any(|binding| binding.name == name),
                change == StructuralChange::AddLayer || name.starts_with("layers.0.")
            );
        }
    }
    // A flag-only structural write is stale with respect to layer dependencies
    // even though all weight digests and their dimensions remain identical.
    let loser = payload(
        Kind::Replace,
        vec![replace(
            named_region(old, "mtp.enorm.weight", None, &[(0, 1)]),
            vec![ONE],
        )],
    );
    let loser_winner = h.admit(&mut h.locks(l), &loser, &l);
    let winner = h.admit(&mut h.locks(l), &enable, &l);
    let mut prefix = h.prefix(l);
    let candidate = prefix.apply(&winner, &enable).unwrap();
    prefix.accept(candidate, 1).unwrap();
    assert!(matches!(
        prefix.apply(&loser_winner, &loser),
        Err(Error::Stale(_))
    ));
}

#[test]
fn exact_structure_declaration_and_growth_capacity_preflight() {
    let h = Harness::new(&[]);
    let old = h.pin.manifest();
    let new = transition(
        old.config(),
        StructuralChange::Allocate(Block::Main(1), u32::MAX),
    )
    .unwrap();
    let layout = ShapeMap::new(new.clone()).unwrap();
    let dst = named_region(&layout, "norm.weight", None, &[(0, 1)]);
    let edit = payload(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Main(1),
                slot: u32::MAX,
            },
            replace(dst.clone(), vec![NEG_ZERO]),
        ],
    );
    let base = test_limits();
    let declaration = edit.declaration(7, &base).unwrap();
    let mut stale = declaration.clone();
    stale.layout_version -= 1;
    assert!(matches!(
        stale.check(&h.pin, h.context, &base),
        Err(Error::Stale(_))
    ));
    let mut stale = declaration.clone();
    stale.uses[0].expected += 1;
    assert!(matches!(
        stale.check(&h.pin, h.context, &base),
        Err(Error::Stale(_))
    ));
    let wrong = payload(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Main(1),
                slot: 12,
            },
            replace(dst, vec![NEG_ZERO]),
        ],
    );
    let winner = h.admit(&mut h.locks(base), &edit, &base);
    assert!(h.prefix(base).apply(&winner, &wrong).is_err());
    // Only the three non-preserving structural variants may have empty uses.
    let empty = |change| Declaration {
        rebase: false,
        layout_version: 7,
        changes: vec![change],
        uses: Vec::new(),
    };
    for change in [
        Change::Allocate {
            layer: LayerRef::Main(1),
            slot: u32::MAX,
        },
        Change::Widen {
            layer: LayerRef::Main(0),
            new_intermediate: 64,
        },
        Change::AddLayer,
    ] {
        assert!(empty(change).check(&h.pin, h.context, &base).is_err());
    }
    assert!(
        Declaration {
            rebase: false,
            layout_version: 7,
            changes: Vec::new(),
            uses: Vec::new()
        }
        .check(&h.pin, h.context, &base)
        .is_err()
    );
    assert!(
        empty(Change::Release {
            layer: LayerRef::Main(1),
            slot: 0
        })
        .check(&h.pin, h.context, &base)
        .is_ok()
    );
    let protected = new
        .service_work()
        .unwrap()
        .max(old.config().service_work().unwrap())
        + 1234;
    let required = 2 * new.worst_panel_work().unwrap() + 1_073_741_824 + protected;
    let limits = Limits {
        structural_cells: 785,
        score_budget: required,
        historical_job_work: protected,
        ..base
    };
    for exact in [
        limits,
        Limits {
            structural_cells: 786,
            score_budget: required + 1,
            ..limits
        },
    ] {
        let winner = h.admit(&mut h.locks(exact), &edit, &exact);
        let candidate = h.prefix(exact).apply(&winner, &edit).unwrap();
        let FeedForward::Moe { slots, .. } = &candidate.manifest().config().layers[1].feed_forward
        else {
            panic!()
        };
        assert_eq!(slots.last().unwrap().id, u32::MAX);
        assert!(!slots.last().unwrap().enabled);
        assert_eq!(slots.len(), 13);
        assert_eq!(
            candidate.manifest().stats().parameters,
            old.stats().parameters + 785
        );
        assert_eq!(
            candidate_words(
                &candidate,
                &named_region(candidate.manifest(), "norm.weight", None, &[(0, 1)])
            ),
            [NEG_ZERO]
        );
    }
    for too_small in [
        Limits {
            structural_cells: 784,
            ..limits
        },
        Limits {
            score_budget: required - 1,
            ..limits
        },
        Limits {
            text_bytes: 3,
            ..limits
        },
    ] {
        assert!(declaration.check(&h.pin, h.context, &too_small).is_err());
    }
    // At registration the reserve is frozen. At h, recheck the grown
    // prefix with the post-transaction reserve, holding the rules fixed.
    let winner = h.admit(&mut h.locks(limits), &edit, &limits);
    let lower = Limits {
        historical_job_work: protected - 1,
        ..limits
    };
    assert!(matches!(
        h.locks(lower).can_admit(winner.checked()),
        Err(Error::Stale("admission context"))
    ));
    h.prefix(lower).apply(&winner, &edit).unwrap();
    let higher = Limits {
        historical_job_work: protected + 1,
        ..limits
    };
    assert!(matches!(
        h.prefix(higher).apply(&winner, &edit),
        Err(Error::Limit("forward score capacity"))
    ));
    let other_rules = Limits {
        score_budget: required + 1,
        ..higher
    };
    h.prefix(other_rules).apply(&winner, &edit).unwrap();
    // A valid 06 capacity reserve uses the grown shape, not the baseline cost.
    assert!(required > 2 * old.config().worst_panel_work().unwrap() + 1_073_741_824 + 1234);
    assert_eq!(h.pin.manifest(), old);
}

#[test]
fn growth_requires_bit_changing_ordinary_work_and_rolls_back_late_failures() {
    let h = Harness::new(&[]);
    let old = h.pin.manifest();
    let l = test_limits();
    for (op, change, tensor, slot) in [
        (
            Op::Allocate {
                layer: LayerRef::Main(1),
                slot: 12,
            },
            StructuralChange::Allocate(Block::Main(1), 12),
            "layers.1.mlp.experts.12.gate_proj.weight",
            Some(12),
        ),
        (
            Op::Widen {
                layer: LayerRef::Main(0),
                new_intermediate: 64,
            },
            StructuralChange::Widen(Block::Main(0), 64),
            "layers.0.mlp.down_proj.weight",
            None,
        ),
        (
            Op::AddLayer,
            StructuralChange::AddLayer,
            "layers.4.mlp.experts.0.gate_proj.weight",
            Some(0),
        ),
    ] {
        let layout = ShapeMap::new(transition(old.config(), change).unwrap()).unwrap();
        let dst = named_region(&layout, tensor, slot, &[(0, 1), (0, 1)]);
        for ordinary in [zero(dst.clone()), rank_one(dst.clone(), bits(17.0))] {
            let edit = payload(Kind::Add, vec![op.clone(), ordinary]);
            let winner = h.admit(&mut h.locks(l), &edit, &l);
            let prefix = h.prefix(l);
            assert!(prefix.apply(&winner, &edit).is_err());
            assert_eq!(prefix.manifest(), old);
            assert!(prefix.fields().is_empty());
            assert_eq!(prefix.usage(), PrefixUsage::default());
            assert_eq!(prefix.minimum(), old.stats().parameters);
            assert!(prefix.accepted_writes().is_empty());
        }
    }

    // The dense case appends gate/up rows and down columns to its own block.
    let dense = "layers.0.mlp.down_proj.weight";
    let h = seeded(
        Config::nacre_tiny(),
        &[(dense, 48, NEG_ZERO), (dense, 16 * 48 - 1, ONE)],
    );
    let layout = ShapeMap::new(
        transition(
            h.pin.manifest().config(),
            StructuralChange::Widen(Block::Main(0), 64),
        )
        .unwrap(),
    )
    .unwrap();
    let dst = named_region(&layout, dense, None, &[(0, 1), (48, 49)]);
    let edit = payload(
        Kind::Add,
        vec![
            Op::Widen {
                layer: LayerRef::Main(0),
                new_intermediate: 64,
            },
            replace(dst.clone(), vec![NEG_ZERO]),
        ],
    );
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    let candidate = h.prefix(l).apply(&winner, &edit).unwrap();
    assert_eq!(
        winner.checked().structural_cells(),
        3 * 16 * 16 + 2 * 15 * 48
    );
    for (row, col, expected) in [
        (0, 48, NEG_ZERO),
        (0, 49, 0),
        (1, 0, NEG_ZERO),
        (15, 47, ONE),
        (15, 48, 0),
    ] {
        let region = named_region(&layout, dense, None, &[(row, row + 1), (col, col + 1)]);
        assert_eq!(candidate_words(&candidate, &region), [expected]);
    }
}

#[test]
fn packed_router_insertion_moves_words_across_physical_chunks() {
    let mut config = Config::nacre_historical();
    let FeedForward::Moe { slots, .. } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    for slot in slots.iter_mut() {
        slot.id += 1;
    }
    let router = "layers.3.mlp.gate.weight";
    let bias = "layers.3.mlp.gate.e_score_correction_bias";
    let h = seeded(
        config,
        &[
            (router, 0, ONE),
            (router, 31 * 2048, NEG_ZERO),
            (router, 65535, bits(2.0)),
            (bias, 31, bits(3.0)),
        ],
    );
    let old = h.pin.manifest();
    assert_eq!(old.tensor(router).unwrap().chunks().len(), 1);
    let layout = ShapeMap::new(
        transition(old.config(), StructuralChange::Allocate(Block::Main(3), 0)).unwrap(),
    )
    .unwrap();
    let dst = named_region(
        &layout,
        "layers.3.mlp.experts.0.gate_proj.weight",
        Some(0),
        &[(0, 1), (0, 1)],
    );
    let edit = payload(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Main(3),
                slot: 0,
            },
            replace(dst, vec![NEG_ZERO]),
        ],
    );
    let grown = layout.config();
    let l = Limits {
        score_budget: 2 * grown.worst_panel_work().unwrap()
            + 1_073_741_824
            + grown
                .service_work()
                .unwrap()
                .max(old.config().service_work().unwrap()),
        ..test_limits()
    };
    let winner = h.admit(&mut h.locks(l), &edit, &l);
    assert_eq!(winner.checked().charge().positions().unwrap(), 88);
    assert_eq!(
        winner.checked().structural_cells(),
        5_507_073 + 2 * 32 * 2049
    );
    let prefix = h.prefix(l);
    let candidate = prefix.apply(&winner, &edit).unwrap();
    let after = candidate.manifest();
    let tensor = after.tensor(router).unwrap();
    assert_eq!(tensor.chunks().len(), 2);
    assert_eq!(tensor.geometry().chunk_elements(1).unwrap(), 2048);
    for (name, slot, ranges, value) in [
        (router, 0, vec![(0, 1), (0, 1)], 0),
        (router, 1, vec![(1, 2), (0, 1)], ONE),
        (router, 32, vec![(32, 33), (0, 1)], NEG_ZERO),
        (router, 32, vec![(32, 33), (2047, 2048)], bits(2.0)),
        (bias, 32, vec![(32, 33)], bits(3.0)),
    ] {
        assert_eq!(
            candidate_words(&candidate, &named_region(after, name, Some(slot), &ranges)),
            [value]
        );
    }
    assert_eq!(prefix.manifest(), old);
    assert_eq!(h.pin.store().current().unwrap(), Some(h.context.anchor));
}

#[test]
fn cumulative_storage_budget_is_checked_before_growth_initialization() {
    let h = Harness::new(&[]);
    let old = h.pin.manifest();
    let layout = ShapeMap::new(
        transition(old.config(), StructuralChange::Allocate(Block::Main(1), 12)).unwrap(),
    )
    .unwrap();
    let dst = named_region(
        &layout,
        "layers.1.mlp.experts.12.gate_proj.weight",
        Some(12),
        &[(0, 1), (0, 1)],
    );
    let grow = payload(
        Kind::Add,
        vec![
            Op::Allocate {
                layer: LayerRef::Main(1),
                slot: 12,
            },
            replace(dst, vec![ONE]),
        ],
    );
    let charge = h.checked(&grow, &test_limits()).charge();
    let l = Limits {
        chunks: BudgetLimits {
            positions: charge.positions().unwrap(),
            ..BudgetLimits::default()
        },
        ..test_limits()
    };
    let mut locks = h.locks(l);
    let early = replace_norm(0, ONE);
    let early_winner = h.admit(&mut locks, &early, &l);
    let grow_winner = h.admit(&mut locks, &grow, &l);
    assert!(h.prefix(l).apply(&grow_winner, &grow).is_ok());
    let mut prefix = h.prefix(l);
    let candidate = prefix.apply(&early_winner, &early).unwrap();
    prefix.accept(candidate, 1).unwrap();
    let manifest = prefix.manifest().clone();
    let fields = prefix.fields().clone();
    let writes = prefix.accepted_writes().to_vec();
    let usage = prefix.usage();
    assert!(prefix.apply(&grow_winner, &grow).is_err());
    assert_eq!(prefix.manifest(), &manifest);
    assert_eq!(prefix.fields(), &fields);
    assert_eq!(prefix.accepted_writes(), writes);
    assert_eq!(prefix.usage(), usage);
    assert_eq!(prefix.minimum(), old.stats().parameters);
    assert_eq!(h.pin.store().current().unwrap(), Some(h.context.anchor));
}

#[test]
fn format_two_grow_uses_post_structure_regions_and_preserves_its_snapshot() {
    let limits = Limits::production();
    let h = seeded(
        Config::nacre(),
        &[
            ("embed_tokens.weight", 255 * 512 + 255, NEG_ZERO),
            ("embed_tokens.weight", 256 * 512 + 256, ONE),
        ],
    );
    let base = h.pin.manifest();
    let change = StructuralChange::Grow(GrowthAxis::Residual, None, 768);
    let grown = ShapeMap::new(transition(base.config(), change).unwrap()).unwrap();
    let from = named_region(
        &grown,
        "embed_tokens.weight",
        None,
        &[(256, 257), (256, 257)],
    );
    let to = named_region(
        &grown,
        "embed_tokens.weight",
        None,
        &[(256, 257), (512, 513)],
    );
    let op = Op::Grow {
        axis: GrowthAxis::Residual,
        layer: None,
        to: 768,
    };
    let noop = payload(Kind::Add, vec![op.clone(), zero(to.clone())]);
    let reserved = h.admit(&mut h.locks(limits), &noop, &limits);
    let mut prefix = h.prefix(limits);
    assert!(matches!(
        prefix.apply(&reserved, &noop),
        Err(Error::Invalid("growth requires a bit-changing write"))
    ));
    assert_eq!(prefix.manifest(), base);
    let edit = payload(Kind::Add, vec![op, copy(from.clone(), to.clone())]);
    let declaration = edit
        .declaration(h.context.anchor.point.height, &limits)
        .unwrap();
    assert!(
        declaration
            .check_under_selector(&h.pin, h.context, 2, &limits)
            .is_err()
    );
    let checked = declaration
        .check_under_selector(&h.pin, h.context, 4, &limits)
        .unwrap();
    assert_eq!(checked.structural_cells(), 79_298_816);
    assert_eq!(
        checked.charge(),
        Charge {
            destinations: 1211,
            sources: 1,
            config: 1,
            bytes: 317_199_360 + 262_144,
        }
    );
    let reserved = h.locks(limits).admit(checked).unwrap().unwrap();
    let candidate = prefix.apply(&reserved, &edit).unwrap();
    let old = base.tensor("embed_tokens.weight").unwrap();
    let new = candidate.manifest().tensor("embed_tokens.weight").unwrap();
    assert_eq!(&new.chunks()[..1210], old.chunks());
    assert_eq!(candidate_words(&candidate, &to), [ONE]);
    assert_eq!(candidate_words(&candidate, &from), [ONE]);
    let signed_zero = named_region(
        candidate.manifest(),
        "embed_tokens.weight",
        None,
        &[(255, 256), (255, 256)],
    );
    assert_eq!(candidate_words(&candidate, &signed_zero), [NEG_ZERO]);
    prefix.accept(candidate, GROWTH_PAID).unwrap();
    assert_ne!(prefix.manifest().model_hash(), base.model_hash());
    assert!(prefix.apply(&reserved, &edit).is_err());
    assert_eq!(h.pin.store().current().unwrap(), Some(h.context.anchor));
    assert_eq!(h.prefix(limits).manifest(), base);
}

#[test]
fn production_witness_fixture_replays_exact_bytes() {
    let harness = seeded(Config::nacre(), &[]);
    let limits = Limits::production();
    let mut edit = actual_trace_payload(0);
    edit.operations[1] = replace(vector(1687, 0, 1), vec![ONE]);
    edit.operations[2] = replace(rect(1688, (0, 1), (0, 1)), vec![ONE]);
    assert_eq!(
        edit.encode(&limits).unwrap(),
        include_bytes!("fixtures/production_witness_payload.bin")
    );
    let declaration = edit.declaration(0, &limits).unwrap();
    assert_eq!(
        declaration.encode(&limits).unwrap(),
        include_bytes!("fixtures/production_witness_declaration.bin")
    );
    let winner = harness.admit(&mut harness.locks(limits), &edit, &limits);
    let candidate = harness.prefix(limits).apply(&winner, &edit).unwrap();
    assert_eq!(
        candidate.manifest().encode().unwrap(),
        include_bytes!("fixtures/production_witness_manifest.bin")
    );
    let ids = [
        edit.id(&limits).unwrap(),
        declaration.id(&limits).unwrap(),
        candidate.manifest().model_hash(),
    ]
    .concat();
    assert_eq!(ids, include_bytes!("fixtures/production_witness_ids.bin"));
    let fields = candidate
        .fields()
        .iter()
        .flat_map(|(digest, bytes)| {
            digest
                .iter()
                .copied()
                .chain((bytes.len() as u32).to_le_bytes())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        fields,
        include_bytes!("fixtures/production_witness_fields.bin")
    );
    assert_eq!(candidate.charge().bytes, 1_052_672);
}

#[test]
fn trace_edits_use_real_trial_anchors_including_retry_at_eighteen() {
    fn hash(text: &str) -> Hash {
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let genesis = Manifest::genesis(Profile::NacreTiny).unwrap();
    store.put_manifest(&genesis).unwrap();
    let limits = test_limits();
    // Release, patch and declaration IDs for the first two landings and
    // the retry. These use the same model manifests as the archived fixture.
    let network = trace_context(&TRACE_0).0.anchor.network;
    let rules = hash("cdf753154bc3ad2dceb8f295fd3f8d9275989e2f1ab5ff741e43ee082b19c8b3");
    let first = "754ec64c71cbcee3c35aaa9903eeb0fd3a9ce6c5f4c28e80d66eaf79627e5c79";
    let zero = genesis.model_hash();
    let first_model = Manifest::decode(TRACE_0.manifest).unwrap().model_hash();
    let second_model = Manifest::decode(TRACE_1.manifest).unwrap().model_hash();
    let cases = [
        (
            0,
            0,
            0,
            zero,
            first_model,
            "d17495db168a720baf013f440c6a79b1262e976a26dd92f660c602c1c86310ba",
            "f0da69a4a388cf83d0b982d40ee85d96c71f30f9a268e2e876c4b740381b820b",
            first,
            "c7d8f35ebe9059348689289073caf0682b997edb51b87c88e050730c66156d1c",
            "e819be59e9f27f9940e0978e24556573ecffcea48d7d0635dbc5e5cdb6c4194f",
            "730d114665cb86d3f58ef20bbedecdb56c7c0982c22fa1b17d470a7a621b8716",
        ),
        (
            1,
            18,
            0,
            first_model,
            second_model,
            first,
            "3c35fe8e4b392c949eb13d6e382f5594d92134df18e5fb332f78ce5343a5880e",
            "81259db52aaf1120e1f64402b3b427fec9218bae6f567f53c80319b7ce024a90",
            "04eb3bc6e9965d413217849ea131cdf7c3651c3a9db68bbc3dc24998bd08acdf",
            "e7d66079d7a4072b437e5b54d4ad82a80e50e22b6c54940557b00cd738a79fba",
            "036b876c207c1dcc53def7f8adaf9926a8cca171e884a2b7f91afdb37ea7de96",
        ),
        (
            0,
            18,
            1,
            zero,
            first_model,
            "db0be4e29d90e3fc8a71f6b2be90ca1ed9e77e9fc77202cf20c252ffb0802037",
            "7d8235447c3c4d60f541fc4496c72491e7778d69cb642a3af07b1491954a5f39",
            "9d253edb7fa6a7d25102db4935ad4c01b2ca0ad0d1ad1d93937cb94725691aaf",
            "253277be286a43c6f3c76919c5d0b2487b6931a0e7bae2d807506c818030ae3d",
            "f50b64530857633f40345c7dcb92f77d2da47dfd7e142a61746da0c60da25cc2",
            "730d114665cb86d3f58ef20bbedecdb56c7c0982c22fa1b17d470a7a621b8716",
        ),
    ];
    let release = |height, block, model| Release {
        network,
        fork: 0,
        block_id: hash(block),
        point: Point { height, model },
    };
    for (
        channel,
        height,
        trial,
        before,
        after,
        anchor,
        parent,
        target,
        patch_id,
        declared,
        payload_id,
    ) in cases
    {
        let anchor = release(height, anchor, before);
        let immediate = release(height + 17, parent, before);
        let target = release(height + 18, target, after);
        let context = trial_context(anchor, rules, trial);
        let pin = store.pin(&anchor, |_| Ok(())).unwrap();
        let parent_pin = store.pin(&immediate, |_| Ok(())).unwrap();
        let edit = actual_trace_payload(channel);
        assert_eq!(edit.id(&limits).unwrap(), hash(payload_id));
        let declaration = edit.declaration(height, &limits).unwrap();
        assert_eq!(declaration.id(&limits).unwrap(), hash(declared));
        let checked = declaration.check(&pin, context, &limits).unwrap();
        let winner = AdmissionLocks::new(context, limits)
            .unwrap()
            .admit(checked)
            .unwrap()
            .unwrap();
        let prefix = Prefix::from_live_parent(
            &pin,
            &parent_pin,
            context,
            limits,
            genesis.stats().parameters,
            false,
            vec![],
        )
        .unwrap();
        let candidate = prefix.apply(&winner, &edit).unwrap();
        let patch = Patch::build(
            immediate,
            target,
            parent_pin.manifest(),
            candidate.manifest().clone(),
        )
        .unwrap();
        assert_eq!(patch.id(), hash(patch_id));
        assert_eq!(patch.raw_bytes(), 262_208);
        for bytes in candidate.fields().values() {
            store.put_field(bytes).unwrap();
        }
        store.put_manifest(candidate.manifest()).unwrap();
    }
}

#[test]
fn python_format2_batches_rebase_and_reverse_patches() {
    let dir = std::env::var_os("NACRE_FORMAT2_FIXTURES").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../reference/py/tests/fixtures/format2")
        },
        PathBuf::from,
    );
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let before_bytes = read("before.manifest.nbe");
    let before = Manifest::decode(&before_bytes).unwrap();
    assert!(before.encode().unwrap() == before_bytes);
    for length in [2048, 262144] {
        let mut field = vec![0; length];
        field[..4].copy_from_slice(&ONE.to_le_bytes());
        store.put_field(&field).unwrap();
    }

    let limits = Limits::production();
    let mut previous = before.clone();
    let mut initial_pin = None;
    let mut prepare_accesses = Vec::new();
    for (name, positions, bytes, structural_cells) in [
        ("prepare", 4, 1_097_728, 0),
        ("batch", 4873, 1_312_476_288, 311_272_452),
        ("release", 33, 6_721_608, 1_674_246),
        ("rebase", 1, 524_288, 0),
    ] {
        let fixture = |suffix: &str| read(&format!("d21.{name}.{suffix}.nbe"));
        let target_wire = fixture("manifest");
        let patch_wire = fixture("patch");
        let undo_wire = fixture("reverse");
        let patch = Patch::decode(&patch_wire).unwrap();
        let source = if name == "rebase" {
            Manifest::decode(&read("d21.prepare.manifest.nbe")).unwrap()
        } else {
            previous.clone()
        };
        assert_eq!(source.model_hash(), patch.source().point.model);
        let source_release = *patch.source();
        let parent_pin = if name == "rebase" {
            let parent_release = Release {
                point: Point {
                    height: 58,
                    model: source.model_hash(),
                },
                block_id: [58; 32],
                ..source_release
            };
            store.pin(&parent_release, |_| Ok(())).unwrap()
        } else {
            store.put_manifest(&source).unwrap();
            store.pin(&source_release, |_| Ok(())).unwrap()
        };
        let limits = if name == "rebase" {
            limits.scale_resources(1)
        } else {
            limits
        };
        let payload_wire = fixture("payload");
        let declaration_wire = fixture("declaration");
        let edit =
            EditPayload::read_sized(payload_wire.as_slice(), payload_wire.len() as u64, &limits)
                .unwrap();
        assert_eq!(edit.encode(&limits).unwrap(), payload_wire);
        let declared = Declaration::read_sized(
            declaration_wire.as_slice(),
            declaration_wire.len() as u64,
            &limits,
        )
        .unwrap();
        assert_eq!(declared.encode(&limits).unwrap(), declaration_wire);
        if name == "prepare" {
            initial_pin = Some(parent_pin.clone());
        }
        let anchor = if name == "rebase" {
            initial_pin.as_ref().unwrap()
        } else {
            &parent_pin
        };
        let context = trial_context(*anchor.release(), [9; 32], 0);
        let checked = declared.check(anchor, context, &limits).unwrap();
        assert_eq!(checked.structural_cells(), structural_cells);
        if name == "prepare" {
            prepare_accesses = checked
                .accesses()
                .iter()
                .filter(|access| access.mode == Mode::Write)
                .map(|access| access.binding.clone())
                .collect();
        }
        let mut locks = AdmissionLocks::new(context, limits).unwrap();
        let winner = locks.admit(checked).unwrap().unwrap();
        let prefix = if name == "rebase" {
            assert!(EditPayload::decode(&payload_wire, &Limits::production()).is_err());
            assert!(EditPayload::decode(&read("d21.late-structure.payload.nbe"), &limits).is_err());
            let strict_payload =
                EditPayload::decode(&read("d21.strict.payload.nbe"), &limits).unwrap();
            let strict_declaration =
                Declaration::decode(&read("d21.strict.declaration.nbe"), &limits).unwrap();
            assert_eq!(
                strict_payload
                    .declaration(anchor.release().point.height, &limits)
                    .unwrap(),
                strict_declaration
            );
            let strict = strict_declaration.check(anchor, context, &limits).unwrap();
            let root = read("d21.recipe-log.nbe");
            assert_eq!(
                edit.recipe.settings[..32],
                recipe_input_hash(&root, &limits).unwrap()
            );

            let prior = EditPayload::decode(&read("d21.prepare.payload.nbe"), &limits).unwrap();
            let prior = prior
                .declaration(anchor.release().point.height, &limits)
                .unwrap()
                .check(anchor, context, &limits)
                .unwrap();
            let mut same_locks = AdmissionLocks::new(context, limits).unwrap();
            let earlier = same_locks.admit(prior).unwrap().unwrap();
            assert!(
                same_locks
                    .admit(winner.checked().clone())
                    .unwrap()
                    .is_none()
            );
            let mut same_trial = Prefix::new(
                anchor,
                context,
                context.first_inclusion,
                limits,
                before.stats().parameters,
            )
            .unwrap();
            let prior_payload =
                EditPayload::decode(&read("d21.prepare.payload.nbe"), &limits).unwrap();
            let applied = same_trial.apply(&earlier, &prior_payload).unwrap();
            same_trial.advance_for_evidence(applied).unwrap();
            assert!(matches!(
                same_trial.apply(&winner, &edit),
                Err(Error::Stale(_))
            ));
            let mut other_locks = AdmissionLocks::new(context, limits).unwrap();
            let strict_winner = other_locks.admit(strict).unwrap().unwrap();
            let live = Prefix::from_live_parent(
                anchor,
                &parent_pin,
                context,
                limits,
                before.stats().parameters,
                false,
                prepare_accesses.clone(),
            )
            .unwrap();
            assert!(matches!(
                live.apply(&strict_winner, &strict_payload),
                Err(Error::Stale(_))
            ));
            assert!(
                Prefix::from_live_parent(
                    anchor,
                    &parent_pin,
                    context,
                    limits,
                    before.stats().parameters,
                    true,
                    prepare_accesses.clone(),
                )
                .is_err()
            );
            live
        } else {
            Prefix::new(
                anchor,
                context,
                context.first_inclusion,
                limits,
                before.stats().parameters,
            )
            .unwrap()
        };
        if name == "batch" {
            let changes = declared
                .changes
                .iter()
                .map(|change| change.store_change().unwrap())
                .collect::<Vec<_>>();
            let materialize = |plan: &StructuralPlan, parent: &Manifest| {
                plan.materialize(
                    parent,
                    |ordinal, j| {
                        let tensor = &parent.tensors()[ordinal];
                        Ok(store
                            .read_field(tensor.chunks()[j], tensor.geometry().chunk_elements(j)?)?
                            .into())
                    },
                    |bytes| store.put_field(&bytes),
                )
                .unwrap()
            };
            let direct =
                StructuralPlan::preflight_batch(&source, &changes, limits.structural_cells)
                    .unwrap();
            let stepwise = changes.iter().fold(source.clone(), |parent, &change| {
                let plan = StructuralPlan::preflight(&parent, change, u128::MAX).unwrap();
                materialize(&plan, &parent)
            });
            assert_eq!(materialize(&direct, &source), stepwise);
        }
        let public_id = nacre_codec::h(nacre_codec::HashContext::EditPayload, &payload_wire);
        let candidate = prefix
            .apply_revealed(&winner, &edit, public_id, payload_wire.len() as u64)
            .unwrap();
        assert_eq!(candidate.charge().positions().unwrap(), positions, "{name}");
        assert_eq!(candidate.charge().bytes, bytes, "{name}");
        assert_eq!(
            candidate.usage().products,
            if name == "rebase" { 65 } else { 0 }
        );
        let result = candidate.manifest();
        assert!(result.encode().unwrap() == target_wire, "{name} manifest");
        let rebuild =
            Patch::build(*patch.source(), *patch.target(), &source, result.clone()).unwrap();
        assert!(rebuild.encode().unwrap() == patch_wire, "{name} patch");
        let undo = Patch::build(*patch.target(), *patch.source(), result, source).unwrap();
        assert!(undo.encode().unwrap() == undo_wire, "{name} reverse patch");
        for (digest, field) in candidate.fields() {
            let hex = digest.iter().fold(String::new(), |mut hex, byte| {
                use std::fmt::Write;
                write!(&mut hex, "{byte:02x}").unwrap();
                hex
            });
            let expected = read(&format!("d21.field.{hex}.nbe"));
            let object = nacre_store::Chunk::new(field.to_vec()).unwrap();
            assert!(object.encode().unwrap() == expected, "{name} field {hex}");
            assert_eq!(store.put_field(field).unwrap(), *digest);
        }
        store.put_manifest(result).unwrap();
        previous = result.clone();
        println!("{name}: declaration, payload, charge, manifest, fields, patch and reverse match");
    }

    for (name, target_name, change, op, coord, word, positions, bytes) in [
        (
            "grow",
            "grown",
            StructuralChange::Grow(GrowthAxis::Residual, None, 768),
            Op::Grow {
                axis: GrowthAxis::Residual,
                layer: None,
                to: 768,
            },
            512,
            ONE,
            1212,
            317_199_360,
        ),
        (
            "allocate",
            "changed",
            StructuralChange::Allocate(Block::Main(3), 255),
            Op::Allocate {
                layer: LayerRef::Main(3),
                slot: 255,
            },
            0,
            0x3e00_0000,
            16,
            3_186_756,
        ),
    ] {
        let wire = read(&format!("{name}.patch.nbe"));
        let patch = Patch::decode(&wire).unwrap();
        let pin = store.pin(patch.source(), |_| Ok(())).unwrap();
        let context = trial_context(*pin.release(), [9; 32], 0);
        let layout = ShapeMap::new(transition(pin.manifest().config(), change).unwrap()).unwrap();
        let dst = named_region(&layout, "norm.weight", None, &[(coord, coord + 1)]);
        let edit = EditPayload {
            recipe: Recipe {
                method: "format2-vector".into(),
                optimizer: "none".into(),
                contributor: Origin::Script {
                    builder_id: "fz-mr-fixture".into(),
                },
                ..recipe()
            },
            ..payload(Kind::Add, vec![op, replace(dst, vec![word])])
        };
        // These witness edits encode the archived v1 header and ordinals.
        assert!(EditPayload::decode(&read(&format!("{name}.payload.nbe")), &limits).is_err());
        assert!(Declaration::decode(&read(&format!("{name}.declaration.nbe")), &limits).is_err());
        let declared = edit
            .declaration(pin.release().point.height, &limits)
            .unwrap();
        let checked = declared.check(&pin, context, &limits).unwrap();
        let mut locks = AdmissionLocks::new(context, limits).unwrap();
        let winner = locks.admit(checked).unwrap().unwrap();
        let prefix = Prefix::new(
            &pin,
            context,
            context.first_inclusion,
            limits,
            before.stats().parameters,
        )
        .unwrap();
        let candidate = prefix.apply(&winner, &edit).unwrap();
        assert_eq!(candidate.charge().positions().unwrap(), positions);
        assert_eq!(candidate.charge().bytes, bytes);
        let actual = candidate.manifest();
        assert!(actual.encode().unwrap() == read(&format!("{target_name}.manifest.nbe")));
        let rebuilt = Patch::build(
            *patch.source(),
            *patch.target(),
            pin.manifest(),
            actual.clone(),
        )
        .unwrap();
        assert!(rebuilt.encode().unwrap() == wire);
        let chunk = nacre_store::Chunk::decode(&read(&format!("{name}.chunk.nbe"))).unwrap();
        assert_eq!(
            candidate.read_field(chunk.digest()).unwrap().as_ref(),
            chunk.data()
        );
        store.put_field(chunk.data()).unwrap();
        store.put_manifest(actual).unwrap();
        println!(
            "{name}: archived v1 edit wire differs; realized charges, manifest, field and patch match"
        );
    }
}

#[test]
fn d21b_neutral_append_crosses_only_unrelated_heights() {
    let config = transition(&Config::nacre(), StructuralChange::Allocate(Block::Mtp, 32)).unwrap();
    let h = seeded(config, &[]);
    let store = h.pin.store();
    let base = h.pin.manifest();
    let release = |height, manifest: &Manifest| Release {
        block_id: [height as u8; 32],
        point: Point {
            height,
            model: manifest.model_hash(),
        },
        ..*h.pin.release()
    };
    let at_100 = release(100, base);
    store.publish(&at_100, base, |_| Ok(())).unwrap();
    let anchor = store.pin(&at_100, |_| Ok(())).unwrap();
    let context = TrialContext {
        first_inclusion: 118,
        ..trial_context(at_100, [4; 32], 0)
    };
    let limits = test_limits();
    let minimum = base.stats().parameters;
    let packed = "layers.0.hc_attn_fn";
    let packed_rows = "layers.0.self_attn.q_proj.weight";
    let old_span = named_region(base, packed, None, &[(0, 1), (511, 513)]);
    let old_rows = named_region(base, packed_rows, None, &[(63, 65), (0, 1)]);
    let old_norm = named_region(base, "norm.weight", None, &[(0, 1)]);
    let earlier = payload(
        Kind::Merge,
        vec![
            replace(old_span, vec![NEG_ZERO, ONE]),
            replace(old_rows, vec![bits(2.0), bits(4.0)]),
        ],
    );
    let later = payload(
        Kind::Replace,
        vec![replace(old_norm.clone(), vec![bits(2.0)])],
    );
    let preflight = |edit: &EditPayload| {
        edit.declaration(100, &limits)
            .unwrap()
            .check_under_selector(&anchor, context, EDIT_DEFINITION, &limits)
            .unwrap()
    };
    let permit = |edit: &EditPayload| {
        AdmissionLocks::select(context, limits, [preflight(edit)])
            .unwrap()
            .pop()
            .unwrap()
    };
    let changes = [
        StructuralChange::Grow(GrowthAxis::Residual, None, 768),
        StructuralChange::Grow(GrowthAxis::BlockWidth, Some(Block::Main(0)), 768),
        StructuralChange::Grow(GrowthAxis::KdaChannels, Some(Block::Main(0)), 128),
        StructuralChange::AddLayer,
    ];
    let shape = StructuralPlan::preflight_batch(base, &changes, limits.structural_cells).unwrap();
    let fresh = named_region(shape.layout(), packed, None, &[(0, 1), (512, 513)]);
    let moved = named_region(shape.layout(), packed, None, &[(0, 1), (768, 769)]);
    let fresh_row = named_region(shape.layout(), packed_rows, None, &[(64, 65), (0, 1)]);
    let moved_row = named_region(shape.layout(), packed_rows, None, &[(128, 129), (0, 1)]);
    let new_norm = named_region(shape.layout(), "norm.weight", None, &[(512, 513)]);
    assert_ne!(old_norm.tensor_id, new_norm.tensor_id);
    let strict = payload(
        Kind::Add,
        vec![
            Op::Grow {
                axis: GrowthAxis::Residual,
                layer: None,
                to: 768,
            },
            Op::Grow {
                axis: GrowthAxis::BlockWidth,
                layer: Some(LayerRef::Main(0)),
                to: 768,
            },
            Op::Grow {
                axis: GrowthAxis::KdaChannels,
                layer: Some(LayerRef::Main(0)),
                to: 128,
            },
            Op::AddLayer,
            rank_one(fresh.clone(), ONE),
            rank_one(fresh_row.clone(), ONE),
            replace(new_norm.clone(), vec![ONE]),
        ],
    );
    let neutral = EditPayload {
        rebase: true,
        ..strict.clone()
    };
    let strict_winner = permit(&strict);
    let winner = permit(&neutral);
    let quiet = Prefix::new(&anchor, context, 118, limits, minimum).unwrap();
    assert!(quiet.apply(&strict_winner, &strict).is_ok());
    assert!(
        neutral
            .declaration(100, &limits)
            .unwrap()
            .check_under_selector(&anchor, context, 4, &limits)
            .is_err()
    );

    // Produce the contents of the actual 101 and 117 payment snapshots via
    // ordinary application, then present both authenticated touches at 118.
    let mut payments = Prefix::new(&anchor, context, 118, limits, minimum).unwrap();
    let mut apply_payment = |height, edit: &EditPayload| {
        let candidate = payments.apply(&permit(edit), edit).unwrap();
        payments.accept(candidate, 1).unwrap();
        let point = release(height, payments.manifest());
        for field in payments.fields().values() {
            store.put_field(field).unwrap();
        }
        store
            .publish(&point, payments.manifest(), |_| Ok(()))
            .unwrap();
        store.pin(&point, |_| Ok(())).unwrap()
    };
    let _at_101 = apply_payment(101, &earlier);
    let parent = apply_payment(117, &later);
    let touches = payments.accepted_writes().to_vec();
    let live = |writes| {
        Prefix::from_live_parent(&anchor, &parent, context, limits, minimum, false, writes).unwrap()
    };
    let mut prefix = live(touches.clone());
    assert!(prefix.apply(&strict_winner, &strict).is_err());
    // Strict mode also rejects a recorded touch when the live values were restored.
    let restored = release(117, base);
    let restored = store.pin(&restored, |_| Ok(())).unwrap();
    assert!(
        Prefix::from_live_parent(
            &anchor,
            &restored,
            context,
            limits,
            minimum,
            false,
            touches.clone()
        )
        .unwrap()
        .apply(&strict_winner, &strict)
        .is_err()
    );

    let bytes = neutral.encode(&limits).unwrap();
    let id = neutral.id(&limits).unwrap();
    let length = bytes.len() as u64;
    let mut wrong_id = id;
    wrong_id[31] ^= 1;
    assert!(
        prefix
            .apply_revealed(&winner, &neutral, wrong_id, length)
            .is_err()
    );
    assert!(
        prefix
            .apply_revealed(&winner, &neutral, id, length + 1)
            .is_err()
    );
    let mut stale_ordinal = neutral.clone();
    stale_ordinal.operations[6] = replace(
        Region {
            tensor_id: old_norm.tensor_id,
            ..new_norm.clone()
        },
        vec![ONE],
    );
    assert!(
        prefix
            .apply_revealed(&winner, &stale_ordinal, id, length)
            .is_err()
    );
    let candidate = prefix
        .apply_revealed(&winner, &neutral, id, length)
        .unwrap();
    assert_eq!(candidate_words(&candidate, &fresh), [ONE]);
    assert_eq!(candidate_words(&candidate, &moved), [ONE]);
    assert_eq!(candidate_words(&candidate, &fresh_row), [ONE]);
    assert_eq!(candidate_words(&candidate, &moved_row), [bits(4.0)]);
    assert_eq!(candidate_words(&candidate, &new_norm), [ONE]);
    let left = named_region(candidate.manifest(), packed, None, &[(0, 1), (511, 512)]);
    let live_norm = named_region(candidate.manifest(), "norm.weight", None, &[(0, 1)]);
    assert_eq!(candidate_words(&candidate, &left), [NEG_ZERO]);
    assert_eq!(candidate_words(&candidate, &live_norm), [bits(2.0)]);
    assert_eq!(candidate.charge(), winner.checked().charge());
    assert!(candidate.retained_overlay_bytes() > 0);

    let mut collision = neutral.clone();
    collision.operations[4] = rank_one(moved, ONE);
    assert!(matches!(
        prefix.apply(&permit(&collision), &collision),
        Err(Error::Stale(
            "intervening write intersects mapped destination"
        ))
    ));
    collision.operations[4] = rank_one(fresh.clone(), ONE);
    collision.operations[5] = rank_one(moved_row, ONE);
    let restored_prefix = Prefix::from_live_parent(
        &anchor,
        &restored,
        context,
        limits,
        minimum,
        false,
        touches.clone(),
    )
    .unwrap();
    assert!(matches!(
        restored_prefix.apply(&permit(&collision), &collision),
        Err(Error::Stale(
            "intervening write intersects mapped destination"
        ))
    ));
    let mut copy_edit = neutral.clone();
    copy_edit.operations[4] = copy(fresh.clone(), fresh.clone());
    assert!(copy_edit.encode(&limits).is_err());
    let mut activating = neutral.clone();
    activating.operations.insert(
        4,
        Op::Enable {
            layer: LayerRef::Mtp,
            slot: 32,
        },
    );
    assert!(activating.encode(&limits).is_err());
    assert!(
        AdmissionLocks::select(context, limits, [preflight(&earlier), preflight(&neutral)])
            .is_err()
    );
    assert!(
        AdmissionLocks::select(context, limits, [preflight(&neutral), preflight(&earlier)])
            .is_err()
    );
    assert!(payments.apply(&winner, &neutral).is_err());
    let enabled = transition(
        parent.manifest().config(),
        StructuralChange::Enable(Block::Mtp, 32),
    )
    .unwrap();
    let flags_changed = Manifest::build(enabled, |spec, _, j| {
        Ok(parent.manifest().tensor(&spec.name).unwrap().chunks()[j])
    })
    .unwrap();
    store.put_manifest(&flags_changed).unwrap();
    let changed = store
        .pin(&release(117, &flags_changed), |_| Ok(()))
        .unwrap();
    assert!(
        Prefix::from_live_parent(&anchor, &changed, context, limits, minimum, false, touches)
            .is_err()
    );

    prefix.accept(candidate, GROWTH_PAID).unwrap();
    let at_118 = release(118, prefix.manifest());
    for field in prefix.fields().values() {
        store.put_field(field).unwrap();
    }
    store
        .publish(&at_118, prefix.manifest(), |_| Ok(()))
        .unwrap();
    let landed = store.pin(&at_118, |_| Ok(())).unwrap();
    for height in 119..=135 {
        let paying = store
            .pin(&release(height - 1, landed.manifest()), |_| Ok(()))
            .unwrap();
        assert!(
            Prefix::from_live_parent(&anchor, &paying, context, limits, minimum, true, vec![])
                .is_err()
        );
    }
    let next = TrialContext {
        first_inclusion: 136,
        ..trial_context(at_118, [4; 32], 0)
    };
    assert!(Prefix::new(&landed, next, 136, limits, minimum).is_ok());

    let undo = Patch::build(
        at_118,
        *parent.release(),
        landed.manifest(),
        parent.manifest().clone(),
    )
    .unwrap();
    let verified = undo.verify(landed.manifest(), |_, _| Ok(())).unwrap();
    store
        .install(&verified, |digest, length| {
            store.transfer_chunk(digest, length)
        })
        .unwrap();
    assert_eq!(store.current().unwrap(), Some(*parent.release()));
    let undo_earlier =
        Patch::build(*parent.release(), at_100, parent.manifest(), base.clone()).unwrap();
    let verified = undo_earlier
        .verify(parent.manifest(), |_, _| Ok(()))
        .unwrap();
    store
        .install(&verified, |digest, length| {
            store.transfer_chunk(digest, length)
        })
        .unwrap();
    assert_eq!(store.current().unwrap(), Some(at_100));
    let hex = |digest: Hash| {
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    println!(
        "neutral length={length} payload={} declaration={} final={} reverse117={} reverse100={}",
        hex(id),
        hex(winner.checked().declaration().id(&limits).unwrap()),
        hex(at_118.point.model),
        hex(undo.id()),
        hex(undo_earlier.id())
    );
}

#[test]
fn d21b_selected_openings_use_frozen_admission_and_live_gross_limits() {
    let h = Harness::new(&[]);
    let frozen = Limits {
        declared_uses: 2,
        winners: 2,
        ..test_limits()
    };
    let live = Limits {
        cells: 3,
        declared_uses: 1,
        winners: 1,
        ..frozen
    };
    let a = payload(Kind::Replace, vec![replace(norm(0, 2), vec![ONE; 2])]);
    let b = payload(Kind::Replace, vec![replace(norm(2, 4), vec![ONE; 2])]);
    let conflicting = replace_norm(3, bits(2.0));
    let checked = |edit| h.checked(edit, &frozen);
    let selected = |list| AdmissionLocks::select(h.context, frozen, list);
    let both = selected(vec![checked(&a), checked(&b)]).unwrap();
    assert!(selected(vec![checked(&conflicting), checked(&b)]).is_err());
    assert!(selected(vec![checked(&b), checked(&conflicting)]).is_err());
    let mut prefix = h.prefix(live);
    let first = prefix.apply(&both[0], &a).unwrap();
    prefix.accept(first, 1).unwrap();
    assert!(matches!(
        prefix.apply(&both[1], &b),
        Err(Error::Limit("block destination cells"))
    ));
    assert_eq!(prefix.usage().destination_cells, 2);
    let mut omitted = h.prefix(live);
    let only_b = selected(vec![checked(&b)]).unwrap();
    let candidate = omitted.apply(&only_b[0], &b).unwrap();
    omitted.accept(candidate, 1).unwrap();
    assert_eq!(prefix_words(&omitted, &norm(0, 4)), [0, 0, ONE, ONE]);

    // The Copy source is zero at this anchor. Make the destination change
    // in the same list, so this is a valid candidate and reserves the read.
    let b_with_read = payload(
        Kind::Merge,
        vec![copy(norm(2, 4), norm(4, 6)), replace(norm(6, 7), vec![ONE])],
    );
    let read_limits = Limits {
        declared_uses: 4,
        ..frozen
    };
    let select_one = |edit| {
        AdmissionLocks::select(h.context, read_limits, [h.checked(edit, &read_limits)]).unwrap()
    };
    let reader = select_one(&b_with_read);
    let writer = select_one(&b);
    let mut prefix = h.prefix(read_limits);
    let candidate = prefix.apply(&reader[0], &b_with_read).unwrap();
    prefix.accept(candidate, 1).unwrap();
    assert!(matches!(
        prefix.apply(&writer[0], &b),
        Err(Error::Stale("prior accepted dependency"))
    ));
    let hex = |digest: Hash| {
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    println!(
        "selected a={} b={} conflicting={} only_b={}",
        hex(a.id(&frozen).unwrap()),
        hex(b.id(&frozen).unwrap()),
        hex(conflicting.id(&frozen).unwrap()),
        hex(omitted.manifest().model_hash())
    );
}

#[test]
fn d21b_two_large_declarations_preflight_without_reserving_a_block() {
    use nacre_model::AttentionShape;
    let mut config = Config::nacre();
    config.h = 2048;
    config.n = 48;
    config.layers = (0..config.n).map(|i| config.initial_layer(i)).collect();
    for layer in &mut config.layers {
        if matches!(layer.shape, AttentionShape::Linear { .. }) {
            layer.shape = AttentionShape::Linear { b: 32, c: 128 };
        }
    }
    let harness = seeded(config, &[]);
    let manifest = harness.pin.manifest();
    let limits = Limits {
        edits: 2,
        ..Limits::production()
    };
    let mut matrices = manifest.tensors().iter().enumerate().filter(|(_, tensor)| {
        tensor.name().starts_with("layers.")
            && [
                "q_proj.weight",
                "k_proj.weight",
                "v_proj.weight",
                "o_proj.weight",
            ]
            .iter()
            .any(|suffix| tensor.name().ends_with(suffix))
            && tensor.geometry().elements() == 8_388_608
    });
    let mut checked = Vec::new();
    for _ in 0..2 {
        let mut uses = matrices
            .by_ref()
            .take(72)
            .map(|(ordinal, tensor)| Use {
                mode: Mode::Write,
                expected: 7,
                region: Region {
                    tensor_id: ordinal as u64,
                    slot: None,
                    axes: tensor
                        .shape()
                        .iter()
                        .map(|&n| Span {
                            lo: 0,
                            hi: n as u32,
                        })
                        .collect(),
                },
            })
            .collect::<Vec<_>>();
        uses.sort_by_key(|entry| entry.region.tensor_id.to_le_bytes());
        let d = Declaration {
            rebase: false,
            layout_version: 7,
            changes: vec![],
            uses,
        };
        let registration = d.check(&harness.pin, harness.context, &limits).unwrap();
        assert_eq!(registration.declaration().uses.len(), 72);
        assert_eq!(registration.destination_cells(), 603_979_776);
        assert_eq!(registration.charge().positions().unwrap(), 9_216);
        let id = d
            .id(&limits)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        println!(
            "72-matrix declaration={id} bytes={}",
            registration.encoded_bytes()
        );
        checked.push(registration);
    }
    let accepted = AdmissionLocks::select(harness.context, limits, checked).unwrap();
    assert_eq!(accepted.len(), 2);
    assert_eq!(
        accepted
            .iter()
            .map(|entry| entry.checked().destination_cells())
            .sum::<u128>(),
        1_207_959_552
    );
    assert!(1_207_959_552 > limits.cells);
}

#[test]
fn d21d_selector_seven_admits_growth_and_checks_ordinary_selector() {
    let h = seeded(Config::nacre(), &[]);
    let limits = test_limits();
    let grown = h
        .pin
        .manifest()
        .config()
        .grown(None, GrowthAxis::Residual, 768)
        .unwrap();
    let layout = ShapeMap::new(grown).unwrap();
    let edit = payload(
        Kind::Add,
        vec![
            Op::Grow {
                axis: GrowthAxis::Residual,
                layer: None,
                to: 768,
            },
            replace(
                named_region(&layout, "norm.weight", None, &[(512, 513)]),
                vec![ONE],
            ),
        ],
    );
    let declaration = edit
        .declaration(h.context.anchor.point.height, &limits)
        .unwrap();
    let checked = declaration
        .check_under_selector(&h.pin, h.context, 7, &limits)
        .unwrap();
    assert_eq!(checked.destination_cells(), 1);
    let ordinary = payload(
        Kind::Replace,
        vec![replace(
            named_region(h.pin.manifest(), "norm.weight", None, &[(0, 1)]),
            vec![ONE],
        )],
    );
    let declaration = ordinary
        .declaration(h.context.anchor.point.height, &limits)
        .unwrap();
    assert!(matches!(
        declaration.check_under_selector(&h.pin, h.context, 99, &limits),
        Err(Error::Invalid("edit selector"))
    ));

    let neutral = EditPayload {
        rebase: true,
        ..payload(
            Kind::Add,
            vec![
                Op::Widen {
                    layer: LayerRef::Main(0),
                    new_intermediate: 1552,
                },
                ordinary.operations[0].clone(),
            ],
        )
    };
    let declaration = neutral
        .declaration(h.context.anchor.point.height, &limits)
        .unwrap();
    assert!(
        declaration
            .check_under_selector(&h.pin, h.context, 7, &limits)
            .is_ok()
    );
}

#[test]
fn prefix_rejects_products_before_the_second_factor_array() {
    let h = Harness::new(&[]);
    let limits = Limits {
        block_products: 2,
        ..test_limits()
    };
    let first = payload(Kind::Refine, vec![rank_one(rect(0, (0, 1), (0, 1)), ONE)]);
    let second = payload(
        Kind::Refine,
        vec![Op::LowRankAdd {
            dst: rect(0, (1, 2), (0, 2)),
            rank: 1,
            left: vec![ONE],
            right: vec![ONE; 2],
            scale: ONE,
        }],
    );
    let mut prefix = h.prefix(limits);
    let mut locks = h.locks(limits);
    let admitted = h.admit(&mut locks, &first, &limits);
    let candidate = prefix.apply(&admitted, &first).unwrap();
    prefix.accept(candidate, 1).unwrap();

    let wire = second.encode(&limits).unwrap();
    assert!(EditPayload::decode(&wire, &limits).is_ok());
    // Version, kind, rebase, count, op tag, Region and rank. No factor count.
    assert!(matches!(
        prefix.decode_payload(&wire[..36]),
        Err(Error::Limit("LowRankAdd products"))
    ));
}

#[test]
fn declaration_preflights_with_manifest_while_anchor_field_is_unavailable() {
    let h = Harness::new(&[]);
    let store = h.pin.store();
    let mut field = [0; 64];
    field[..4].copy_from_slice(&ONE.to_le_bytes());
    let missing = chunk_hash(&field).unwrap();
    let manifest = Manifest::build(Config::nacre_tiny(), |spec, geometry, chunk| {
        if spec.name == "norm.weight" {
            Ok(missing)
        } else {
            zero_hash(geometry.chunk_elements(chunk)?)
        }
    })
    .unwrap();
    let model = store.put_manifest(&manifest).unwrap();
    let mut context = h.context;
    context.anchor.point.model = model;
    assert!(
        matches!(store.pin(&context.anchor, |_| Ok(())), Err(nacre_store::Error::Unavailable(id)) if id == missing)
    );

    let limits = test_limits();
    let edit = replace_norm(0, bits(2.0));
    let mut declaration = edit
        .declaration(context.anchor.point.height, &limits)
        .unwrap();
    let manifest = store.read_manifest(model).unwrap();
    assert!(
        declaration
            .check_manifest(&manifest, context, &limits)
            .is_ok()
    );
    declaration.uses[0].expected -= 1;
    assert!(matches!(
        declaration.check_manifest(&manifest, context, &limits),
        Err(Error::Stale("region version"))
    ));
}

#[test]
fn stale_prediction_and_rebase() {
    let h = seeded(Config::nacre(), &[("norm.weight", 0, ONE)]);
    let manifest = h.pin.manifest();
    let store = h.pin.store();
    let limits = test_limits();
    let release = |height, manifest: &Manifest| Release {
        block_id: [height as u8; 32],
        point: Point {
            height,
            model: manifest.model_hash(),
        },
        ..*h.pin.release()
    };
    let at_100 = release(100, manifest);
    store.publish(&at_100, manifest, |_| Ok(())).unwrap();
    let anchor = store.pin(&at_100, |_| Ok(())).unwrap();
    let context = trial_context(at_100, [4; 32], 0);
    let permit = |edit: &EditPayload| {
        let checked = edit
            .declaration(100, &limits)
            .unwrap()
            .check(&anchor, context, &limits)
            .unwrap();
        AdmissionLocks::new(context, limits)
            .unwrap()
            .admit(checked)
            .unwrap()
            .unwrap()
    };
    let minimum = manifest.stats().parameters;
    let coordinate = named_region(manifest, "norm.weight", None, &[(0, 1)]);
    let other = named_region(manifest, "norm.weight", None, &[(1, 2)]);
    let third = named_region(manifest, "norm.weight", None, &[(2, 3)]);

    // An intervening standalone repair writes the coordinate, restoring its
    // bits, and changes another one. The restored write is still a touch.
    let mut repair = Prefix::new(&anchor, context, 117, limits, minimum).unwrap();
    let write = payload(
        Kind::Replace,
        vec![
            replace(coordinate.clone(), vec![ONE]),
            replace(other.clone(), vec![bits(2.0)]),
        ],
    );
    let candidate = repair.apply(&permit(&write), &write).unwrap();
    let price = repair.accept_repair(candidate, 0).unwrap();
    assert_eq!(price.credit.credit, 0);
    assert_eq!(prefix_words(&repair, &coordinate), [ONE]);
    // A repair is only ever the sole opening.
    let later = payload(Kind::Replace, vec![replace(third.clone(), vec![bits(5.0)])]);
    let candidate = repair.apply(&permit(&later), &later).unwrap();
    assert!(matches!(
        repair.accept_repair(candidate, 0),
        Err(Error::Invalid("repair is not the only opening"))
    ));
    for field in repair.fields().values() {
        store.put_field(field).unwrap();
    }
    let at_117 = release(117, repair.manifest());
    store
        .publish(&at_117, repair.manifest(), |_| Ok(()))
        .unwrap();
    let parent = store.pin(&at_117, |_| Ok(())).unwrap();
    let mut history = Intervening::default();
    history.record(&repair, false).unwrap();
    assert_eq!(history.writes.len(), 2);
    let live =
        || Prefix::from_intervening(&anchor, &parent, context, limits, minimum, &history).unwrap();

    // Strict overlapping Replace fails even though the bits were restored.
    let strict = payload(
        Kind::Replace,
        vec![replace(coordinate.clone(), vec![bits(3.0)])],
    );
    assert!(matches!(
        live().apply(&permit(&strict), &strict),
        Err(Error::Stale("prior accepted write"))
    ));
    // A disjoint strict write and a signed pure Replace rebase survive.
    let disjoint = payload(Kind::Replace, vec![replace(third.clone(), vec![bits(3.0)])]);
    assert!(live().apply(&permit(&disjoint), &disjoint).is_ok());
    let rebase = EditPayload {
        rebase: true,
        ..strict.clone()
    };
    let candidate = live().apply(&permit(&rebase), &rebase).unwrap();
    assert_eq!(candidate_words(&candidate, &coordinate), [bits(3.0)]);
    // Copy cannot be signed with rebase.
    let copy_rebase = EditPayload {
        rebase: true,
        ..payload(Kind::Replace, vec![copy(other.clone(), coordinate.clone())])
    };
    assert!(copy_rebase.encode(&limits).is_err());
    // An intervening structural change stales either attempt.
    let mut structural = history.clone();
    structural.structure = true;
    assert!(
        Prefix::from_intervening(&anchor, &parent, context, limits, minimum, &structural).is_err()
    );
    // Dropping the repair touch would wrongly admit the strict edit.
    let untouched = Intervening::default();
    assert!(
        Prefix::from_intervening(&anchor, &parent, context, limits, minimum, &untouched)
            .unwrap()
            .apply(&permit(&strict), &strict)
            .is_ok()
    );

    // A repair on an unchanged manifest or with D < 0 is refused.
    let mut flat = Prefix::new(&anchor, context, 117, limits, minimum).unwrap();
    let same = payload(Kind::Replace, vec![replace(coordinate.clone(), vec![ONE])]);
    // Keeping the same manifest never reaches acceptance.
    assert!(matches!(
        flat.apply(&permit(&same), &same),
        Err(Error::Invalid("unchanged canonical model"))
    ));
    let changed = payload(Kind::Replace, vec![replace(other.clone(), vec![bits(2.0)])]);
    let candidate = flat.apply(&permit(&changed), &changed).unwrap();
    assert!(matches!(
        flat.accept_repair(candidate, -1),
        Err(Error::Invalid("negative repair quality"))
    ));
    // The same flat change is not an ordinary improvement.
    let candidate = flat.apply(&permit(&changed), &changed).unwrap();
    assert!(flat.accept(candidate, 0).is_err());
}
