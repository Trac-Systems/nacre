//! Policy-1 private persistence. Choices are versioned locally, bound
//! to the complete v7 mined ID and its checked shape, durable before any
//! scoring, reused exactly across restart, detach and return, and never
//! redrawn. Anything unusable checks every row or waits.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fs,
    path::PathBuf,
};

use nacre_codec::{Encode, Hash, HashContext, Hasher, VarU64};
use nacre_rules::{
    ParameterTable,
    outcome::{Plan, Registry, SampleRate, Schedule},
};

use super::*;
use crate::node::{
    Check, Failure, Rules,
    archive::{self, Archive, PrivateMarker},
    capacity::{self, MemoryAllowance},
    items::CheckPlan,
    policy1::price::PriceTerms,
};
use crate::{BlockHistory, BlockVersion, ComparisonShape, HeaderEnvelope};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "nacre-r22-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap(),
        ));
        archive::private_dir(&path).unwrap();
        Self(path)
    }

    fn chain(&self) -> PathBuf {
        self.0.join("chain")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn order() -> BlockHistory {
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let genesis = nacre_rules::Genesis {
        network: nacre_codec::Network::from_id(1).unwrap(),
        time_ms: 1_800_000_000_000,
        zero_model: [0; 32],
        initial_state: [0; 32],
        rules: [0; 32],
        parameters: rules.order.hash(),
        reward_table: [0; 32],
        pool: [0; 32],
        guards: [0; 32],
        tokenizer: [0; 32],
    };
    BlockHistory::new(&genesis, &rules.order).unwrap()
}

fn open(dir: &Scratch) -> Archive {
    Archive::open(&dir.0, &order(), Check::Sample).unwrap()
}

/// The active table's fixed policy-1 rate, 1/32 with minimum 1.
fn rate() -> SampleRate {
    let rate = PriceTerms::from_table(&ParameterTable::active())
        .unwrap()
        .sample;
    assert_eq!(rate, SampleRate::POLICY_1);
    rate
}

fn registry() -> Registry {
    Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|family| {
                let mut family = *family;
                family.enabled = true;
                family
            })
            .collect(),
    )
    .unwrap()
}

fn schedule(scale: u32, level: u8) -> Schedule {
    let registry = registry();
    Plan::new(&registry, scale, vec![level; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

/// r=1 with all 32 enabled: R = 1544 + 31×16 + 64 = 2104 and 49+33 = 82
/// sampled positions per comparison (06:1161).
fn wide(comparisons: u64, q: u64) -> SampleShape {
    let schedule = schedule(1, 0);
    let items =
        ComparisonShape::regular(BlockVersion::Active, Some(&schedule), comparisons).unwrap();
    SampleShape::new(items, Some(&schedule), rate(), q).unwrap()
}

fn envelope(shape: &SampleShape, nonce: u128, version: BlockVersion) -> HeaderEnvelope {
    let mut fields = archive::tests::header();
    fields.height = 474;
    fields.bond = 1;
    fields.item_count = shape.rows_per_comparison() * shape.comparisons();
    fields.nonce = nonce;
    HeaderEnvelope::new(version, fields)
}

fn target(shape: &SampleShape, nonce: u128) -> (HeaderEnvelope, Target) {
    let header = envelope(shape, nonce, BlockVersion::Active);
    let target = Target::active(&header).unwrap();
    (header, target)
}

fn held(header: &HeaderEnvelope, shape: &SampleShape) -> HeldInputs {
    HeldInputs {
        package_bytes: header.fields().package_bytes,
        endpoints: shape.comparisons() + 1,
    }
}

const ROOM: FullCheck = FullCheck {
    required: 1000,
    available: Some(1000),
};

fn memory() -> MemoryAllowance {
    MemoryAllowance::new(Some(u128::MAX))
}

fn hex(id: Hash) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn record_path(dir: &Scratch, id: Hash) -> PathBuf {
    dir.chain().join(format!("{}.sample", hex(id)))
}

fn marker_path(dir: &Scratch, id: Hash) -> PathBuf {
    dir.chain().join(format!("{}.checking", hex(id)))
}

/// Names and lengths of every file in the chain directory except the
/// shared journal, which the archive itself writes on open.
fn listing(dir: &Scratch) -> Vec<(String, u64)> {
    let entries: Vec<_> = fs::read_dir(dir.chain())
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    let present: std::collections::BTreeSet<_> =
        entries.iter().map(fs::DirEntry::file_name).collect();
    let mut names: Vec<_> = entries
        .into_iter()
        // On Windows each sample record is a redo publication with a
        // `redo-<name>` workspace directory beside it, the same for every
        // choice. Only a workspace of a listed record is left out.
        .filter(|entry| {
            let name = entry.file_name().into_string().unwrap();
            !(cfg!(windows)
                && entry.file_type().unwrap().is_dir()
                && name
                    .strip_prefix("redo-")
                    .is_some_and(|target| present.contains(std::ffi::OsStr::new(target))))
        })
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            let name = match name.split_once('.') {
                Some((id, suffix)) if id.len() == 64 => format!("<id>.{suffix}"),
                _ => name,
            };
            (name, entry.metadata().unwrap().len())
        })
        .filter(|(name, _)| name.starts_with("<id>") || name.contains("sample"))
        .collect();
    names.sort();
    names
}

/// Damage a published record or marker. On Windows, update the redo
/// journal as well so the reader checks the bytes against the record grammar.
fn rewrite(path: &std::path::Path, bytes: &[u8]) {
    archive::write_journal_fixture(path, bytes);
}

/// Deterministic test entropy. Production draws use fresh private words.
fn words(seed: u64) -> impl FnMut() -> Option<u64> {
    let mut state = seed;
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Some(z ^ (z >> 31))
    }
}

/// Unbiased sparse partial Fisher–Yates of `k` values from `0..n`.
fn sparse(n: u64, k: u64, word: &mut impl FnMut() -> Option<u64>) -> Option<Vec<u64>> {
    let mut swapped = HashMap::new();
    let mut out = Vec::new();
    for i in 0..k {
        let bound = n - i;
        let pick = loop {
            let w = word()?;
            if w >= bound.wrapping_neg() % bound {
                break w % bound;
            }
        };
        let j = i + pick;
        let chosen = *swapped.get(&j).unwrap_or(&j);
        let displaced = *swapped.get(&i).unwrap_or(&i);
        swapped.insert(j, displaced);
        out.push(chosen);
    }
    out.sort_unstable();
    Some(out)
}

fn draw_from(shape: &SampleShape, mut word: impl FnMut() -> Option<u64>) -> Option<Choices> {
    let mut pairs = Vec::new();
    for pair in sparse(shape.comparisons(), shape.q(), &mut word)? {
        let mut positions = Vec::new();
        for stratum in shape.strata() {
            for offset in sparse(stratum.size, stratum.quota, &mut word)? {
                positions.push(stratum.first + offset);
            }
        }
        pairs.push(PairChoice { pair, positions });
    }
    Some(Choices::new(pairs))
}

fn seeded(seed: u64) -> impl FnOnce(&SampleShape) -> Option<Choices> {
    move |shape| draw_from(shape, words(seed))
}

type Draw = Box<dyn FnOnce(&SampleShape) -> Option<Choices>>;

fn never(_: &SampleShape) -> Option<Choices> {
    panic!("a mined ID drew twice");
}

/// An independent framing of the version 3 record, one argument per field.
#[allow(clippy::too_many_arguments)]
fn hand_framed(
    id: Hash,
    version: u16,
    rows: u64,
    comparisons: u64,
    first: u64,
    layout: Hash,
    mode: u8,
    q: Option<u64>,
    pairs: &[(u64, Vec<u64>)],
) -> Vec<u8> {
    let mut raw = vec![3];
    raw.extend_from_slice(&id);
    raw.extend_from_slice(&version.to_le_bytes());
    for value in [rows, comparisons, first] {
        raw.extend_from_slice(&value.to_le_bytes());
    }
    raw.extend_from_slice(&layout);
    raw.push(mode);
    if let Some(q) = q {
        raw.extend_from_slice(&q.to_le_bytes());
    }
    for (pair, positions) in pairs {
        raw.extend_from_slice(&pair.to_le_bytes());
        raw.extend_from_slice(&(positions.len() as u64).to_le_bytes());
        for position in positions {
            raw.extend_from_slice(&position.to_le_bytes());
        }
    }
    reseal(raw)
}

fn layout_of(rows: u64, strata: &[Stratum]) -> Hash {
    const TYPE: &[u8] = b"NacreLocalSampleLayout";
    let mut digest = Hasher::new(HashContext::ApiObject);
    digest.update(&[TYPE.len() as u8]);
    digest.update(TYPE);
    digest.update(&rows.to_le_bytes());
    digest.update(&(strata.len() as u64).to_le_bytes());
    for stratum in strata {
        for value in [stratum.first, stratum.size, stratum.quota] {
            digest.update(&value.to_le_bytes());
        }
    }
    digest.finalize()
}

/// Append the independently computed seal to unsealed content.
fn reseal(mut content: Vec<u8>) -> Vec<u8> {
    const TYPE: &[u8] = b"NacreLocalSampleChoices";
    let mut digest = Hasher::new(HashContext::ApiObject);
    digest.update(&[TYPE.len() as u8]);
    digest.update(TYPE);
    digest.update(&content);
    content.extend_from_slice(&digest.finalize());
    content
}

fn unsealed(raw: &[u8]) -> Vec<u8> {
    raw[..raw.len() - SEAL_BYTES as usize].to_vec()
}

fn pairs_of(choices: &Choices) -> Vec<(u64, Vec<u64>)> {
    choices
        .pairs()
        .iter()
        .map(|pair| (pair.pair, pair.positions.clone()))
        .collect()
}

#[test]
fn shapes_follow_the_frozen_schedule() {
    // The stored strata alone: zero scale and the migration comparison.
    let zero = schedule(0, 0);
    let regular = ComparisonShape::regular(BlockVersion::Active, Some(&zero), 3).unwrap();
    let shape = SampleShape::new(regular, Some(&zero), rate(), 2).unwrap();
    assert_eq!((shape.rows_per_comparison(), shape.positions()), (1544, 49));
    let migration = SampleShape::new(ComparisonShape::migration(), None, rate(), 1).unwrap();
    assert_eq!(
        (migration.rows_per_comparison(), migration.positions()),
        (1544, 49)
    );
    assert_eq!(migration.comparisons(), 1);
    let quotas: Vec<_> = migration.strata().iter().map(|s| s.quota).collect();
    assert_eq!(quotas, [30, 2, 16, 1]);

    // 06:1161–1165: r=1 adds 31+2, r=2 with every high factor 2 adds 66.
    let shape = wide(2, 1);
    assert_eq!((shape.rows_per_comparison(), shape.positions()), (2104, 82));
    assert_eq!(shape.strata().len(), 4 + 32);
    let raised = schedule(2, 1);
    let items = ComparisonShape::regular(BlockVersion::Active, Some(&raised), 1).unwrap();
    let shape = SampleShape::new(items, Some(&raised), rate(), 1).unwrap();
    assert_eq!(
        (shape.rows_per_comparison(), shape.positions()),
        (2664, 115)
    );
    assert_eq!(shape.strata().len(), 4 + 64);
    // Each nonempty band is its own stratum at its frozen first position.
    for (stratum, band) in shape.strata()[4..].iter().zip(raised.bands()) {
        assert_eq!(stratum.first, band.first());
        assert_eq!(stratum.size, u64::from(band.quota()));
        assert_eq!(stratum.quota, u64::from(band.quota()).div_ceil(32).max(1));
    }

    // q is 1..=m+n: test 0, 1, N and N+1.
    let schedule = schedule(1, 0);
    let items = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 3).unwrap();
    for (q, fits) in [(0, false), (1, true), (3, true), (4, false)] {
        assert_eq!(
            SampleShape::new(items, Some(&schedule), rate(), q).is_ok(),
            fits,
            "q={q}"
        );
    }
    // A narrow item list never takes a wide schedule, and the reverse.
    let narrow = ComparisonShape::regular(BlockVersion::Active, Some(&zero), 3).unwrap();
    assert!(matches!(
        SampleShape::new(narrow, Some(&schedule), rate(), 1),
        Err(Failure::Invalid("sample shape rows"))
    ));
    assert!(matches!(
        SampleShape::new(items, None, rate(), 1),
        Err(Failure::Invalid("sample shape rows"))
    ));
    assert!(matches!(
        SampleShape::new(ComparisonShape::ordinary(), None, rate(), 1),
        Err(Failure::Invalid("sample without rows"))
    ));

    // The target is the v7 mined ID with the shape's exact row count.
    let shape = wide(3, 2);
    let prepared = envelope(&shape, 0, BlockVersion::Prepared);
    assert!(matches!(
        Target::active(&prepared),
        Err(Failure::Invalid("policy-1 sample target"))
    ));
    let (header, target) = target(&shape, 0);
    assert_eq!(target.id(), header.id());
    assert_ne!(target.id(), header.fields().id());
    for delta in [-1i64, 1] {
        let mut fields = header.fields().clone();
        fields.item_count = fields.item_count.checked_add_signed(delta).unwrap();
        let other = Target::active(&HeaderEnvelope::new(BlockVersion::Active, fields)).unwrap();
        assert!(matches!(
            shape.encode_all(&other),
            Err(Failure::Invalid("sample target rows"))
        ));
    }
}

#[test]
fn record_bytes_are_hand_framed_and_fixed_width() {
    let shape = wide(3, 2);
    let (_, target) = target(&shape, 0);
    let layout = layout_of(2104, shape.strata());
    let choices = draw_from(&shape, words(1)).unwrap();
    let raw = shape.encode_sample(&target, &choices).unwrap();
    let expected = hand_framed(
        target.id(),
        7,
        2104,
        3,
        1,
        layout,
        1,
        Some(2),
        &pairs_of(&choices),
    );
    assert_eq!(raw, expected);
    // 92-byte prefix, q, q × (pair, count, 82 positions) and the seal.
    assert_eq!(raw.len() as u64, 92 + 8 + 2 * (16 + 8 * 82) + 32);
    assert_eq!(shape.sample_bytes().unwrap(), raw.len() as u64);
    assert_eq!(&raw[..1], [RECORD_VERSION]);

    // Another draw has the same length: the file never reveals a choice.
    let other = draw_from(&shape, words(2)).unwrap();
    assert_ne!(other, choices);
    assert_eq!(
        shape.encode_sample(&target, &other).unwrap().len(),
        raw.len()
    );

    let all = shape.encode_all(&target).unwrap();
    assert_eq!(
        all,
        hand_framed(target.id(), 7, 2104, 3, 1, layout, 0, None, &[])
    );
    assert_eq!(all.len() as u64, ALL_BYTES);
    assert_eq!(ALL_BYTES, 124);

    // A migration comparison is the first wire comparison 0.
    let migration = SampleShape::new(ComparisonShape::migration(), None, rate(), 1).unwrap();
    let (_, moved) = self::target(&migration, 0);
    let one = draw_from(&migration, words(3)).unwrap();
    assert_eq!(
        migration.encode_sample(&moved, &one).unwrap(),
        hand_framed(
            moved.id(),
            7,
            1544,
            1,
            0,
            layout_of(1544, migration.strata()),
            1,
            Some(1),
            &pairs_of(&one),
        )
    );
}

#[test]
fn persists_before_scoring_and_reuses_after_restart() {
    let dir = Scratch::new();
    let shape = wide(3, 2);
    let (header, target) = target(&shape, 0);
    let draws = Cell::new(0);
    let scored = RefCell::new(Vec::new());
    let archive = open(&dir);
    let outcome = check(
        &archive,
        &target,
        &shape,
        Check::Sample,
        held(&header, &shape),
        ROOM,
        memory(),
        |shape| {
            // The start marker is durable before randomness is used.
            assert!(marker_path(&dir, target.id()).exists());
            assert!(!record_path(&dir, target.id()).exists());
            draws.set(draws.get() + 1);
            draw_from(shape, words(7))
        },
        |index| {
            // The record is durable before the first scoring call.
            assert!(record_path(&dir, target.id()).exists());
            scored.borrow_mut().push(index);
            Ok(false)
        },
    )
    .unwrap();
    assert_eq!(outcome, Outcome::Passed);
    assert_eq!(draws.get(), 1);
    let first = scored.take();
    assert_eq!(first.len(), 2 * 82);
    assert!(first.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(first.iter().all(|&index| index < 3 * 2104));

    // Flat leaves use the shape's checked conversion.
    let Saved::Valid(Choice::Sample(saved)) =
        saved(&archive, &target, &shape, memory(), &mut None).unwrap()
    else {
        panic!("sample record missing");
    };
    let items = ComparisonShape::regular(BlockVersion::Active, Some(&schedule(1, 0)), 3).unwrap();
    let mut expected = Vec::new();
    for pair in saved.pairs() {
        for &position in &pair.positions {
            expected.push(items.index(pair.pair + 1, position).unwrap());
        }
    }
    assert_eq!(first, expected);
    let saved_bytes = fs::read(record_path(&dir, target.id())).unwrap();

    // Restart: the same record is reused byte for byte, never redrawn.
    drop(archive);
    let archive = open(&dir);
    let mut again = Vec::new();
    check(
        &archive,
        &target,
        &shape,
        Check::Sample,
        held(&header, &shape),
        ROOM,
        memory(),
        never,
        |index| {
            again.push(index);
            Ok(false)
        },
    )
    .unwrap();
    assert_eq!(again, first);
    assert_eq!(
        fs::read(record_path(&dir, target.id())).unwrap(),
        saved_bytes
    );

    // A mismatch ends at the first differing chosen row and keeps the record.
    let differing = first[5];
    let mut calls = 0;
    let outcome = check(
        &archive,
        &target,
        &shape,
        Check::Sample,
        held(&header, &shape),
        ROOM,
        memory(),
        never,
        |index| {
            calls += 1;
            Ok(index == differing)
        },
    )
    .unwrap();
    assert_eq!(outcome, Outcome::Mismatch(differing));
    assert_eq!(calls, 6);
    assert_eq!(
        fs::read(record_path(&dir, target.id())).unwrap(),
        saved_bytes
    );
}

#[test]
fn detach_and_return_keep_the_choice_for_the_mined_id() {
    let dir = Scratch::new();
    let shape = wide(4, 3);
    let (first_header, first) = target(&shape, 0);
    // A sibling at the same height and parent with a different nonce.
    let (second_header, second) = target(&shape, 1);
    assert_ne!(first.id(), second.id());
    let pick = |archive: &Archive, header: &HeaderEnvelope, target: &Target, draw| {
        choose(
            archive,
            target,
            &shape,
            Check::Sample,
            held(header, &shape),
            ROOM,
            memory(),
            draw,
        )
        .unwrap()
    };
    let draw = |seed| -> Draw { Box::new(seeded(seed)) };
    let archive = open(&dir);
    let original = pick(&archive, &first_header, &first, draw(11));
    // Detach: the other branch's block gets its own fresh choice.
    let rival = pick(&archive, &second_header, &second, draw(12));
    assert_ne!(original.choice(), rival.choice());
    drop(archive);

    // Restart on the rival branch, then return to the first mined ID.
    let archive = open(&dir);
    assert_eq!(
        pick(&archive, &second_header, &second, Box::new(never)),
        rival
    );
    assert_eq!(
        pick(&archive, &first_header, &first, Box::new(never)),
        original
    );
    assert_eq!(
        pick(&archive, &second_header, &second, Box::new(never)),
        rival
    );

    // The v6 identity of the same fields is a different mined ID with no
    // record; the v7 record is invisible to the policy-0 reader.
    assert!(archive.read_plan(first_header.fields()).unwrap().is_none());
    assert_eq!(listing(&dir).len(), 4);
}

/// One saved valid record and its pieces for mutation.
struct Saved1 {
    dir: Scratch,
    shape: SampleShape,
    header: HeaderEnvelope,
    target: Target,
    choices: Choices,
    raw: Vec<u8>,
}

fn saved_one() -> Saved1 {
    let dir = Scratch::new();
    let shape = wide(3, 2);
    let (header, target) = target(&shape, 0);
    let archive = open(&dir);
    let persisted = choose(
        &archive,
        &target,
        &shape,
        Check::Sample,
        held(&header, &shape),
        ROOM,
        memory(),
        seeded(5),
    )
    .unwrap();
    let Choice::Sample(choices) = persisted.choice().clone() else {
        panic!("expected a sample");
    };
    let raw = fs::read(record_path(&dir, target.id())).unwrap();
    Saved1 {
        dir,
        shape,
        header,
        target,
        choices,
        raw,
    }
}

/// Byte offset of the first position of pair `j`.
fn position_offset(shape: &SampleShape, j: usize) -> usize {
    PREFIX_BYTES as usize + 8 + j * (16 + 8 * shape.positions() as usize) + 16
}

fn put_u64(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn get_u64(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at + 8].try_into().unwrap())
}

/// Rewrite the positions of pair `j` and reseal the record.
fn with_positions(fixture: &Saved1, j: usize, positions: &[u64]) -> Vec<u8> {
    let mut content = unsealed(&fixture.raw);
    let at = position_offset(&fixture.shape, j);
    for (i, &position) in positions.iter().enumerate() {
        put_u64(&mut content, at + 8 * i, position);
    }
    reseal(content)
}

#[test]
fn rejects_damaged_or_foreign_records_and_checks_all() {
    let fixture = saved_one();
    let Saved1 {
        shape,
        target,
        choices,
        raw,
        ..
    } = &fixture;
    let pairs = pairs_of(choices);
    let layout = layout_of(2104, shape.strata());
    let positions = &pairs[0].1;
    let frame = |pairs: &[(u64, Vec<u64>)], q: u64| {
        hand_framed(target.id(), 7, 2104, 3, 1, layout, 1, Some(q), pairs)
    };
    assert_eq!(frame(&pairs, 2), *raw);

    // The last stratum is family 31 at 2088..2104, the band boundary
    // before it is family 30 at 2072..2088.
    let last = shape.strata().last().copied().unwrap();
    assert_eq!((last.first, last.size, last.quota), (2088, 16, 1));
    let in_last = positions.iter().position(|&p| p >= last.first).unwrap();
    let mut moved = positions.clone();
    // Into the previous band, keeping order and the total count.
    moved[in_last] = last.first - 1;
    // The fixed seed keeps the move distinct from family 30's own choice.
    assert!(!positions.contains(&(last.first - 1)));
    let mut duplicate = positions.clone();
    duplicate[1] = duplicate[0];
    let mut at_limit = positions.clone();
    at_limit[in_last] = 2104;
    let mut below_limit = positions.clone();
    below_limit[in_last] = 2103;
    let mut reordered = positions.clone();
    reordered.swap(0, 1);

    let narrow = SampleShape::new(
        ComparisonShape::regular(BlockVersion::Active, Some(&schedule(0, 0)), 3).unwrap(),
        Some(&schedule(0, 0)),
        rate(),
        2,
    )
    .unwrap();
    let legacy = {
        // The policy-0 grammar: flat indices split by 1544.
        let mut raw = vec![2];
        target.id().encode(&mut raw);
        raw.push(1);
        VarU64(49).encode(&mut raw);
        for index in 0..49u64 {
            index.encode(&mut raw);
        }
        raw
    };
    let sealed = |mut content: Vec<u8>| {
        let at = content.len() - 1;
        content[at] ^= 1;
        content
    };
    let other_id = {
        let (_, other) = self::target(shape, 99);
        other.id()
    };
    let mut cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("empty file", vec![], "empty sample record"),
        (
            "mixed-width legacy record",
            legacy.clone(),
            "legacy sample record",
        ),
        (
            "unknown version",
            {
                let mut c = unsealed(raw);
                c[0] = 4;
                reseal(c)
            },
            "sample record version",
        ),
        (
            "short of the full form",
            reseal(vec![3; 91]),
            "sample record length",
        ),
        ("flipped seal", sealed(raw.clone()), "sample record seal"),
        (
            "torn write",
            raw[..raw.len() / 2].to_vec(),
            "sample record seal",
        ),
        (
            "copied from another mined ID",
            {
                let mut c = unsealed(raw);
                c[1..33].copy_from_slice(&other_id);
                reseal(c)
            },
            "sample record block",
        ),
        (
            "v6 header version",
            {
                let mut c = unsealed(raw);
                c[33..35].copy_from_slice(&6u16.to_le_bytes());
                reseal(c)
            },
            "sample record header version",
        ),
        (
            "narrow rows for a wide list",
            hand_framed(target.id(), 7, 1544, 3, 1, layout, 1, Some(2), &pairs),
            "sample record shape",
        ),
        (
            "one comparison too many",
            hand_framed(target.id(), 7, 2104, 4, 1, layout, 1, Some(2), &pairs),
            "sample record shape",
        ),
        (
            "first comparison zero",
            hand_framed(target.id(), 7, 2104, 3, 0, layout, 1, Some(2), &pairs),
            "sample record shape",
        ),
        (
            "layout of another schedule",
            hand_framed(
                target.id(),
                7,
                2104,
                3,
                1,
                layout_of(1544, narrow.strata()),
                1,
                Some(2),
                &pairs,
            ),
            "sample record layout",
        ),
        (
            "unknown mode",
            hand_framed(target.id(), 7, 2104, 3, 1, layout, 2, Some(2), &pairs),
            "sample record mode",
        ),
        (
            "full form with a suffix",
            hand_framed(target.id(), 7, 2104, 3, 1, layout, 0, Some(2), &[]),
            "sample record length",
        ),
        ("q zero", frame(&[], 0), "sample comparison count"),
        (
            "q one below",
            frame(&pairs[..1], 1),
            "sample comparison count",
        ),
        (
            "q one below in the count",
            frame(&pairs, 1),
            "sample comparison count",
        ),
        (
            "q one above in the count",
            frame(&pairs, 3),
            "sample comparison count",
        ),
        // A complete q+1 record exceeds the shape's length and is never read.
        (
            "q one above",
            frame(&[pairs.clone(), vec![(2, positions.clone())]].concat(), 3),
            "sample record length",
        ),
        (
            "missing last byte",
            reseal(unsealed(raw)[..raw.len() - 33].to_vec()),
            "sample record length",
        ),
        (
            "extra byte",
            reseal([unsealed(raw), vec![0]].concat()),
            "sample record length",
        ),
        (
            "duplicate comparison",
            frame(&[pairs[0].clone(), pairs[0].clone()], 2),
            "duplicate sample comparison",
        ),
        (
            "reordered comparisons",
            frame(&[pairs[1].clone(), pairs[0].clone()], 2),
            "sample comparison order",
        ),
        (
            "comparison index N",
            frame(&[pairs[0].clone(), (3, pairs[1].1.clone())], 2),
            "sample comparison index",
        ),
        (
            "wrong position count",
            {
                let mut c = unsealed(raw);
                put_u64(&mut c, PREFIX_BYTES as usize + 8 + 8, 81);
                reseal(c)
            },
            "sample position count",
        ),
        (
            "duplicate replacing a member",
            with_positions(&fixture, 0, &duplicate),
            "duplicate sample position",
        ),
        (
            "reordered positions",
            with_positions(&fixture, 0, &reordered),
            "sample position order",
        ),
        (
            "position R",
            with_positions(&fixture, 0, &at_limit),
            "sample position",
        ),
    ];
    cases.push((
        "wrong band",
        with_positions(&fixture, 0, &moved),
        "sample band count",
    ));

    let dir = &fixture.dir;
    let path = record_path(dir, target.id());
    let archive = open(dir);
    assert_eq!(
        saved(&archive, target, shape, memory(), &mut None).unwrap(),
        Saved::Valid(Choice::Sample(choices.clone()))
    );
    // Comparison N−1 is usable where N is not.
    assert!(pairs[0].0 < 2);
    rewrite(
        &path,
        &frame(&[pairs[0].clone(), (2, pairs[1].1.clone())], 2),
    );
    assert!(matches!(
        saved(&archive, target, shape, memory(), &mut None).unwrap(),
        Saved::Valid(Choice::Sample(_))
    ));
    // R−1 stays in the last band with the same count: usable.
    rewrite(&path, &with_positions(&fixture, 0, &below_limit));
    assert!(matches!(
        saved(&archive, target, shape, memory(), &mut None).unwrap(),
        Saved::Valid(Choice::Sample(_))
    ));
    for (name, bytes, reason) in cases {
        rewrite(&path, &bytes);
        assert_eq!(
            saved(&archive, target, shape, memory(), &mut None).unwrap(),
            Saved::Unusable(reason),
            "{name}"
        );
        let before = listing(dir);
        let persisted = choose(
            &archive,
            target,
            shape,
            Check::Sample,
            held(&fixture.header, shape),
            ROOM,
            memory(),
            never,
        )
        .unwrap();
        assert_eq!(persisted.choice(), &Choice::All, "{name}");
        assert!(persisted.retains_full(), "{name}");
        // Nothing changes before the full check passes, and a retry is the same.
        assert_eq!(listing(dir), before, "{name}");
        assert_eq!(fs::read(&path).unwrap(), bytes, "{name}");
        let retry = choose(
            &archive,
            target,
            shape,
            Check::Sample,
            held(&fixture.header, shape),
            ROOM,
            memory(),
            never,
        )
        .unwrap();
        assert_eq!(retry, persisted, "{name}");
        println!("sample reload {name}: unusable ({reason}), checks all rows");
    }

    // An oversized file is refused by its length without being read.
    rewrite(&path, &vec![3; shape.sample_bytes().unwrap() as usize + 1]);
    assert_eq!(
        saved(&archive, target, shape, memory(), &mut None).unwrap(),
        Saved::Unusable("sample record length")
    );

    // Marker damage: a sample needs the empty marker its draw wrote first.
    rewrite(&path, raw);
    let marker = marker_path(dir, target.id());
    archive::remove_journal_fixture(&marker);
    assert_eq!(
        archive.private_marker(target.id()).unwrap(),
        PrivateMarker::Absent
    );
    assert_eq!(
        saved(&archive, target, shape, memory(), &mut None).unwrap(),
        Saved::Unusable("missing sample marker")
    );
    rewrite(&marker, &[0]);
    assert_eq!(
        archive.private_marker(target.id()).unwrap(),
        PrivateMarker::Corrupt
    );
    assert_eq!(
        saved(&archive, target, shape, memory(), &mut None).unwrap(),
        Saved::Unusable("corrupt sample marker")
    );
    archive::remove_journal_fixture(&path);
    assert_eq!(
        saved(&archive, target, shape, memory(), &mut None).unwrap(),
        Saved::Unusable("corrupt sample marker")
    );

    // After the full check passes, the result is retained and reused. A
    // pinned reader of the replaced record keeps the bytes it opened.
    rewrite(&path, raw);
    let pinned = fs::File::open(&path).unwrap();
    let mut scored = 0u64;
    let outcome = check(
        &archive,
        target,
        shape,
        Check::Sample,
        held(&fixture.header, shape),
        ROOM,
        memory(),
        never,
        |_| {
            scored += 1;
            Ok(false)
        },
    )
    .unwrap();
    assert_eq!(outcome, Outcome::Passed);
    assert_eq!(scored, 3 * 2104);
    let mut old = Vec::new();
    std::io::Read::read_to_end(&mut &pinned, &mut old).unwrap();
    assert_eq!(old, *raw);
    assert_eq!(fs::read(&path).unwrap(), shape.encode_all(target).unwrap());
    let reused = choose(
        &archive,
        target,
        shape,
        Check::Sample,
        held(&fixture.header, shape),
        ROOM,
        memory(),
        never,
    )
    .unwrap();
    assert_eq!(reused.choice(), &Choice::All);
    assert!(!reused.retains_full());
}

#[test]
fn policy_records_never_cross() {
    let dir = Scratch::new();
    let archive = open(&dir);
    let shape = SampleShape::new(
        ComparisonShape::regular(BlockVersion::Active, Some(&schedule(0, 0)), 1).unwrap(),
        Some(&schedule(0, 0)),
        rate(),
        1,
    )
    .unwrap();
    let (header, target) = target(&shape, 0);
    let fields = header.fields().clone();
    assert_eq!(fields.item_count, 1544);

    // The policy-0 bytes are unchanged: tag 2, v6 ID, sample, count, u64s.
    let rows: Vec<u64> = (0..49).collect();
    archive
        .write_plan(&fields, &CheckPlan::Sample(rows.clone()))
        .unwrap();
    let mut legacy = vec![2];
    fields.id().encode(&mut legacy);
    legacy.push(1);
    VarU64(49).encode(&mut legacy);
    for index in &rows {
        index.encode(&mut legacy);
    }
    assert_eq!(fs::read(record_path(&dir, fields.id())).unwrap(), legacy);

    // Both versions of one history coexist under their own mined IDs.
    choose(
        &archive,
        &target,
        &shape,
        Check::Sample,
        held(&header, &shape),
        ROOM,
        memory(),
        seeded(3),
    )
    .unwrap();
    assert!(matches!(
        archive.read_plan(&fields).unwrap(),
        Some(CheckPlan::Sample(saved)) if saved == rows
    ));
    assert!(matches!(
        saved(&archive, &target, &shape, memory(), &mut None).unwrap(),
        Saved::Valid(Choice::Sample(_))
    ));

    // Even at R = 1544 a legacy record never describes a v7 list.
    let v7 = fs::read(record_path(&dir, target.id())).unwrap();
    rewrite(&record_path(&dir, target.id()), &legacy);
    assert_eq!(
        saved(&archive, &target, &shape, memory(), &mut None).unwrap(),
        Saved::Unusable("legacy sample record")
    );
    // And the policy-0 reader refuses a version 3 record as unusable.
    rewrite(&record_path(&dir, fields.id()), &v7);
    assert!(matches!(
        archive.read_plan(&fields),
        Err(Failure::Invalid("unbound sample plan"))
    ));
}

#[test]
fn falls_back_to_all_or_waits() {
    let shape = wide(3, 2);
    let (header, target) = target(&shape, 0);
    let run =
        |archive: &Archive,
         target: &Target,
         mode: Check,
         full: FullCheck,
         memory: MemoryAllowance,
         held: HeldInputs,
         draw: Draw| { choose(archive, target, &shape, mode, held, full, memory, draw) };
    let held = held(&header, &shape);

    // Randomness failure: all rows when capacity fits, else wait. The
    // equality is the limit: test required−1, required and required+1.
    for (available, fits) in [
        (None, false),
        (Some(999), false),
        (Some(1000), true),
        (Some(1001), true),
    ] {
        let dir = Scratch::new();
        let archive = open(&dir);
        let full = FullCheck {
            required: 1000,
            available,
        };
        let result = run(
            &archive,
            &target,
            Check::Sample,
            full,
            memory(),
            held,
            Box::new(|_| None),
        );
        if fits {
            let persisted = result.unwrap();
            assert_eq!(persisted.choice(), &Choice::All);
            assert!(persisted.retains_full());
        } else {
            assert!(matches!(result, Err(Failure::Pending)), "{available:?}");
        }
        // The marker made the draw final either way. A retry never redraws.
        assert_eq!(listing(&dir), [("<id>.checking".to_string(), 0)]);
        let retry = run(
            &archive,
            &target,
            Check::Sample,
            full,
            memory(),
            held,
            Box::new(never),
        );
        assert_eq!(retry.is_ok(), fits);
        assert_eq!(listing(&dir), [("<id>.checking".to_string(), 0)]);
    }

    // A draw that breaks the shape is never persisted.
    let dir = Scratch::new();
    let archive = open(&dir);
    let short = Box::new(|shape: &SampleShape| {
        let choices = draw_from(shape, words(1))?;
        Some(Choices::new(choices.pairs()[..1].to_vec()))
    });
    let persisted = run(
        &archive,
        &target,
        Check::Sample,
        ROOM,
        memory(),
        held,
        short,
    )
    .unwrap();
    assert_eq!(persisted.choice(), &Choice::All);
    assert!(!record_path(&dir, target.id()).exists());

    // Zero bond replays every row and writes nothing.
    let mut fields = header.fields().clone();
    fields.bond = 0;
    let unbonded = Target::active(&HeaderEnvelope::new(BlockVersion::Active, fields)).unwrap();
    let dir = Scratch::new();
    let archive = open(&dir);
    let persisted = run(
        &archive,
        &unbonded,
        Check::Sample,
        ROOM,
        memory(),
        held,
        Box::new(never),
    )
    .unwrap();
    assert_eq!(persisted.choice(), &Choice::All);
    assert!(!persisted.retains_full());
    assert!(listing(&dir).is_empty());
    assert!(retain_full(&archive, &unbonded, &shape, &persisted).is_ok());
    assert!(listing(&dir).is_empty());

    // An operator audit is separate: it leaves a saved sample untouched.
    let dir = Scratch::new();
    let archive = open(&dir);
    run(
        &archive,
        &target,
        Check::Sample,
        ROOM,
        memory(),
        held,
        Box::new(seeded(4)),
    )
    .unwrap();
    let before = fs::read(record_path(&dir, target.id())).unwrap();
    let audit = check(
        &archive,
        &target,
        &shape,
        Check::All,
        held,
        ROOM,
        memory(),
        never,
        |_| Ok(false),
    )
    .unwrap();
    assert_eq!(audit, Outcome::Passed);
    assert_eq!(fs::read(record_path(&dir, target.id())).unwrap(), before);

    // Unknown or short memory waits before any read, marker or draw.
    let dir = Scratch::new();
    let archive = open(&dir);
    let need =
        u128::from(shape.sample_bytes().unwrap()) + 2 * (size_of::<PairChoice>() as u128 + 8 * 82);
    for (available, fits) in [(None, false), (Some(need - 1), false), (Some(need), true)] {
        let result = run(
            &archive,
            &target,
            Check::Sample,
            ROOM,
            MemoryAllowance::new(available),
            held,
            if fits {
                Box::new(seeded(9))
            } else {
                Box::new(never)
            },
        );
        if fits {
            assert!(result.is_ok());
        } else {
            assert!(
                matches!(result, Err(Failure::CapacityPending(_))),
                "{available:?}"
            );
            assert!(listing(&dir).is_empty());
        }
    }

    // Missing package or endpoint inputs wait before anything is chosen.
    let dir = Scratch::new();
    let archive = open(&dir);
    for partial in [
        HeldInputs {
            endpoints: 3,
            ..held
        },
        HeldInputs {
            package_bytes: held.package_bytes - 1,
            ..held
        },
    ] {
        let result = run(
            &archive,
            &target,
            Check::Sample,
            ROOM,
            memory(),
            partial,
            Box::new(never),
        );
        assert!(matches!(result, Err(Failure::Pending)));
        assert!(listing(&dir).is_empty());
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn interrupted_first_write_never_redraws() {
    use crate::node::descriptor_tests::fail_sync;

    const EIO: i32 = 5;
    let shape = wide(3, 2);
    let (header, target) = target(&shape, 0);
    let held = held(&header, &shape);
    let attempt = |archive: &Archive,
                   draws: &Cell<u32>,
                   scored: &Cell<u32>,
                   seed: u64|
     -> crate::node::Result<Outcome> {
        check(
            archive,
            &target,
            &shape,
            Check::Sample,
            held,
            ROOM,
            memory(),
            |shape| {
                draws.set(draws.get() + 1);
                draw_from(shape, words(seed))
            },
            |_| {
                scored.set(scored.get() + 1);
                Ok(false)
            },
        )
    };

    // The marker's directory sync fails: no draw and no scoring. The marker
    // may be visible, so the retry checks every row instead of drawing.
    for complete in [false, true] {
        let dir = Scratch::new();
        let archive = open(&dir);
        let (draws, scored) = (Cell::new(0), Cell::new(0));
        let result = fail_sync("sample marker", EIO, complete, || {
            attempt(&archive, &draws, &scored, 1)
        });
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(EIO)));
        assert_eq!((draws.get(), scored.get()), (0, 0));
        drop(archive);
        let archive = open(&dir);
        assert_eq!(
            saved(&archive, &target, &shape, memory(), &mut None).unwrap(),
            Saved::Unusable("interrupted sample record")
        );
        assert_eq!(
            attempt(&archive, &draws, &scored, 2).unwrap(),
            Outcome::Passed
        );
        assert_eq!((draws.get(), scored.get()), (0, 3 * 2104));
        assert_eq!(
            fs::read(record_path(&dir, target.id())).unwrap(),
            shape.encode_all(&target).unwrap()
        );
        println!("sample marker sync failure (complete={complete}): no draw, full check on retry");
    }

    // The record's directory sync fails after the draw: nothing is scored.
    // The renamed record is the same draw, reused after its sync.
    for complete in [false, true] {
        let dir = Scratch::new();
        let archive = open(&dir);
        let (draws, scored) = (Cell::new(0), Cell::new(0));
        let result = fail_sync("sample record", EIO, complete, || {
            attempt(&archive, &draws, &scored, 3)
        });
        assert!(matches!(result, Err(Failure::Io(_))));
        assert_eq!((draws.get(), scored.get()), (1, 0));
        let written = fs::read(record_path(&dir, target.id())).unwrap();
        drop(archive);
        let archive = open(&dir);
        assert_eq!(
            attempt(&archive, &draws, &scored, 4).unwrap(),
            Outcome::Passed
        );
        assert_eq!((draws.get(), scored.get()), (1, 2 * 82));
        assert_eq!(fs::read(record_path(&dir, target.id())).unwrap(), written);
        let expected = draw_from(&shape, words(3)).unwrap();
        assert_eq!(
            saved(&archive, &target, &shape, memory(), &mut None).unwrap(),
            Saved::Valid(Choice::Sample(expected))
        );
        println!("sample record sync failure (complete={complete}): no scoring, same draw reused");
    }

    // A crash between the marker and the rename leaves only a partial
    // temporary file: restart checks every row and cleans it up.
    let dir = Scratch::new();
    let archive = open(&dir);
    archive.begin_private_check(target.id()).unwrap();
    let partial = &shape
        .encode_sample(&target, &draw_from(&shape, words(5)).unwrap())
        .unwrap()[..100];
    fs::write(dir.chain().join("sample-pending"), partial).unwrap();
    drop(archive);
    let archive = open(&dir);
    let (draws, scored) = (Cell::new(0), Cell::new(0));
    assert_eq!(
        attempt(&archive, &draws, &scored, 6).unwrap(),
        Outcome::Passed
    );
    assert_eq!((draws.get(), scored.get()), (0, 3 * 2104));
    assert!(!dir.chain().join("sample-pending").exists());
}

#[test]
fn no_observable_per_choice_requests() {
    let shape = wide(5, 3);
    let (header, target) = target(&shape, 0);
    let run = |seed: u64| {
        let dir = Scratch::new();
        let requests = RefCell::new(Vec::new());
        // Every input the check can use is requested before any choice.
        let fetch = |what: String| requests.borrow_mut().push(what);
        fetch(format!("package {}", header.fields().package_bytes));
        for endpoint in 0..=shape.comparisons() {
            fetch(format!("endpoint {endpoint}"));
        }
        let held = HeldInputs {
            package_bytes: header.fields().package_bytes,
            endpoints: requests.borrow().len() as u64 - 1,
        };
        let archive = open(&dir);
        // The planner sizes the write from the shape before any choice.
        let mut plan = capacity::Plan::default();
        plan_write(&archive, &mut plan, &target, &shape).unwrap();
        let planned = plan
            .category(capacity::Category::ItemChecks)
            .additional_disk;
        assert_eq!(planned, u128::from(shape.sample_bytes().unwrap()));
        let drawn = Cell::new(false);
        let mut rows = Vec::new();
        let persisted = choose(
            &archive,
            &target,
            &shape,
            Check::Sample,
            held,
            ROOM,
            memory(),
            |shape| {
                drawn.set(true);
                draw_from(shape, words(seed))
            },
        )
        .unwrap();
        assert!(drawn.get());
        for index in persisted.rows(&shape) {
            rows.push(index.unwrap());
        }
        let status = persisted.status(&shape);
        let files = listing(&dir);
        let choice = persisted.choice().clone();
        (requests.take(), files, status, rows, choice)
    };
    let (requests, files, status, rows, choice) = run(21);
    let (other_requests, other_files, other_status, other_rows, other_choice) = run(22);
    assert_ne!(choice, other_choice);
    assert_ne!(rows, other_rows);
    // Requests, file names, lengths and status are the same for any choice.
    assert_eq!(requests, other_requests);
    assert_eq!(requests.len(), 1 + 6);
    assert_eq!(files, other_files);
    assert_eq!(
        files,
        [
            ("<id>.checking".to_string(), 0),
            ("<id>.sample".to_string(), shape.sample_bytes().unwrap()),
        ]
    );
    assert_eq!(status, other_status);
    assert_eq!(
        status,
        ChoiceStatus {
            full: false,
            comparisons: 3,
            positions: 82,
        }
    );
    assert_eq!(rows.len(), 3 * 82);
}
