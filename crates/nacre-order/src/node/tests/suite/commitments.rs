//! Streamed Scores records, result IDs, the ordered item root and
//! shared endpoints, each against a direct encoding (00:199–234,
//! 05:1459–1518,1648–1663, 06:181–190). Every inner mutation rebinds the
//! item root so only the named check can reject it.
use super::*;
use crate::node::policy1::columns::{
    self, Columns, ComparisonColumns, RowLayout, Side, StoredEntry, Width, history_ids,
};
use crate::{BlockVersion, ComparisonShape};
use nacre_codec::{ListProof, MerkleFrontier, h_fixture_unchecked, merkle_empty, merkle_root};
use nacre_exam::{DrawReceipt, QUOTAS};
use nacre_rules::outcome::{Family, FamilyClass, OutcomeDraw, Plan, Registry, Schedule};

const F: u64 = 1 << 32;
const LOSS_MAX: u64 = 128 * 525 * F;
const V: u32 = nacre_text::VOCAB_SIZE;
const SEED: Hash = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const VECTORS: &str = include_str!("../../../../../../reference/traces-node/columns/columns.txt");

// ---- Independent recipe and direct encodings ------------------------------
// The Python reference uses the same recipe.

fn pin(value: u64) -> Hash {
    let mut raw = [0; 32];
    raw[..8].copy_from_slice(&value.to_le_bytes());
    raw
}

fn leb(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 128 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

fn mix(e: u64, p: u64) -> u64 {
    e.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(p.wrapping_mul(0xBF58_476D_1CE4_E5B9))
        .wrapping_add(1)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Endpoint {
    value: u64,
    checks: Vec<u64>,
    history: Vec<u32>,
}

impl Endpoint {
    fn score(&self) -> Vec<u8> {
        let mut raw = self.value.to_le_bytes().to_vec();
        raw.extend(leb(self.checks.len() as u64));
        for check in &self.checks {
            raw.extend(check.to_le_bytes());
        }
        raw
    }

    fn counted_history(&self) -> Vec<u8> {
        let mut raw = leb(self.history.len() as u64);
        for id in &self.history {
            raw.extend(id.to_le_bytes());
        }
        raw
    }
}

/// Endpoint `e` at position `p`. Shared endpoints are byte-identical
/// because they are the same function of `(e, p)`.
fn endpoint(kind: u8, e: u64, p: u64, cap: u64) -> Endpoint {
    let m = mix(e, p);
    Endpoint {
        value: match kind {
            0..=6 => m % (LOSS_MAX + 1),
            7..=16 => m % (F + 1),
            _ => F * ((e + p) % 2),
        },
        checks: match kind {
            9 => vec![(m >> 7) % (F + 1)],
            15 => vec![F * ((e + p) % 2)],
            16 => vec![F * (e % 2), F * ((e + p + 1) % 2)],
            _ => vec![],
        },
        history: if cap == 0 {
            vec![]
        } else {
            (0..1 + m % cap.min(5))
                .map(|t| V - 1 - (((m >> 16) + t * 977) % 8192) as u32)
                .collect()
        },
    }
}

#[derive(Clone, Debug)]
struct Parts {
    comparison: u64,
    position: u64,
    kind: u8,
    ordinal: u32,
    baseline: Endpoint,
    child: Endpoint,
    histories: bool,
}

impl Parts {
    fn encode(&self, width: Width) -> Vec<u8> {
        let mut raw = self.comparison.to_le_bytes().to_vec();
        match width {
            Width::Narrow => raw.extend((self.position as u16).to_le_bytes()),
            Width::Wide => raw.extend(self.position.to_le_bytes()),
        }
        raw.push(self.kind);
        raw.extend(self.ordinal.to_le_bytes());
        raw.extend(self.baseline.score());
        raw.extend(self.child.score());
        if self.histories {
            raw.extend(self.baseline.counted_history());
            raw.extend(self.child.counted_history());
        }
        raw
    }
}

#[derive(Clone, Copy)]
struct Recipe {
    kind: u8,
    ordinal: u32,
    cap: u64,
}

fn stored_recipes(stored: &[StoredEntry]) -> Vec<Recipe> {
    stored
        .iter()
        .map(|entry| Recipe {
            kind: entry.kind,
            ordinal: entry.ordinal,
            cap: if entry.kind >= 17 { 64 } else { 0 },
        })
        .collect()
}

fn generated_recipes(schedule: &Schedule) -> Vec<Recipe> {
    let mut recipes = Vec::new();
    for band in schedule.bands() {
        for ordinal in 0..band.quota() {
            recipes.push(Recipe {
                kind: 25,
                ordinal,
                cap: 128 * u64::from(band.factor()),
            });
        }
    }
    recipes
}

/// A synthetic stored selection whose ordinals differ from the draw `i`.
fn synthetic_stored() -> Vec<StoredEntry> {
    let mut stored = Vec::new();
    for (kind, quota) in (0u8..).zip(QUOTAS) {
        for i in 0..quota {
            stored.push(StoredEntry {
                kind,
                ordinal: (7 * i + 3 * u32::from(kind) + 1) % (quota + 5),
            });
        }
    }
    stored
}

fn direct_root(ids: &[Hash]) -> Hash {
    if ids.is_empty() {
        return h(HashContext::MerkleEmpty, b"");
    }
    let mut level: Vec<Hash> = ids
        .iter()
        .map(|id| h(HashContext::MerkleLeaf, id))
        .collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [left, right] => h(HashContext::MerkleNode, &[*left, *right].concat()),
                [tail] => *tail,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

struct Spec {
    layout: RowLayout,
    width: Width,
    draw: Hash,
    recipes: Vec<Recipe>,
    first: u64,
    models: Vec<Hash>,
}

impl Spec {
    fn new(
        width: Width,
        draw: Hash,
        stored: &[StoredEntry],
        schedule: Option<&Schedule>,
        first: u64,
        models: Vec<Hash>,
    ) -> Self {
        let layout = match (width, schedule, first) {
            (Width::Narrow, None, _) => RowLayout::narrow(draw, stored),
            (Width::Wide, None, _) => RowLayout::migration(draw, stored),
            (Width::Wide, Some(schedule), _) => RowLayout::regular(draw, stored, schedule),
            (Width::Narrow, Some(_), _) => unreachable!(),
        }
        .unwrap();
        let mut recipes = stored_recipes(stored);
        if let Some(schedule) = schedule {
            recipes.extend(generated_recipes(schedule));
        }
        assert_eq!(recipes.len() as u64, layout.rows());
        Self {
            layout,
            width,
            draw,
            recipes,
            first,
            models,
        }
    }

    fn pairs(&self) -> usize {
        self.models.len().saturating_sub(1)
    }

    fn panel(&self) -> Panel<'_> {
        let parts = (0..self.pairs() as u64)
            .map(|j| {
                (0u64..)
                    .zip(&self.recipes)
                    .map(|(p, recipe)| Parts {
                        comparison: self.first + j,
                        position: p,
                        kind: recipe.kind,
                        ordinal: recipe.ordinal,
                        baseline: endpoint(recipe.kind, j, p, recipe.cap),
                        child: endpoint(recipe.kind, j + 1, p, recipe.cap),
                        histories: recipe.cap > 0,
                    })
                    .collect()
            })
            .collect();
        Panel { spec: self, parts }
    }

    fn result_prefix(&self, j: usize) -> Vec<u8> {
        let version: u16 = match self.width {
            Width::Narrow => 2,
            Width::Wide => 3,
        };
        [
            &version.to_le_bytes()[..],
            &self.draw,
            &self.models[j],
            &self.models[j + 1],
        ]
        .concat()
    }

    fn scores_record(&self, model: &Hash, column: &[&Endpoint]) -> Vec<u8> {
        let version: u16 = match self.width {
            Width::Narrow => 1,
            Width::Wide => 2,
        };
        let mut raw = [&version.to_le_bytes()[..], &self.draw, model].concat();
        raw.extend(leb(column.len() as u64));
        for score in column {
            raw.extend(score.score());
        }
        raw
    }
}

#[derive(Clone)]
struct Panel<'a> {
    spec: &'a Spec,
    parts: Vec<Vec<Parts>>,
}

struct Wire {
    list: Vec<u8>,
    rows: Vec<Vec<Vec<u8>>>,
    ids: Vec<Hash>,
    root: Hash,
    count: u64,
}

impl Panel<'_> {
    fn rows(&self) -> Vec<Vec<Vec<u8>>> {
        self.parts
            .iter()
            .map(|rows| rows.iter().map(|row| row.encode(self.spec.width)).collect())
            .collect()
    }

    /// The direct encoding, its IDs and the root rebound to these bytes.
    fn wire(&self) -> Wire {
        Self::wire_from(self.spec, self.rows())
    }

    fn wire_from(spec: &Spec, rows: Vec<Vec<Vec<u8>>>) -> Wire {
        let count = rows.iter().map(Vec::len).sum::<usize>() as u64;
        let mut list = leb(count);
        let mut ids = Vec::new();
        for (j, comparison) in rows.iter().enumerate() {
            let prefix = spec.result_prefix(j);
            for row in comparison {
                list.extend(row);
                ids.push(h(HashContext::ExamResult, &[&prefix[..], row].concat()));
            }
        }
        Wire {
            list,
            root: direct_root(&ids),
            rows,
            ids,
            count,
        }
    }

    fn column(&self, e: usize) -> Vec<&Endpoint> {
        if e == 0 {
            self.parts[0].iter().map(|row| &row.baseline).collect()
        } else {
            self.parts[e - 1].iter().map(|row| &row.child).collect()
        }
    }

    fn scores(&self, e: usize) -> Vec<u8> {
        self.spec
            .scores_record(&self.spec.models[e], &self.column(e))
    }

    fn expected(&self, wire: &Wire) -> Columns {
        let mut offset = leb(wire.count).len() as u64;
        let comparisons = wire
            .rows
            .iter()
            .enumerate()
            .map(|(j, rows)| {
                let start = offset;
                offset += rows.iter().map(Vec::len).sum::<usize>() as u64;
                ComparisonColumns {
                    comparison: self.spec.first + j as u64,
                    start,
                    end: offset,
                    before: self.spec.models[j],
                    after: self.spec.models[j + 1],
                    before_scores: h(HashContext::ExamScores, &self.scores(j)),
                    after_scores: h(HashContext::ExamScores, &self.scores(j + 1)),
                }
            })
            .collect();
        Columns {
            count: wire.count,
            root: wire.root,
            comparisons,
        }
    }
}

fn scan(spec: &Spec, wire: &Wire) -> std::result::Result<Columns, Error> {
    columns::scan(
        &wire.list,
        &spec.layout,
        spec.first,
        &spec.models,
        wire.count,
        &wire.root,
    )
}

// ---- Layouts ---------------------------------------------------------------

struct FixtureDraw {
    stored: Vec<StoredEntry>,
    row_i: Vec<u32>,
    legacy: Hash,
    receipt: DrawReceipt,
}

/// The tiny fixture catalog's policy-0 draw.
fn fixture() -> &'static FixtureDraw {
    static DRAW: std::sync::OnceLock<FixtureDraw> = std::sync::OnceLock::new();
    DRAW.get_or_init(|| {
        let origin = tiny_genesis::genesis(&ParameterTable::private_tiny()).genesis;
        let catalog = nacre_exam::Catalog::stage_fixture(
            nacre_exam::CatalogPins {
                pool: origin.pool,
                suites: origin.guards,
                tokenizer: origin.tokenizer,
            },
            origin.network,
            origin.zero_model,
            &mut Source,
        )
        .unwrap();
        let draw = catalog.draw(SEED).unwrap();
        FixtureDraw {
            stored: columns::stored_selection(&draw),
            row_i: draw.items().iter().map(|item| item.row.i).collect(),
            legacy: draw.hash(),
            receipt: draw.receipt(),
        }
    })
}

fn registry(size: u64, enabled: impl Fn(u64) -> bool) -> Registry {
    Registry::new(
        (0..size)
            .map(|id| Family {
                id,
                generator: 1,
                class: if id == 3 {
                    FamilyClass::Retrieval
                } else {
                    FamilyClass::Short
                },
                enabled: enabled(id),
            })
            .collect(),
    )
    .unwrap()
}

fn models(base: u64, pairs: u64) -> Vec<Hash> {
    (0..=pairs).map(|i| pin(base + i)).collect()
}

fn schedule(registry: &Registry, scale: u32, levels: &[u8]) -> (Plan, Schedule) {
    let plan = Plan::new(registry, scale, levels.to_vec()).unwrap();
    let schedule = plan.schedule(registry).unwrap();
    (plan, schedule)
}

/// The raised-level fixture roster: families 0, 3 and 31 enabled at r=2.
fn raised() -> (Registry, Vec<u8>) {
    let mut levels = vec![0; 32];
    levels[0] = 7;
    levels[3] = 2;
    (registry(32, |id| matches!(id, 0 | 3 | 31)), levels)
}

fn legacy_spec(pairs: u64) -> Spec {
    let fixture = fixture();
    Spec::new(
        Width::Narrow,
        fixture.legacy,
        &fixture.stored,
        None,
        1,
        models(0x80, pairs),
    )
}

fn regular_spec(registry: &Registry, scale: u32, levels: &[u8], pairs: u64) -> (Spec, Schedule) {
    let fixture = fixture();
    let (plan, schedule) = schedule(registry, scale, levels);
    let draw = OutcomeDraw {
        base: fixture.receipt.clone(),
        plan,
    }
    .hash();
    let spec = Spec::new(
        Width::Wide,
        draw,
        &fixture.stored,
        Some(&schedule),
        1,
        models(0xa0, pairs),
    );
    (spec, schedule)
}

fn migration_spec() -> Spec {
    let fixture = fixture();
    let roster = registry(32, |_| true);
    let draw = OutcomeDraw {
        base: fixture.receipt.clone(),
        plan: Plan::initial(&roster),
    }
    .hash();
    Spec::new(Width::Wide, draw, &fixture.stored, None, 0, models(0x90, 1))
}

fn launch_spec(pairs: u64) -> (Spec, Schedule) {
    regular_spec(&registry(32, |_| true), 1, &[0; 32], pairs)
}

fn stage(result: std::result::Result<Columns, Error>) -> Error {
    result.expect_err("mutated item list was accepted")
}

fn invalid(result: std::result::Result<Columns, Error>, expected: &'static str) {
    assert_eq!(stage(result), Error::InvalidValue(expected));
}

// ---- Codec: streaming roots and paths --------------------------------------

#[test]
fn frontier_matches_direct_roots_on_small_lists() {
    let ids: Vec<Hash> = (0..70).map(|i| h(HashContext::ExamResult, &[i])).collect();
    assert_eq!(merkle_empty(), h(HashContext::MerkleEmpty, b""));
    for n in 0..=ids.len() {
        let mut frontier = MerkleFrontier::new();
        for id in &ids[..n] {
            frontier.push(id).unwrap();
        }
        assert_eq!(frontier.count(), n as u64);
        let root = frontier.root();
        assert_eq!(root, direct_root(&ids[..n]), "{n} leaves");
        assert_eq!(root, merkle_root(&ids[..n]));
        if n == 1 {
            assert_eq!(root, h(HashContext::MerkleLeaf, &ids[0]));
        }
        if n > 0 {
            // Missing tail, double hashing and a leaf that skips its hash.
            assert_ne!(root, direct_root(&ids[..n - 1]));
            let twice: Vec<Hash> = ids[..n]
                .iter()
                .map(|id| h(HashContext::MerkleLeaf, id))
                .collect();
            assert_ne!(root, direct_root(&twice));
            let mut raw = MerkleFrontier::new();
            for id in &ids[..n] {
                raw.push_leaf(*id).unwrap();
            }
            assert_ne!(root, raw.root());
        }
        if n > 1 {
            let mut swapped = ids[..n].to_vec();
            swapped.swap(n - 2, n - 1);
            assert_ne!(root, direct_root(&swapped));
        }
        for index in 0..n as u64 {
            let (streamed, proof) = ListProof::stream(&ids[..n], index, n as u64).unwrap();
            assert_eq!(streamed, root);
            assert_eq!(proof, ListProof::build(&ids[..n], index).unwrap());
            assert!(proof.verify(&ids[index as usize], &root, index, n as u64, n as u64));
            assert!(!proof.verify(&ids[index as usize], &root, index, n as u64, n as u64 - 1));
        }
        if n > 0 {
            for count in [n as u64 - 1, n as u64 + 1] {
                assert!(ListProof::stream(&ids[..n], 0, count).is_err());
            }
        }
        assert!(ListProof::stream(&ids[..n], n as u64, n as u64).is_err());
    }
}

// ---- Streamed commitments against direct encodings -------------------------

#[test]
fn streams_scores_results_and_roots_like_direct_encodings() {
    let (raised_registry, raised_levels) = raised();
    let roster = registry(32, |_| true);
    let mut cases = vec![
        ("legacy", legacy_spec(3), None),
        ("migration", migration_spec(), None),
    ];
    for (name, registry, scale, levels, pairs) in [
        ("zero scale", &roster, 0, vec![0; 32], 2),
        ("launch", &roster, 1, vec![0; 32], 3),
        ("raised", &raised_registry, 2, raised_levels.clone(), 2),
    ] {
        let (spec, schedule) = regular_spec(registry, scale, &levels, pairs);
        cases.push((name, spec, Some(schedule)));
    }
    for (name, spec, schedule) in &cases {
        let panel = spec.panel();
        let wire = panel.wire();
        let mut visited = 0u64;
        let mut values = 0u128;
        let columns = columns::scan_with(
            &wire.list,
            &spec.layout,
            spec.first,
            &spec.models,
            wire.count,
            &wire.root,
            |row| {
                let parts =
                    &panel.parts[(row.comparison - spec.first) as usize][row.position as usize];
                assert_eq!(visited, row.comparison - spec.first);
                assert_eq!(
                    (row.kind, row.ordinal, row.baseline.value, row.child.value),
                    (
                        parts.kind,
                        parts.ordinal,
                        parts.baseline.value,
                        parts.child.value
                    )
                );
                assert_eq!(row.baseline.checks(), parts.baseline.checks);
                assert_eq!(row.child.checks(), parts.child.checks);
                assert!(history_ids(row.before_ids).eq(parts.baseline.history.iter().copied()));
                assert!(history_ids(row.after_ids).eq(parts.child.history.iter().copied()));
                values += u128::from(row.child.value);
                if row.position + 1 == spec.layout.rows() {
                    visited += 1;
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(visited, spec.pairs() as u64, "{name}");
        assert_eq!(
            values,
            panel
                .parts
                .iter()
                .flatten()
                .map(|row| u128::from(row.child.value))
                .sum::<u128>()
        );
        assert_eq!(columns, panel.expected(&wire), "{name}");
        assert_eq!(columns.count, spec.layout.rows() * spec.pairs() as u64);

        // Both Scores records of every comparison, exported and verified.
        let score_bytes =
            66 + leb(spec.layout.rows()).len() as u128 + 9 * u128::from(spec.layout.rows()) + 1792;
        assert_eq!(columns::scores_bytes(&spec.layout), score_bytes);
        if let Some(schedule) = schedule {
            assert_eq!(u128::from(schedule.score_bytes()), score_bytes);
        }
        for (j, comparison) in columns.comparisons.iter().enumerate() {
            for (side, e) in [(Side::Baseline, j), (Side::Child, j + 1)] {
                let record = panel.scores(e);
                assert_eq!(record.len() as u128, score_bytes);
                let mut exported = Vec::new();
                let id = columns::export_scores(
                    &wire.list,
                    &spec.layout,
                    comparison,
                    side,
                    &mut exported,
                )
                .unwrap();
                assert_eq!(exported, record, "{name} comparison {j}");
                assert_eq!(id, h(HashContext::ExamScores, &record));
                columns::verify_scores(&spec.layout, &spec.models[e], &record, &id).unwrap();
            }
            // A shared endpoint is one record under both roles.
            if j > 0 {
                assert_eq!(
                    comparison.before_scores,
                    columns.comparisons[j - 1].after_scores
                );
            }
            // First and last flat leaf of each comparison.
            let rows = spec.layout.rows();
            for index in [j as u64 * rows, (j as u64 + 1) * rows - 1] {
                let (root, proof) = ListProof::stream(&wire.ids, index, wire.count).unwrap();
                assert_eq!(root, columns.root);
                assert!(proof.verify(
                    &wire.ids[index as usize],
                    &root,
                    index,
                    wire.count,
                    u64::MAX
                ));
            }
        }
    }
    assert_eq!(cases[2].1.layout.rows(), 1544);
    assert_eq!(cases[3].1.layout.rows(), 2104);
    assert_eq!(cases[4].1.layout.rows(), 1736);
    assert_eq!(cases[3].1.layout.pair_bounds(), (91_560, 677_768));
}

#[test]
fn narrow_scan_reproduces_the_policy0_panel_ids() {
    let spec = legacy_spec(2);
    let wire = spec.panel().wire();
    let columns = scan(&spec, &wire).unwrap();
    let mut ids = Vec::new();
    for (j, rows) in wire.rows.iter().enumerate() {
        for raw in rows {
            let item = body::Item::decode_exact(raw).unwrap();
            assert_eq!(item.encode_to_vec(), *raw);
            ids.push(item.digest_models(spec.draw, spec.models[j], spec.models[j + 1]));
        }
    }
    assert_eq!(ids, wire.ids);
    assert_eq!(merkle_root(&ids), columns.root);
    assert_eq!(spec.layout.pair_bounds(), (54_856, 70_984));
    assert_eq!(columns::scores_bytes(&spec.layout), 15_756);
}

#[test]
fn empty_and_absent_comparisons() {
    let (spec, _) = launch_spec(1);
    for models in [&[][..], &spec.models[..1]] {
        let empty = merkle_empty();
        let columns = columns::scan(&[0], &spec.layout, 1, models, 0, &empty).unwrap();
        assert_eq!(
            columns,
            Columns {
                count: 0,
                root: empty,
                comparisons: vec![],
            }
        );
        invalid(
            columns::scan(&[0], &spec.layout, 1, models, 1, &empty),
            "item count",
        );
        invalid(
            columns::scan(&[1], &spec.layout, 1, models, 0, &empty),
            "item count",
        );
        assert_eq!(
            stage(columns::scan(&[0, 0], &spec.layout, 1, models, 0, &empty)),
            Error::InvalidValue("item length")
        );
        assert!(matches!(
            stage(columns::scan(&[], &spec.layout, 1, models, 0, &empty)),
            Error::UnexpectedEof { .. }
        ));
        invalid(
            columns::scan(
                &[0],
                &spec.layout,
                1,
                models,
                0,
                &h(HashContext::MerkleLeaf, b""),
            ),
            "item root",
        );
        invalid(
            columns::scan(&[0], &spec.layout, 0, models, 0, &empty),
            "migration comparison",
        );
    }
}

// ---- Rejections at the named stage, with rebound roots ---------------------

/// Mutate a clean three-comparison panel, rebind its root and require the
/// stage, then rescan the clean bytes and get the identical result.
fn rejects(spec: &Spec, change: impl FnOnce(&mut Panel<'_>), expected: Error) {
    let clean = spec.panel();
    let clean_wire = clean.wire();
    let reference = scan(spec, &clean_wire).unwrap();
    let mut panel = clean.clone();
    change(&mut panel);
    let wire = panel.wire();
    assert_eq!(stage(scan(spec, &wire)), expected);
    assert_eq!(scan(spec, &clean_wire).unwrap(), reference);
}

/// As [`rejects`] on raw row bytes, keeping the clean header and list
/// counts so only the rows themselves differ.
fn rejects_raw(spec: &Spec, change: impl FnOnce(&mut Vec<Vec<Vec<u8>>>), expected: Error) {
    let clean = spec.panel().wire();
    let reference = scan(spec, &clean).unwrap();
    let mut rows = clean.rows.clone();
    change(&mut rows);
    let mut wire = Panel::wire_from(spec, rows);
    let mut list = leb(clean.count);
    list.extend(&wire.list[leb(wire.count).len()..]);
    (wire.list, wire.count) = (list, clean.count);
    assert_eq!(stage(scan(spec, &wire)), expected);
    assert_eq!(scan(spec, &clean).unwrap(), reference);
}

fn position(spec: &Spec, kind: u8) -> usize {
    spec.recipes.iter().position(|r| r.kind == kind).unwrap()
}

#[test]
fn rejects_wrong_ordinals_kinds_and_order() {
    let fixture = fixture();
    let swapped = (0..1544)
        .find(|&p| fixture.stored[p].ordinal != fixture.row_i[p])
        .expect("the fixture draw swaps some ordinal");
    let (launch, schedule) = launch_spec(3);
    let legacy = legacy_spec(3);
    let bands = schedule.bands();
    let first_band_end = 1544 + bands[0].quota() as usize - 1;
    for spec in [&launch, &legacy] {
        // The draw's `i` in place of the selected Entry's bucket ordinal.
        rejects(
            spec,
            |panel| panel.parts[1][swapped].ordinal = fixture.row_i[swapped],
            Error::InvalidValue("draw row"),
        );
        for delta in [1, u32::MAX] {
            rejects(
                spec,
                |panel| {
                    let row = &mut panel.parts[2][0];
                    row.ordinal = row.ordinal.wrapping_add(delta);
                },
                Error::InvalidValue("draw row"),
            );
        }
        rejects(
            spec,
            |panel| panel.parts[0][1543].kind = 23,
            Error::InvalidValue("draw row"),
        );
        rejects(
            spec,
            |panel| panel.parts[0][0].comparison = 0,
            Error::InvalidValue("item comparison"),
        );
        rejects(
            spec,
            |panel| panel.parts[1][7].comparison = 3,
            Error::InvalidValue("item comparison"),
        );
        rejects(
            spec,
            |panel| panel.parts[1].swap(40, 41),
            Error::InvalidValue("item position"),
        );
        rejects(
            spec,
            |panel| panel.parts[1][41] = panel.parts[1][40].clone(),
            Error::InvalidValue("item position"),
        );
        rejects(
            spec,
            |panel| panel.parts.swap(0, 1),
            Error::InvalidValue("item comparison"),
        );
    }
    // A layout built from the draw's `i` refuses the valid rows.
    let wrong: Vec<StoredEntry> = fixture
        .stored
        .iter()
        .zip(&fixture.row_i)
        .map(|(entry, &i)| StoredEntry {
            kind: entry.kind,
            ordinal: i,
        })
        .collect();
    let honest = legacy.panel().wire();
    let layout = RowLayout::narrow(legacy.draw, &wrong).unwrap();
    invalid(
        columns::scan(
            &honest.list,
            &layout,
            1,
            &legacy.models,
            honest.count,
            &honest.root,
        ),
        "draw row",
    );

    // Generated rows: kind 25 at its band ordinal i = position − first only.
    for (position, ordinal) in [
        (1544, 1),
        (1544, u32::MAX),
        (first_band_end, 0),
        (first_band_end + 1, bands[0].quota()),
        (launch.recipes.len() - 1, 0),
    ] {
        rejects(
            &launch,
            |panel| panel.parts[1][position].ordinal = ordinal,
            Error::InvalidValue("draw row"),
        );
    }
    for (position, kind) in [(1543, 25), (1544, 24), (1544, 26), (2103, 0)] {
        rejects(
            &launch,
            |panel| panel.parts[2][position].kind = kind,
            Error::InvalidValue("draw row"),
        );
    }
}

#[test]
fn rejects_tails_counts_and_lengths() {
    let (spec, _) = launch_spec(3);
    let clean = spec.panel().wire();
    rejects_raw(
        &spec,
        |rows| {
            rows[2].pop();
        },
        Error::UnexpectedEof {
            needed: 8,
            remaining: 0,
        },
    );
    rejects_raw(
        &spec,
        |rows| {
            rows[1].pop();
        },
        Error::InvalidValue("item comparison"),
    );
    // A short final history fails its count against the remaining bytes.
    rejects_raw(
        &spec,
        |rows| {
            rows[2].last_mut().unwrap().pop();
        },
        Error::InvalidValue("history count"),
    );
    rejects_raw(
        &spec,
        |rows| rows[2].last_mut().unwrap().push(0),
        Error::TrailingBytes(1),
    );
    let extra = clean.rows[2][0].clone();
    rejects_raw(
        &spec,
        |rows| rows[2].push(extra),
        Error::TrailingBytes(clean.rows[2][0].len()),
    );
    // Only the header, only the list, or both one row short or long.
    for (header, listed) in [
        (clean.count - 1, clean.count),
        (clean.count + 1, clean.count),
        (clean.count, clean.count - 1),
        (clean.count, clean.count + 1),
        (clean.count + 1, clean.count + 1),
    ] {
        let mut list = leb(listed);
        list.extend(&clean.list[leb(clean.count).len()..]);
        invalid(
            columns::scan(&list, &spec.layout, 1, &spec.models, header, &clean.root),
            "item count",
        );
    }
    // A non-minimal count of the right value.
    let mut list = leb(clean.count);
    *list.last_mut().unwrap() |= 0x80;
    list.push(0);
    list.extend(&clean.list[leb(clean.count).len()..]);
    assert_eq!(
        stage(columns::scan(
            &list,
            &spec.layout,
            1,
            &spec.models,
            clean.count,
            &clean.root
        )),
        Error::NonMinimalVarint
    );
    // The multiplied minimum and maximum before any row is read.
    let (minimum, maximum) = spec.layout.pair_bounds();
    for (span, ok) in [
        (3 * minimum - 1, false),
        (3 * minimum, true),
        (3 * maximum, true),
        (3 * maximum + 1, false),
    ] {
        let mut list = leb(clean.count);
        list.resize(list.len() + span as usize, 0);
        let error = stage(columns::scan(
            &list,
            &spec.layout,
            1,
            &spec.models,
            clean.count,
            &clean.root,
        ));
        if ok {
            // Past the length gate, the first row is read and refused.
            assert_eq!(error, Error::InvalidValue("item comparison"));
        } else {
            assert_eq!(error, Error::InvalidValue("item length"));
        }
    }
}

fn side_of(row: &mut Parts, side: Side) -> &mut Endpoint {
    match side {
        Side::Baseline => &mut row.baseline,
        Side::Child => &mut row.child,
    }
}

#[test]
fn rejects_one_changed_intermediate_check_or_history_id() {
    let (spec, _) = launch_spec(3);
    let check16 = position(&spec, 16);
    let check9 = position(&spec, 9);
    let guard = position(&spec, 17);
    let generated = 1544 + 70;
    // Only the baseline of comparison 2 or only the child of comparison 1.
    for (j, side) in [(1, Side::Baseline), (0, Side::Child)] {
        rejects(
            &spec,
            |panel| {
                let checks = &mut side_of(&mut panel.parts[j][check16], side).checks;
                checks[1] = F - checks[1];
            },
            Error::InvalidValue("prefix result"),
        );
        rejects(
            &spec,
            |panel| {
                let checks = &mut side_of(&mut panel.parts[j][check9], side).checks;
                checks[0] = (checks[0] + 1) % (F + 1);
            },
            Error::InvalidValue("prefix result"),
        );
        for position in [guard, generated] {
            rejects(
                &spec,
                |panel| {
                    let history = &mut side_of(&mut panel.parts[j][position], side).history;
                    history[0] = if history[0] == 0 { 1 } else { history[0] - 1 };
                },
                Error::InvalidValue("prefix result"),
            );
            rejects(
                &spec,
                |panel| {
                    let history = &mut side_of(&mut panel.parts[j][position], side).history;
                    let last = *history.last().unwrap();
                    history.push(last);
                },
                Error::InvalidValue("prefix result"),
            );
        }
        rejects(
            &spec,
            |panel| side_of(&mut panel.parts[j][0], side).value ^= 1,
            Error::InvalidValue("prefix result"),
        );
    }

    // The same change on both sides of the shared endpoint is consistent.
    let clean = spec.panel();
    let clean_columns = scan(&spec, &clean.wire()).unwrap();
    let mut both = clean.clone();
    both.parts[0][guard].child.history[0] ^= 1;
    both.parts[1][guard].baseline.history[0] ^= 1;
    both.parts[0][check16].child.checks[1] = F - both.parts[0][check16].child.checks[1];
    both.parts[1][check16].baseline.checks[1] = both.parts[0][check16].child.checks[1];
    let wire = both.wire();
    let columns = scan(&spec, &wire).unwrap();
    assert_eq!(columns, both.expected(&wire));
    assert_ne!(columns.root, clean_columns.root);
    assert_eq!(
        columns.comparisons[0].before_scores,
        clean_columns.comparisons[0].before_scores
    );
    assert_ne!(
        columns.comparisons[0].after_scores,
        clean_columns.comparisons[0].after_scores
    );
    // The original root no longer binds the changed bytes.
    invalid(
        columns::scan(
            &wire.list,
            &spec.layout,
            1,
            &spec.models,
            wire.count,
            &clean_columns.root,
        ),
        "item root",
    );

    // The final child has no successor: a change only moves the root.
    let mut last = clean.clone();
    last.parts[2][guard].child.history[0] ^= 1;
    let wire = last.wire();
    let columns = scan(&spec, &wire).unwrap();
    assert_eq!(columns, last.expected(&wire));
    assert_eq!(
        columns.comparisons[2].before_scores,
        clean_columns.comparisons[2].before_scores
    );
}

#[test]
fn rejects_wrong_models_versions_and_double_hashing() {
    let (spec, _) = launch_spec(3);
    let wire = spec.panel().wire();
    let columns = scan(&spec, &wire).unwrap();
    let mut alternatives = vec![
        spec.models.iter().rev().copied().collect::<Vec<_>>(),
        models(0xa1, 3),
        vec![
            spec.models[0],
            spec.models[2],
            spec.models[1],
            spec.models[3],
        ],
    ];
    let mut replaced = spec.models.clone();
    replaced[3] = pin(0xff);
    alternatives.push(replaced);
    for models in &alternatives {
        invalid(
            columns::scan(&wire.list, &spec.layout, 1, models, wire.count, &wire.root),
            "item root",
        );
    }
    // Hash the right rows under a wrong prefix, then rebind that root.
    let rebound = |prefix: &dyn Fn(usize) -> Vec<u8>| {
        let mut ids = Vec::new();
        for (j, rows) in wire.rows.iter().enumerate() {
            for row in rows {
                ids.push(h(HashContext::ExamResult, &[&prefix(j)[..], row].concat()));
            }
        }
        ids
    };
    let legacy_version = rebound(&|j| [&[2, 0][..], &spec.result_prefix(j)[2..]].concat());
    let wrong_draw =
        rebound(&|j| [&[3, 0][..], &fixture().legacy, &spec.result_prefix(j)[34..]].concat());
    let swapped = rebound(&|j| {
        [
            &spec.result_prefix(j)[..34],
            &spec.models[j + 1],
            &spec.models[j],
        ]
        .concat()
    });
    let leaves: Vec<Hash> = wire
        .ids
        .iter()
        .map(|id| h(HashContext::MerkleLeaf, id))
        .collect();
    let twice: Vec<Hash> = wire
        .ids
        .iter()
        .map(|id| h(HashContext::ExamResult, id))
        .collect();
    let mut raw_leaves = MerkleFrontier::new();
    for id in &wire.ids {
        raw_leaves.push_leaf(*id).unwrap();
    }
    let mut permuted = wire.ids.clone();
    permuted.swap(0, 1);
    let mut missing_tail = MerkleFrontier::new();
    for id in &wire.ids[..wire.ids.len() - 1] {
        missing_tail.push(id).unwrap();
    }
    for root in [
        direct_root(&legacy_version),
        direct_root(&wrong_draw),
        direct_root(&swapped),
        direct_root(&leaves),
        direct_root(&twice),
        raw_leaves.root(),
        direct_root(&permuted),
        missing_tail.root(),
        h(HashContext::MerkleLeaf, &columns.root),
    ] {
        assert_ne!(root, columns.root);
        invalid(
            columns::scan(&wire.list, &spec.layout, 1, &spec.models, wire.count, &root),
            "item root",
        );
    }
    // Scores under the wrong model or draw are different records.
    let record = spec.panel().scores(1);
    let id = columns.comparisons[0].after_scores;
    for (offset, stage) in [(0, "score version"), (2, "score draw"), (34, "score model")] {
        let mut altered = record.clone();
        altered[offset] ^= 1;
        invalid_scores(&spec, &spec.models[1], &altered, &id, stage);
    }
    invalid_scores(&spec, &spec.models[2], &record, &id, "score model");
    invalid_scores(
        &spec,
        &spec.models[1],
        &record,
        &h(HashContext::ExamScores, &record[..]).map(|b| b ^ 1),
        "score projection",
    );
    // Hashing the Scores ID again is not the record's ID.
    assert_ne!(h(HashContext::ExamScores, &id), id);
}

fn invalid_scores(spec: &Spec, model: &Hash, record: &[u8], id: &Hash, expected: &'static str) {
    assert_eq!(
        columns::verify_scores(&spec.layout, model, record, id),
        Err(Error::InvalidValue(expected))
    );
}

#[test]
fn scores_receipt_framing() {
    let (spec, _) = launch_spec(1);
    let panel = spec.panel();
    let record = panel.scores(0);
    let id = h(HashContext::ExamScores, &record);
    let model = spec.models[0];
    columns::verify_scores(&spec.layout, &model, &record, &id).unwrap();
    invalid_scores(
        &spec,
        &model,
        &record[..record.len() - 1],
        &id,
        "score receipt length",
    );
    invalid_scores(
        &spec,
        &model,
        &[&record[..], &[0]].concat(),
        &id,
        "score receipt length",
    );
    // Count 2104 is `b8 10`; 2105 keeps the length and changes the count.
    assert_eq!(&record[66..68], [0xb8, 0x10]);
    let mut count = record.clone();
    count[66] = 0xb9;
    invalid_scores(&spec, &model, &count, &id, "score row count");
    // A row outside its kind's domain, and a value changed within it.
    let generated = 68 + scores_offset(&spec, 1544);
    let mut domain = record.clone();
    domain[generated] ^= 1;
    invalid_scores(&spec, &model, &domain, &id, "row domain");
    let mut changed = record.clone();
    changed[68] ^= 1;
    invalid_scores(&spec, &model, &changed, &id, "score projection");
    // One check moved between rows keeps the length but not the framing.
    let first9 = 68 + scores_offset(&spec, position(&spec, 9));
    let mut moved = record.clone();
    moved[first9 + 8] = 0;
    assert_eq!(
        columns::verify_scores(&spec.layout, &model, &moved, &id),
        Err(Error::InvalidValue("check count"))
    );
}

fn scores_offset(spec: &Spec, position: usize) -> usize {
    spec.recipes[..position]
        .iter()
        .map(|recipe| {
            9 + 8 * match recipe.kind {
                9 | 15 => 1,
                16 => 2,
                _ => 0,
            }
        })
        .sum()
}

#[test]
fn history_and_check_bounds_by_band() {
    let (registry, levels) = raised();
    let (spec, schedule) = regular_spec(&registry, 2, &levels, 1);
    let guard = position(&spec, 17);
    // Family 0 at level 7 has a factor-126 upper band; family 3 level 2.
    let factor = |band: &nacre_rules::outcome::Band| u64::from(band.factor());
    let bands: Vec<_> = schedule
        .bands()
        .iter()
        .map(|band| (band.first() as usize, 128 * factor(band)))
        .collect();
    assert_eq!(
        bands.iter().map(|b| b.1).collect::<Vec<_>>(),
        [128, 128 * 126, 128, 128 * 4, 128]
    );
    let mut targets = vec![(guard, 64)];
    targets.extend(bands.iter().copied());
    for (position, cap) in targets {
        for side in [Side::Baseline, Side::Child] {
            for n in [0, 1, 2, cap - 1, cap, cap + 1] {
                let change = |panel: &mut Panel<'_>| {
                    let row = &mut panel.parts[0][position];
                    let end = match side {
                        Side::Baseline => &mut row.baseline,
                        Side::Child => &mut row.child,
                    };
                    end.history = vec![V - 1; n as usize];
                };
                let mut panel = spec.panel();
                change(&mut panel);
                let wire = panel.wire();
                let result = scan(&spec, &wire);
                if (1..=cap).contains(&n) {
                    assert_eq!(result.unwrap(), panel.expected(&wire));
                } else {
                    assert_eq!(stage(result), Error::InvalidValue("history count"));
                }
            }
            for (id, ok) in [
                (0, true),
                (V - 1, true),
                (V, false),
                (V + 1, false),
                (u32::MAX, false),
            ] {
                let mut panel = spec.panel();
                let row = &mut panel.parts[0][position];
                match side {
                    Side::Baseline => row.baseline.history = vec![id],
                    Side::Child => row.child.history = vec![id],
                }
                let wire = panel.wire();
                let result = scan(&spec, &wire);
                if ok {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(stage(result), Error::InvalidValue("history ID"));
                }
            }
        }
    }
    // Check counts by kind on either side, and value domains at each edge.
    for (kind, checks) in [(0, 0), (9, 1), (15, 1), (16, 2), (17, 0), (25, 0)] {
        let position = position(&spec, kind);
        for side in [Side::Baseline, Side::Child] {
            for n in [checks.max(1) - 1, checks, checks + 1, 4, 5] {
                if n == checks && checks != 0 {
                    continue;
                }
                let mut panel = spec.panel();
                let row = &mut panel.parts[0][position];
                let end = match side {
                    Side::Baseline => &mut row.baseline,
                    Side::Child => &mut row.child,
                };
                end.checks = vec![0; n];
                let wire = panel.wire();
                let result = scan(&spec, &wire);
                if n == checks {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(stage(result), Error::InvalidValue("check count"));
                }
            }
        }
    }
    for (kind, upper) in [(0, LOSS_MAX), (7, F), (17, F), (25, F)] {
        let position = position(&spec, kind);
        for value in [0, 1, upper - 1, upper, upper + 1, u64::MAX] {
            let mut panel = spec.panel();
            panel.parts[0][position].child.value = value;
            let ok = if kind < 17 {
                value <= upper
            } else {
                matches!(value, 0 | F)
            };
            let wire = panel.wire();
            let result = scan(&spec, &wire);
            if ok {
                assert!(result.is_ok(), "kind {kind} value {value}");
            } else {
                assert_eq!(stage(result), Error::InvalidValue("row domain"));
            }
        }
    }
    for (kind, check, ok) in [
        (9, F, true),
        (9, F + 1, false),
        (15, 1, false),
        (15, F, true),
        (16, F - 1, false),
    ] {
        let mut panel = spec.panel();
        panel.parts[0][position(&spec, kind)].baseline.checks[0] = check;
        let wire = panel.wire();
        let result = scan(&spec, &wire);
        if ok {
            assert!(result.is_ok());
        } else {
            assert_eq!(stage(result), Error::InvalidValue("row checks"));
        }
    }
}

#[test]
fn comparison_sizes_at_their_inclusive_bounds() {
    let (spec, schedule) = launch_spec(2);
    let (minimum, maximum) = spec.layout.pair_bounds();
    let mut shortest = spec.panel();
    let mut longest = spec.panel();
    for j in 0..2 {
        for (p, recipe) in spec.recipes.iter().enumerate() {
            if recipe.cap > 0 {
                let row = &mut shortest.parts[j][p];
                for end in [&mut row.baseline, &mut row.child] {
                    end.history = vec![0];
                }
                let row = &mut longest.parts[j][p];
                for end in [&mut row.baseline, &mut row.child] {
                    end.history = vec![V - 1; recipe.cap as usize];
                }
            }
        }
    }
    for (panel, bound) in [(&shortest, minimum), (&longest, maximum)] {
        let wire = panel.wire();
        let columns = scan(&spec, &wire).unwrap();
        for comparison in &columns.comparisons {
            assert_eq!(u128::from(comparison.end - comparison.start), bound);
        }
        assert_eq!(columns, panel.expected(&wire));
    }
    assert_eq!((minimum, maximum), (91_560, 677_768));
    assert_eq!(
        maximum,
        80_248 + u128::from(schedule.rows() - 1544) * (43 + 1024)
    );
    // One ID beyond the cap on the longest panel exceeds the multiplied
    // maximum before any row is read. On the shortest panel the row's own
    // count refuses it against the band's cap.
    let mut over = longest.clone();
    over.parts[1][2103].child.history.push(0);
    assert_eq!(
        stage(scan(&spec, &over.wire())),
        Error::InvalidValue("item length")
    );
    let mut over = shortest.clone();
    over.parts[1][2103].child.history = vec![0; 129];
    assert_eq!(
        stage(scan(&spec, &over.wire())),
        Error::InvalidValue("history count")
    );
}

#[test]
fn positions_above_u16_and_every_band_edge() {
    // r=128 gives R = 1544 + 128×560 = 73224 > 65535 positions.
    let (spec, schedule) = regular_spec(&registry(32, |_| true), 128, &[0; 32], 2);
    assert_eq!(spec.layout.rows(), 73_224);
    let panel = spec.panel();
    let wire = panel.wire();
    let columns = scan(&spec, &wire).unwrap();
    assert_eq!(columns, panel.expected(&wire));
    let last = spec.recipes.len() - 1;
    let (root, proof) = ListProof::stream(&wire.ids, wire.count - 1, wire.count).unwrap();
    assert_eq!(root, columns.root);
    assert!(proof.verify(
        &wire.ids[last + 73_224],
        &root,
        wire.count - 1,
        wire.count,
        u64::MAX
    ));
    // A u16 position that wrapped, and ordinals off by one at band edges.
    rejects_raw(
        &spec,
        |rows| rows[1][65_536][8..16].copy_from_slice(&0u64.to_le_bytes()),
        Error::InvalidValue("item position"),
    );
    let bands = schedule.bands();
    for band in [&bands[0], &bands[3], &bands[bands.len() - 1]] {
        let first = band.first() as usize;
        let end = first + band.quota() as usize - 1;
        for (position, ordinal) in [(first, 1), (end, band.quota()), (end, band.quota() - 2)] {
            let mut rows = wire.rows.clone();
            rows[0][position][17..21].copy_from_slice(&ordinal.to_le_bytes());
            let altered = Panel::wire_from(&spec, rows);
            invalid(scan(&spec, &altered), "draw row");
        }
    }
}

#[test]
fn contextual_shape_and_comparison_order() {
    let (spec, schedule) = launch_spec(3);
    let wire = spec.panel().wire();
    let expected = scan(&spec, &wire).unwrap();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 3).unwrap();
    let scanned = columns::scan_shape(
        &wire.list,
        &spec.layout,
        shape,
        &spec.models,
        wire.count,
        &wire.root,
    )
    .unwrap();
    assert_eq!(scanned, expected);
    for (shape, stage) in [
        (
            ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 2).unwrap(),
            "comparison order",
        ),
        (
            ComparisonShape::regular(BlockVersion::Prepared, None, 3).unwrap(),
            "item count",
        ),
    ] {
        invalid(
            columns::scan_shape(
                &wire.list,
                &spec.layout,
                shape,
                &spec.models,
                wire.count,
                &wire.root,
            ),
            stage,
        );
    }
    let migration = migration_spec();
    let migration_wire = migration.panel().wire();
    let columns = columns::scan_shape(
        &migration_wire.list,
        &migration.layout,
        ComparisonShape::migration(),
        &migration.models,
        migration_wire.count,
        &migration_wire.root,
    )
    .unwrap();
    assert_eq!(columns.comparisons[0].comparison, 0);
    assert_eq!(columns, migration.panel().expected(&migration_wire));
    // A migration is a sole comparison 0 on R=1544; never comparison 2.
    invalid(
        columns::scan(
            &wire.list,
            &spec.layout,
            0,
            &spec.models,
            wire.count,
            &wire.root,
        ),
        "migration comparison",
    );
    invalid(
        columns::scan(
            &wire.list,
            &spec.layout,
            2,
            &spec.models,
            wire.count,
            &wire.root,
        ),
        "comparison order",
    );
    let mut regular_rows = migration_wire.rows.clone();
    for row in &mut regular_rows[0] {
        row[..8].copy_from_slice(&1u64.to_le_bytes());
    }
    let as_regular = Spec::new(
        Width::Wide,
        migration.draw,
        &fixture().stored,
        None,
        1,
        migration.models.clone(),
    );
    let rebound = Panel::wire_from(&as_regular, regular_rows);
    assert!(scan(&as_regular, &rebound).is_ok());
    invalid(scan(&migration, &rebound), "item comparison");
    // A layout must be a draw's selection.
    let mut short = fixture().stored.clone();
    short.pop();
    assert!(RowLayout::narrow(spec.draw, &short).is_err());
    let mut reordered = fixture().stored.clone();
    reordered.swap(0, 1543);
    assert!(RowLayout::narrow(spec.draw, &reordered).is_err());
}

#[test]
fn visitor_errors_stop_the_scan_without_publication() {
    let (spec, _) = launch_spec(2);
    let wire = spec.panel().wire();
    let mut seen = 0;
    let result = columns::scan_with(
        &wire.list,
        &spec.layout,
        1,
        &spec.models,
        wire.count,
        &wire.root,
        |row| {
            seen += 1;
            if row.comparison == 2 && row.position == 1544 {
                return Err(Error::InvalidValue("visitor"));
            }
            Ok(())
        },
    );
    assert_eq!(result, Err(Error::InvalidValue("visitor")));
    assert_eq!(seen, 2104 + 1545);
}

// ---- Cross-check with the Python reference scanner -------------------------

#[test]
fn python_reference_vectors() {
    let stored = synthetic_stored();
    let full = registry(32, |_| true);
    let (raised_registry, raised_levels) = raised();
    let launch = schedule(&full, 1, &[0; 32]).1;
    let raised = schedule(&raised_registry, 2, &raised_levels).1;
    let cases = [
        (
            "legacy",
            Spec::new(Width::Narrow, pin(0x51), &stored, None, 1, models(0x80, 2)),
        ),
        (
            "migration",
            Spec::new(Width::Wide, pin(0x52), &stored, None, 0, models(0x90, 1)),
        ),
        (
            "launch",
            Spec::new(
                Width::Wide,
                pin(0x53),
                &stored,
                Some(&launch),
                1,
                models(0xa0, 3),
            ),
        ),
        (
            "raised",
            Spec::new(
                Width::Wide,
                pin(0x54),
                &stored,
                Some(&raised),
                1,
                models(0xb0, 2),
            ),
        ),
    ];
    let hex = |raw: &[u8]| raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut checked = 0;
    for (name, spec) in &cases {
        let wire = spec.panel().wire();
        let columns = scan(spec, &wire).unwrap();
        let mut lines = VECTORS
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter(|line| line.split_whitespace().next() == Some(name));
        let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        assert_eq!(
            header[1..],
            [
                columns.count.to_string(),
                hex(&h_fixture_unchecked("r13-list", &wire.list)),
                hex(&columns.root),
            ],
            "{name}"
        );
        for comparison in &columns.comparisons {
            let line: Vec<_> = lines.next().unwrap().split_whitespace().collect();
            assert_eq!(
                line[1..],
                [
                    comparison.comparison.to_string(),
                    comparison.start.to_string(),
                    comparison.end.to_string(),
                    hex(&comparison.before_scores),
                    hex(&comparison.after_scores),
                ],
                "{name}"
            );
            checked += 1;
        }
        assert!(lines.next().is_none());
    }
    assert_eq!(checked, 2 + 1 + 3 + 2);
}
