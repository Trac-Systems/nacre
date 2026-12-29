//! Controlled alternatives and faults from the Python reference. Rust
//! rebuilds every public binding from the saved bytes with its own readers: sibling bodies, rows and
//! roots, ItemDispute 3 paths, compact filings, page and single-row replies,
//! and the history replay of the invented thinking ID. The fork decisions are
//! the Python reference's and are checked for internal consistency only.

use std::{path::PathBuf, sync::OnceLock};

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Hasher, ListProof, Reader, VarU64, h};
use nacre_exam::families::{
    self, Counters, GENERATED_KIND, InputLimit, JobSource, Reservations, ResolvedJob, Verdict,
};
use nacre_ledger::{AuthorityPolicy, CompactFiling, SignedTx};
use nacre_p2p::{
    Find, Inv, Net,
    gossip::transport_hasher,
    sample::{
        ActiveComparisonContext, COMPARISON_PAGE_ROWS, SINGLE_ROW_KEY, SampleHeader,
        verify_active_page,
    },
};
use nacre_rules::{
    ParameterTable,
    outcome::{FamilyClass, FamilyNotImplemented, GenerationKey, Plan, Registry, Schedule},
};
use nacre_scorer::{
    F,
    cost::{OUTCOME_BUILD, OUTCOME_CHECK},
};
use nacre_text::Tokenizer;
use serde_json::Value;

use crate::node::policy1::{
    filing::{Form, Target},
    row::{ItemRow, ItemRows, RowLayout},
};
use crate::{BlockHeader, BlockVersion, ComparisonShape, HeaderEnvelope, OrderParameters};

const STORED: usize = nacre_exam::DRAW_ROWS;
const ROWS: u64 = 2104;
const LAST: u64 = ROWS - 1;
const THINK_CLOSE: u32 = 154_842;
const ORDINARY: u32 = 154_820;
const PART_BYTES: usize = 1 << 20;
const NAMES: [&str; 3] = ["honest", "thinking", "first-value"];

fn vectors() -> &'static Value {
    static VECTORS: OnceLock<Value> = OnceLock::new();
    VECTORS.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../../../../reference/traces-node/forks/forks.json"
        ))
        .unwrap()
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex string");
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hash(value: &Value) -> Hash {
    bytes(value).try_into().expect("32-byte hash")
}

fn context(field: &str) -> &'static Value {
    &vectors()["context"][field]
}

/// Records of (varint literal, literal, varint zeros), authenticated below
/// against the signed body ID.
fn expand_zero_runs(mut encoded: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !encoded.is_empty() {
        let mut r = Reader::new(encoded);
        let literal = VarU64::decode(&mut r).unwrap().0 as usize;
        out.extend_from_slice(r.take(literal).unwrap());
        let zeros = VarU64::decode(&mut r).unwrap().0 as usize;
        out.resize(out.len() + zeros, 0);
        encoded = r.remaining_bytes();
    }
    out
}

fn honest_body() -> &'static [u8] {
    static BODY: OnceLock<Vec<u8>> = OnceLock::new();
    BODY.get_or_init(|| {
        expand_zero_runs(include_bytes!(
            "../../../../../../reference/traces-node/forks/honest-body.zre"
        ))
    })
}

fn schedule() -> &'static Schedule {
    static SCHEDULE: OnceLock<Schedule> = OnceLock::new();
    SCHEDULE.get_or_init(|| {
        let mut families = Registry::launch().families().to_vec();
        for family in &mut families {
            family.enabled = true;
        }
        let registry = Registry::new(families).unwrap();
        Plan::new(&registry, 1, vec![0; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap()
    })
}

fn ordinals() -> &'static [u32] {
    static ORDINALS: OnceLock<Vec<u32>> = OnceLock::new();
    ORDINALS.get_or_init(|| {
        let raw = bytes(context("ordinals"));
        let (words, rest) = raw.as_chunks::<4>();
        assert!(rest.is_empty() && words.len() == STORED);
        words.iter().copied().map(u32::from_le_bytes).collect()
    })
}

fn layout() -> RowLayout<'static> {
    RowLayout::new(BlockVersion::Active, Some(schedule()), ordinals()).unwrap()
}

fn shape() -> ComparisonShape {
    ComparisonShape::regular(BlockVersion::Active, Some(schedule()), 1).unwrap()
}

fn kind_at(position: u64) -> u8 {
    let mut end = 0;
    nacre_codec::exam::QUOTAS
        .iter()
        .position(|&quota| {
            end += u64::from(quota);
            position < end
        })
        .map_or(GENERATED_KIND, |kind| kind as u8)
}

fn stored() -> Vec<(u8, u32)> {
    (0..STORED as u64)
        .map(|position| (kind_at(position), ordinals()[position as usize]))
        .collect()
}

fn endpoints() -> [Hash; 2] {
    [hash(context("before")), hash(context("after"))]
}

fn result_prefix() -> Vec<u8> {
    let [before, after] = endpoints();
    [&[3, 0][..], &hash(context("draw")), &before, &after].concat()
}

fn result_id(row: &[u8]) -> Hash {
    let mut digest = Hasher::new(HashContext::ExamResult);
    digest.update(&result_prefix());
    digest.update(row);
    digest.finalize()
}

fn net() -> Net {
    let raw = bytes(context("net"));
    Net {
        network: u32::from_le_bytes(raw[..4].try_into().unwrap()),
        fork: u32::from_le_bytes(raw[4..].try_into().unwrap()),
    }
}

/// Row slices of the valid body, located by the Rust row cursor.
fn honest_rows() -> &'static [std::ops::Range<usize>] {
    static ROWS_AT: OnceLock<Vec<std::ops::Range<usize>>> = OnceLock::new();
    ROWS_AT.get_or_init(|| {
        let body = honest_body();
        let offset = vectors()["blocks"]["honest"]["items_offset"]
            .as_u64()
            .unwrap() as usize;
        let base = body.as_ptr() as usize;
        ItemRows::new(&body[offset..], ROWS, shape(), Some(layout()))
            .unwrap()
            .map(|row| {
                let raw = row.unwrap().raw;
                let start = raw.as_ptr() as usize - base;
                start..start + raw.len()
            })
            .collect()
    })
}

struct Sibling {
    record: &'static Value,
    envelope: HeaderEnvelope,
    body: Vec<u8>,
    rows: Vec<std::ops::Range<usize>>,
}

impl Sibling {
    fn load(name: &str) -> Self {
        let record = &vectors()["blocks"][name];
        let envelope = HeaderEnvelope::decode_bounded(
            &bytes(&record["header"]),
            &OrderParameters::private_tiny(),
        )
        .unwrap();
        let honest = honest_body();
        let offset = record["items_offset"].as_u64().unwrap() as usize;
        let mut body = honest[..offset].to_vec();
        VarU64(ROWS).encode(&mut body);
        let mut rows = Vec::new();
        for (index, range) in honest_rows().iter().enumerate() {
            let fault = record["faults"]
                .as_array()
                .unwrap()
                .iter()
                .find(|fault| fault["index"].as_u64() == Some(index as u64));
            let start = body.len();
            match fault {
                Some(fault) => body.extend(bytes(&fault["row"])),
                None => body.extend_from_slice(&honest[range.clone()]),
            }
            rows.push(start..body.len());
        }
        Self {
            record,
            envelope,
            body,
            rows,
        }
    }

    fn header(&self) -> &BlockHeader {
        self.envelope.fields()
    }

    fn row(&self, index: u64) -> &[u8] {
        &self.body[self.rows[index as usize].clone()]
    }

    fn item_row(&self, index: u64) -> ItemRow<'_> {
        layout().read_exact_row(self.row(index), 1, index).unwrap()
    }

    fn leaves(&self) -> Vec<Hash> {
        (0..ROWS).map(|i| result_id(self.row(i))).collect()
    }

    fn sample_header(&self) -> SampleHeader {
        let header = self.header();
        SampleHeader {
            net: net(),
            block: self.envelope.id(),
            package_bytes: header.package_bytes,
            part_root: header.part_root,
            item_count: header.item_count,
            item_root: header.item_root,
        }
    }
}

fn siblings() -> &'static [Sibling; 3] {
    static SIBLINGS: OnceLock<[Sibling; 3]> = OnceLock::new();
    SIBLINGS.get_or_init(|| NAMES.map(Sibling::load))
}

fn block(name: &str) -> &'static Sibling {
    &siblings()[NAMES.iter().position(|n| *n == name).unwrap()]
}

fn sibling_by_id(id: Hash) -> &'static Sibling {
    siblings()
        .iter()
        .find(|sibling| sibling.envelope.id() == id)
        .expect("vector block")
}

// Build each level once, independently of the path checker.
struct Tree(Vec<Vec<Hash>>);

impl Tree {
    fn build(items: &[Hash]) -> Self {
        let mut levels = vec![
            items
                .iter()
                .map(|item| h(HashContext::MerkleLeaf, item))
                .collect::<Vec<_>>(),
        ];
        while levels.last().unwrap().len() > 1 {
            let upper = levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => h(HashContext::MerkleNode, &[*left, *right].concat()),
                    [tail] => *tail,
                    _ => unreachable!(),
                })
                .collect();
            levels.push(upper);
        }
        Self(levels)
    }

    fn root(&self) -> Hash {
        self.0.last().unwrap()[0]
    }

    fn path(&self, index: u64) -> ListProof {
        let mut position = index as usize;
        let mut siblings = Vec::new();
        for level in &self.0[..self.0.len() - 1] {
            siblings.extend(level.get(position ^ 1).copied());
            position /= 2;
        }
        ListProof::new(index, self.0[0].len() as u64, siblings).unwrap()
    }
}

#[test]
fn alternatives_bind_bodies_rows_and_roots() {
    let v = vectors();
    let bands: Vec<Vec<u64>> = schedule()
        .bands()
        .iter()
        .map(|band| {
            vec![
                band.family().id,
                0,
                band.quota().into(),
                band.first(),
                band.input_ids() as u64,
                band.output_ids() as u64,
                band.factor().into(),
            ]
        })
        .collect();
    let saved: Vec<Vec<u64>> = context("bands")
        .as_array()
        .unwrap()
        .iter()
        .map(|band| {
            band.as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_u64().unwrap())
                .collect()
        })
        .collect();
    assert_eq!(bands, saved);
    assert_eq!(schedule().rows(), ROWS);
    assert_eq!(context("rows").as_u64(), Some(ROWS));

    let payload = bytes(context("payload"));
    assert_eq!(
        h(HashContext::EditPayload, &payload),
        hash(context("payload_id"))
    );
    let parent = hash(context("parent"));
    let height = context("height").as_u64().unwrap();
    let mut roots = Vec::new();
    for name in NAMES {
        let sibling = block(name);
        let header = sibling.header();
        let record = sibling.record;
        assert_eq!(sibling.envelope.version(), BlockVersion::Active, "{name}");
        assert_eq!(sibling.envelope.id(), hash(&record["id"]), "{name}");
        assert_eq!(
            (header.parent, header.height, header.item_count, header.bond),
            // Twice the block pay and the ordinal-1 reward.
            (parent, height, ROWS, 50_771_604),
            "{name}"
        );
        assert!(
            header.score_auth.is_some(),
            "{name} carries its grant proof"
        );
        assert_eq!(
            h(HashContext::BlockBody, &sibling.body),
            header.body_id,
            "{name}"
        );
        let package = [sibling.body.as_slice(), &payload].concat();
        assert_eq!(package.len() as u64, header.package_bytes, "{name}");
        let parts: Vec<&[u8]> = package.chunks(PART_BYTES).collect();
        assert_eq!(nacre_codec::merkle_root(&parts), header.part_root, "{name}");

        // Stream the full panel through the shared row cursor.
        let offset = record["items_offset"].as_u64().unwrap() as usize;
        let mut leaves = Vec::new();
        for (index, row) in ItemRows::new(&sibling.body[offset..], ROWS, shape(), Some(layout()))
            .unwrap()
            .enumerate()
        {
            let row = row.unwrap();
            assert_eq!((row.comparison, row.position), (1, index as u64));
            leaves.push(result_id(row.raw));
        }
        assert_eq!(
            nacre_codec::merkle_root(&leaves),
            header.item_root,
            "{name}"
        );
        for (index, result) in record["results"].as_object().unwrap() {
            assert_eq!(
                leaves[index.parse::<usize>().unwrap()],
                hash(result),
                "{name} {index}"
            );
        }
        let differing: Vec<u64> = (0..ROWS)
            .filter(|&i| sibling.row(i) != block("honest").row(i))
            .collect();
        let faults: Vec<u64> = record["faults"]
            .as_array()
            .unwrap()
            .iter()
            .map(|fault| fault["index"].as_u64().unwrap())
            .collect();
        assert_eq!(differing, faults, "{name}");
        roots.push(header.item_root);
    }
    roots.sort();
    roots.dedup();
    assert_eq!(roots.len(), 3);
    assert_ne!(
        block("honest").header().score_auth,
        block("thinking").header().score_auth,
        "each alternative is signed again"
    );
    assert!(v["work"].as_str().unwrap().contains("not RandomX"));
}

// Generated job adapter for one checked position.
struct GeneratedJobs<'a> {
    seed: Hash,
    schedule: &'a Schedule,
}

impl JobSource for GeneratedJobs<'_> {
    type Key = GenerationKey;
    type Refusal = FamilyNotImplemented;

    fn resolve(&self, position: u64) -> families::Result<ResolvedJob<GenerationKey>, Self> {
        let key = self
            .schedule
            .job(self.seed, position)
            .map_err(|_| families::Error::InvalidCommitment("generated position"))?;
        let bands = self.schedule.bands();
        let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
        let input = match band.family().class {
            FamilyClass::Short => InputLimit::AtMost(band.input_ids()),
            FamilyClass::Retrieval => InputLimit::Exact(band.input_ids()),
        };
        let factor = band.factor();
        Ok(ResolvedJob {
            key,
            seed: key.seed,
            family: key.family,
            generator: key.generator,
            level: key.level,
            factor,
            ordinal: key.ordinal,
            reservations: Reservations {
                input,
                output_ids: band.output_ids(),
                decoded_bytes: band.decoded_bytes(),
                build_work: OUTCOME_BUILD * u128::from(factor),
                check_work: OUTCOME_CHECK * u128::from(factor),
            },
        })
    }

    fn family_not_implemented(id: u64, generator: u16) -> FamilyNotImplemented {
        FamilyNotImplemented { id, generator }
    }

    fn word(key: &GenerationKey, stream: u8, index: u32) -> Hash {
        key.word(stream, index).expect("validated schedule level")
    }

    fn pick(key: &GenerationKey, stream: u8, index: u32, n: u64) -> Result<u32, Error> {
        key.pick(stream, index, n)
    }
}

fn tokenizer() -> &'static Tokenizer {
    static TOKENIZER: OnceLock<Tokenizer> = OnceLock::new();
    TOKENIZER.get_or_init(|| {
        let path = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .map(PathBuf::from)
            .expect("set NACRE_TEXT_TOKENIZER_DIR");
        Tokenizer::load(path).expect("load pinned tokenizer")
    })
}

#[test]
fn invented_thinking_id_is_parsable_with_the_same_verdict() {
    let thinking = context("thinking");
    let position = thinking["position"].as_u64().unwrap();
    let offset = thinking["offset"].as_u64().unwrap() as usize;
    assert_eq!(position, LAST);
    let honest = block("honest").item_row(position);
    let invented = block("thinking").item_row(position);
    assert_eq!(
        (
            invented.kind,
            invented.ordinal,
            invented.scores,
            invented.histories[0]
        ),
        (
            honest.kind,
            honest.ordinal,
            honest.scores,
            honest.histories[0]
        )
    );
    let before: Vec<u32> = honest.histories[1].tokens().collect();
    let after: Vec<u32> = invented.histories[1].tokens().collect();
    assert_eq!(before.len(), after.len());
    let changed: Vec<usize> = (0..after.len())
        .filter(|&i| before[i] != after[i])
        .collect();
    assert_eq!(changed, [offset]);
    assert_eq!(
        (u64::from(before[offset]), u64::from(after[offset])),
        (
            thinking["honest"].as_u64().unwrap(),
            thinking["invented"].as_u64().unwrap()
        )
    );
    // Inside the open thinking span and the ordinary ID range.
    assert!(after.iter().all(|&id| id < ORDINARY && id != THINK_CLOSE));

    let source = GeneratedJobs {
        seed: hash(context("seed")),
        schedule: schedule(),
    };
    let job = families::Job::validate(&source, position, invented.kind, invented.ordinal)
        .unwrap_or_else(|_| panic!("generated job at {position}"));
    let claimed = if invented.scores[1].value == F {
        Verdict::Pass
    } else {
        Verdict::Fail
    };
    let mut verdicts = Vec::new();
    for ids in [&before, &after] {
        let mut counters = Counters::default();
        let verdict = families::history::replay(&job, tokenizer(), ids, claimed, &mut counters)
            .unwrap_or_else(|_| panic!("history parses"));
        verdicts.push((verdict, counters));
    }
    assert_eq!(
        verdicts[0], verdicts[1],
        "a parser alone cannot tell them apart"
    );
    assert_ne!(
        result_id(block("honest").row(position)),
        result_id(block("thinking").row(position))
    );
}

struct Dispute<'a> {
    block: Hash,
    row: ItemRow<'a>,
    path: ListProof,
}

fn read_dispute(proof: &[u8]) -> Result<Dispute<'_>, Error> {
    let mut r = Reader::new(proof);
    if u16::decode(&mut r)? != 3 {
        return Err(Error::InvalidValue("dispute version"));
    }
    let block = Hash::decode(&mut r)?;
    let start = r.remaining_bytes();
    let comparison = u64::decode(&mut r)?;
    let position = u64::decode(&mut r)?;
    let mut row_reader = Reader::new(start);
    let row = layout().read_row(&mut row_reader, comparison, position)?;
    let path = ListProof::decode_exact(row_reader.remaining_bytes())?;
    Ok(Dispute { block, row, path })
}

/// The public binding before any job: block, exact row bytes, flat index and
/// path to the mined item root. Scoring stays with the Python reference.
fn bind(proof: &[u8]) -> Result<u64, Error> {
    let dispute = read_dispute(proof)?;
    let sibling = siblings()
        .iter()
        .find(|s| s.envelope.id() == dispute.block)
        .ok_or(Error::InvalidValue("unknown target"))?;
    let header = sibling.header();
    let m = 0u64;
    let index = u128::from(ROWS) * u128::from(dispute.row.comparison + m - 1)
        + u128::from(dispute.row.position);
    let index = u64::try_from(index).map_err(|_| Error::InvalidValue("index"))?;
    let siblings = dispute.path.siblings().len();
    let cap = if dispute.row.kind == GENERATED_KIND {
        3168
    } else {
        2654
    };
    if index >= header.item_count
        || siblings > 64
        || proof.len() != 34 + dispute.row.raw.len() + 19 + 32 * siblings
        || proof.len() > cap
        || !dispute.path.verify(
            &result_id(dispute.row.raw),
            &header.item_root,
            index,
            header.item_count,
            header.item_count,
        )
    {
        return Err(Error::InvalidValue("dispute path"));
    }
    Ok(index)
}

fn overwrite(raw: &[u8], at: usize, part: &[u8]) -> Vec<u8> {
    let mut out = raw.to_vec();
    out[at..at + part.len()].copy_from_slice(part);
    out
}

#[test]
fn public_proofs_bind_exact_rows_and_paths() {
    let v = vectors();
    let later = &v["later_public_proof"];
    let proof = bytes(&later["proof"]);
    assert_eq!(bytes(&v["sampled_detection"]["evidence"]), proof);
    assert_eq!(bytes(&v["exchanges"]["item"]), proof);
    assert_eq!(bytes(&v["pin"]["proof"]), proof);
    let cases = [
        (proof.clone(), "thinking", LAST),
        (bytes(&later["honest"]["proof"]), "honest", LAST),
        (bytes(&v["collection"]["equal"]["proof"]), "honest", 0),
        (
            bytes(&v["collection"]["unequal"]["proof"]),
            "first-value",
            0,
        ),
        (
            bytes(&v["collection"]["thinking"]["proof"]),
            "thinking",
            LAST,
        ),
    ];
    for (proof, name, index) in &cases {
        let sibling = block(name);
        assert_eq!(bind(proof), Ok(*index), "{name} {index}");
        let dispute = read_dispute(proof).unwrap();
        assert_eq!(dispute.block, sibling.envelope.id());
        assert_eq!(dispute.row.raw, sibling.row(*index));
        // Python's path equals an independent tree path over the same leaves.
        let tree = Tree::build(&sibling.leaves());
        assert_eq!(tree.root(), sibling.header().item_root);
        assert_eq!(dispute.path, tree.path(*index));
    }
    assert_eq!(read_dispute(&proof).unwrap().path.siblings().len(), 6);
    assert_eq!(read_dispute(&cases[2].0).unwrap().path.siblings().len(), 12);

    // Each binding mutation fails before any job could run.
    let row_bytes = block("thinking").row(LAST).len();
    let path_at = 34 + row_bytes;
    let depth = proof[path_at + 18];
    let honest_row = block("honest").row(LAST);
    let swapped = [&proof[..34], honest_row, &proof[path_at..]].concat();
    let mut surplus = proof[..path_at + 18].to_vec();
    surplus.push(depth + 1);
    surplus.extend_from_slice(&proof[path_at + 19..]);
    surplus.extend([0; 32]);
    let mut missing = proof[..path_at + 18].to_vec();
    missing.push(depth - 1);
    missing.extend_from_slice(&proof[path_at + 19..proof.len() - 32]);
    let mut extra = proof.clone();
    extra.push(0);
    let other_block = overwrite(&proof, 2, &block("honest").envelope.id());
    for (name, mutated) in [
        ("version", overwrite(&proof, 0, &2u16.to_le_bytes())),
        ("truncated", proof[..proof.len() - 1].to_vec()),
        ("extra byte", extra),
        ("same verdict, other history", swapped),
        (
            "index",
            overwrite(&proof, path_at + 2, &(LAST - 1).to_le_bytes()),
        ),
        (
            "count",
            overwrite(&proof, path_at + 10, &(ROWS + 1).to_le_bytes()),
        ),
        ("missing sibling", missing),
        ("surplus sibling", surplus),
        ("other block", other_block),
        ("position", overwrite(&proof, 42, &(LAST - 1).to_le_bytes())),
        ("comparison", overwrite(&proof, 34, &2u64.to_le_bytes())),
    ] {
        assert!(bind(&mutated).is_err(), "{name}");
    }
}

#[test]
fn compact_filings_locate_rows_before_fetch_and_bind_them_after() {
    let v = vectors();
    let draw = hash(context("draw"));
    let [before, after] = endpoints();
    let policy = AuthorityPolicy::from_table(&ParameterTable::active()).unwrap();
    let height = context("height").as_u64().unwrap();
    for case in ["equal", "unequal", "thinking"] {
        let record = &v["collection"][case];
        let filing = bytes(&record["filing"]);
        let index = record["index"].as_u64().unwrap();
        let siblings_count = record["siblings"].as_u64().unwrap() as usize;
        assert_eq!(filing.len(), 85 + 32 * siblings_count, "{case}");
        let replacement = hash(&record["replacement"]);

        // The SignedTx carries the same body as sole action 55.
        let signed = bytes(&record["signed"]);
        let mut r = Reader::new(&signed);
        let tx = SignedTx::read(&mut r, policy).unwrap();
        assert_eq!(r.remaining(), 0, "{case}");
        assert_eq!(tx.tags(), [55], "{case}");
        assert_eq!(tx.dispute_proof(), Some(filing.as_slice()), "{case}");
        assert_eq!(tx.tip, 0, "{case}");
        assert_eq!(
            tx.framed_domain(),
            Ok((net().network, net().fork)),
            "{case}"
        );

        // Dispatch geometry is decidable from common history before fetching.
        let decoded = CompactFiling::decode_exact(&filing).unwrap();
        let target = Target::new(decoded, Some(replacement), Form::Regular(schedule())).unwrap();
        assert_eq!((target.comparison, target.position), (1, index), "{case}");
        let sibling = sibling_by_id(target.block());
        assert_eq!(
            sibling.record,
            &v["blocks"][record["target"].as_str().unwrap()]
        );
        assert!(
            Target::new(decoded, Some(target.block()), Form::Regular(schedule())).is_err(),
            "{case}: the replacement cannot file against itself"
        );

        // After acquisition the actual row binds the result and path.
        let row = sibling.item_row(index);
        assert!(
            target
                .check_row(row, draw, before, after, sibling.header())
                .is_ok(),
            "{case}"
        );
        let wrong_result = overwrite(&filing, 34, &[0; 32]);
        let wrong = Target::new(
            CompactFiling::decode_exact(&wrong_result).unwrap(),
            Some(replacement),
            Form::Regular(schedule()),
        )
        .unwrap();
        assert!(
            wrong
                .check_row(row, draw, before, after, sibling.header())
                .is_err()
        );
        // The same flat index in another alternative is another liability.
        let other = if case == "equal" {
            "first-value"
        } else {
            "honest"
        };
        assert!(
            target
                .check_row(
                    block(other).item_row(index),
                    draw,
                    before,
                    after,
                    sibling.header()
                )
                .is_err(),
            "{case}"
        );
        let shifted = index ^ 1;
        let moved = overwrite(&filing, 68, &shifted.to_le_bytes());
        let moved = Target::new(
            CompactFiling::decode_exact(&moved).unwrap(),
            Some(replacement),
            Form::Regular(schedule()),
        )
        .unwrap();
        assert!(
            moved
                .check_row(
                    sibling.item_row(shifted),
                    draw,
                    before,
                    after,
                    sibling.header()
                )
                .is_err(),
            "{case}: wrong flat index"
        );
        // No dummy count passes dispatch geometry.
        for count in [ROWS - 1, ROWS + 1, 2 * ROWS + 1] {
            let counted = overwrite(&filing, 76, &count.to_le_bytes());
            let rejected = CompactFiling::decode_exact(&counted)
                .map_err(|_| ())
                .and_then(|f| {
                    Target::new(f, Some(replacement), Form::Regular(schedule())).map_err(|_| ())
                });
            assert!(rejected.is_err(), "{case} count {count}");
        }
        let mut surplus = filing.clone();
        surplus[66 + 18] += 1;
        surplus.extend([0; 32]);
        let surplus = CompactFiling::decode_exact(&surplus)
            .map_err(|_| ())
            .and_then(|f| {
                Target::new(f, Some(replacement), Form::Regular(schedule())).map_err(|_| ())
            });
        assert!(surplus.is_err(), "{case} surplus sibling");
        assert_eq!(height, sibling.header().height);
    }
    let equal = &v["collection"]["equal"];
    assert_eq!(
        (
            bytes(&equal["filing"]).len(),
            bytes(&equal["signed"]).len(),
            equal["intrinsic"].as_u64().unwrap() + 1000,
            equal["units"].as_u64().unwrap(),
            v["collection"]["unequal"]["units"].as_u64().unwrap(),
        ),
        (469, 3953, 65248, 208_800, 212_768)
    );
}

fn inventory(wire: &[u8]) -> Inv {
    let mut hasher = transport_hasher(72).unwrap();
    hasher.update(wire);
    Inv {
        net: net(),
        kind: 72,
        id: hasher.finalize(),
        length: wire.len() as u64,
    }
}

fn find(sibling: &Sibling, index: u64, single: bool) -> Find {
    Find {
        request: 1,
        kind: 72,
        anchor: sibling.envelope.id(),
        key: if single { SINGLE_ROW_KEY } else { [0; 32] },
        index,
    }
}

/// An independent ComparisonProof 2 encoder over the rebuilt body.
fn page(sibling: &Sibling, tree: &Tree, first: u64, rows: u64) -> Vec<u8> {
    let [before, after] = endpoints();
    let mut wire = Vec::new();
    2u16.encode(&mut wire);
    sibling.envelope.id().encode(&mut wire);
    hash(context("draw")).encode(&mut wire);
    before.encode(&mut wire);
    after.encode(&mut wire);
    0u64.encode(&mut wire);
    first.encode(&mut wire);
    VarU64(rows).encode(&mut wire);
    for index in first..first + rows {
        3u16.encode(&mut wire);
        sibling.envelope.id().encode(&mut wire);
        wire.extend_from_slice(sibling.row(index));
        tree.path(index).encode(&mut wire);
    }
    wire
}

#[test]
fn page_and_single_row_exchanges_verify_against_retained_context() {
    let v = vectors();
    let exchanges = &v["exchanges"];
    let stored = stored();
    let endpoints = endpoints();
    let thinking = block("thinking");
    let context = ActiveComparisonContext {
        block: thinking.envelope.id(),
        draw: hash(self::context("draw")),
        schedule: schedule(),
        stored: &stored,
        endpoints: &endpoints,
        migration: false,
    };
    let header = thinking.sample_header();
    let tree = Tree::build(&thinking.leaves());
    let mut assembled = 0;
    let pages = exchanges["pages"].as_array().unwrap();
    assert_eq!(pages.len(), 68);
    for record in pages {
        let first = record["index"].as_u64().unwrap();
        let rows = COMPARISON_PAGE_ROWS.min(ROWS - first);
        assert_eq!(record["rows"].as_u64(), Some(rows));
        assert_eq!(first, assembled);
        let wire = page(thinking, &tree, first, rows);
        let inv = inventory(&wire);
        assert_eq!(
            (inv.id, inv.length),
            (hash(&record["inv"]), record["length"].as_u64().unwrap()),
            "page {first} matches the Python reply byte for byte"
        );
        let checked = verify_active_page(
            &header,
            find(thinking, first, false),
            inv,
            &wire,
            Some(&context),
        )
        .unwrap();
        assert_eq!(checked.len() as u64, rows);
        for (i, row) in checked.iter().enumerate() {
            assert_eq!(row.kind, kind_at(first + i as u64), "page {first} row {i}");
        }
        assembled += rows;
    }
    assert_eq!(
        (assembled, pages.last().unwrap()["rows"].as_u64()),
        (ROWS, Some(27))
    );

    // Unaligned requests that end at the comparison boundary.
    for name in ["thinking", "honest"] {
        let sibling = block(name);
        let record = &exchanges["near_end"][name];
        let first = record["index"].as_u64().unwrap();
        let wire = page(sibling, &Tree::build(&sibling.leaves()), first, 31);
        assert_eq!(inventory(&wire).id, hash(&record["inv"]), "{name}");
    }
    assert_ne!(
        exchanges["near_end"]["thinking"]["inv"],
        exchanges["near_end"]["honest"]["inv"]
    );

    // Python single-row replies, with and without retained context.
    let offset = self::context("thinking")["offset"].as_u64().unwrap() as usize;
    let mut last = Vec::new();
    for record in exchanges["singles"].as_array().unwrap() {
        let sibling = block(record["block"].as_str().unwrap());
        let index = record["index"].as_u64().unwrap();
        let wire = bytes(&record["wire"]);
        let header = sibling.sample_header();
        let context = ActiveComparisonContext {
            block: sibling.envelope.id(),
            ..context
        };
        let inv = inventory(&wire);
        let query = find(sibling, index, true);
        let with = verify_active_page(&header, query, inv, &wire, Some(&context)).unwrap();
        let without = verify_active_page(&header, query, inv, &wire, None).unwrap();
        assert_eq!((with.len(), without.len()), (1, 1));
        assert_eq!(
            wire,
            page(sibling, &Tree::build(&sibling.leaves()), index, 1)
        );
        assert!(
            verify_active_page(
                &header,
                find(sibling, index ^ 1, true),
                inv,
                &wire,
                Some(&context)
            )
            .is_err()
        );
        let other = if sibling.envelope.id() == thinking.envelope.id() {
            sibling_by_id(hash(&v["blocks"]["honest"]["id"]))
        } else {
            thinking
        };
        assert!(
            verify_active_page(
                &other.sample_header(),
                find(other, index, true),
                inv,
                &wire,
                None
            )
            .is_err()
        );
        if index == LAST {
            last.push(with[0].histories[1].ids().collect::<Vec<_>>());
        }
    }
    let [invented, honest] = <[Vec<u32>; 2]>::try_from(last).unwrap();
    let changed: Vec<usize> = (0..honest.len())
        .filter(|&i| honest[i] != invented[i])
        .collect();
    assert_eq!(
        changed,
        [offset],
        "membership shows the bytes, not their validity"
    );

    // A later page with the wrong endpoint context fails, and a request
    // starting inside a page is answered only from its own index.
    let wire = page(thinking, &tree, 2077, 27);
    let swapped = [endpoints[1], endpoints[0]];
    let wrong = ActiveComparisonContext {
        endpoints: &swapped,
        ..context
    };
    let inv = inventory(&wire);
    assert!(
        verify_active_page(
            &header,
            find(thinking, 2077, false),
            inv,
            &wire,
            Some(&context)
        )
        .is_ok()
    );
    assert!(
        verify_active_page(
            &header,
            find(thinking, 2077, false),
            inv,
            &wire,
            Some(&wrong)
        )
        .is_err()
    );
    assert!(
        verify_active_page(
            &header,
            find(thinking, 2078, false),
            inv,
            &wire,
            Some(&context)
        )
        .is_err()
    );
    assert!(verify_active_page(&header, find(thinking, 2077, false), inv, &wire, None).is_err());
}

#[test]
fn missing_suffix_leaves_the_sibling_unauthenticated() {
    let v = vectors();
    let record = &v["collection"]["unequal"];
    let sibling = block("first-value");
    let header = sibling.header();
    let offset = sibling.record["items_offset"].as_u64().unwrap() as usize;
    // Dispatch geometry still resolves from the filing alone.
    let filing = bytes(&record["filing"]);
    let target = Target::new(
        CompactFiling::decode_exact(&filing).unwrap(),
        Some(hash(&record["replacement"])),
        Form::Regular(schedule()),
    )
    .unwrap();
    assert_eq!((target.comparison, target.position), (1, 0));
    // Missing the detached payload: the part root no longer matches.
    let parts: Vec<&[u8]> = sibling.body.chunks(PART_BYTES).collect();
    assert_ne!(nacre_codec::merkle_root(&parts), header.part_root);
    // Missing the last row or the last byte: neither the body ID nor the
    // ordered item root can be rebuilt from the copy.
    let last = sibling.rows[LAST as usize].start;
    for cut in [sibling.body.len() - 1, last] {
        let copy = &sibling.body[..cut];
        assert_ne!(h(HashContext::BlockBody, copy), header.body_id);
        let rows = ItemRows::new(&copy[offset..], ROWS, shape(), Some(layout()));
        let complete = rows.map(|rows| rows.collect::<Result<Vec<_>, _>>().is_ok());
        assert!(!matches!(complete, Ok(true)), "cut at {cut}");
    }
    let outcomes = v["missing_suffix"]["outcomes"].as_object().unwrap();
    assert_eq!(outcomes.len(), 3);
    assert!(outcomes.values().all(|o| o == "pending:missing-data"));
    assert_eq!(v["missing_suffix"]["complete"], "item-mismatch");
}

#[test]
fn fork_decisions_are_consistent_across_scenes() {
    let v = vectors();
    let id = |name: &str| v["blocks"][name]["id"].as_str().unwrap().to_owned();
    let parent = context("parent").as_str().unwrap();
    let sampled = &v["sampled_detection"];
    assert_eq!(sampled["detected"], true);
    assert_eq!(sampled["excluded"], serde_json::json!([id("thinking")]));
    assert_eq!(sampled["tip"], parent);
    let later = &v["later_public_proof"];
    assert_eq!(
        (later["checked"].as_u64(), later["sampled"].as_bool()),
        (Some(82), Some(false))
    );
    assert_eq!(later["verdict"]["reason"], "item-mismatch");
    assert_eq!(later["honest"]["verdict"]["reason"], "item-correct");
    assert_eq!(later["tip_after"], parent);

    for case in v["pin"]["cases"].as_array().unwrap() {
        let depth = case["descendants"].as_u64().unwrap();
        assert_eq!(case["timely"], parent, "timely evidence at {depth}");
        assert_eq!(case["stopped"].as_bool(), Some(depth >= 24), "{depth}");
        assert_eq!(case["evidence_kept"], true);
    }
    let losing = &v["losing_filing"];
    assert_eq!(
        losing["replacement"],
        v["collection"]["thinking"]["replacement"]
    );
    assert_eq!(
        (
            losing["paid_credit"].as_bool(),
            losing["credit_after"].as_bool()
        ),
        (Some(true), Some(false))
    );
    assert_eq!(losing["excluded"], serde_json::json!([id("thinking")]));
    let cut = &v["cut_raise"];
    assert_eq!(cut["simulated_clock"], true);
    assert_eq!(cut["losing"]["capacity"], cut["winning"]["capacity"]);
    assert_eq!(
        (
            cut["losing"]["level"].as_u64(),
            cut["winning"]["level"].as_u64()
        ),
        (Some(1), Some(0))
    );
    assert_eq!(cut["selected"], cut["winning_tip"]);
    let raised =
        HeaderEnvelope::decode_bounded(&bytes(&cut["header"]), &OrderParameters::private_tiny())
            .unwrap();
    assert_eq!(raised.id(), hash(&cut["landing"]));
    assert_eq!(&bytes(&cut["proof"])[2..34], raised.id().as_slice());
    let switch = &v["switch_rollback"];
    assert_eq!(switch["first"], switch["active"]);
    assert_eq!(switch["second"], switch["following"]);
    for flag in ["pin_kept", "recovered", "replayed_active", "replayed_old"] {
        assert_eq!(switch[flag], true, "{flag}");
    }
}
