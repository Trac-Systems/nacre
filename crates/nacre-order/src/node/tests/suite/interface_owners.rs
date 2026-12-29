//! Local interface owners route by authenticated owner and history
//! (11:426-478, 12:394-435, 13:52-61,445-480). Mounted in the CLI crate's
//! owner registry, which these owners belong to.
//!
//! The mixed history keeps the archived policy-0 trace through height 29 and
//! re-links heights 30..=36 as v7 blocks. Only the version, parent links and
//! the two dispute targets' item counts and roots change, so every older
//! object is the exact archived byte string.

use std::{
    io::{self, Read},
    path::Path,
    sync::OnceLock,
};

use nacre_codec::{Decode, Encode, Hash, HashContext, ListProof, Reader, VarU64, h, merkle_root};
use nacre_ledger::{AuthorityPolicy, CompactFiling, Receipt, SignedTx};
use nacre_order::{
    BlockHeader, BlockVersion, HeaderEnvelope,
    node::{At, TrainingWire},
};
use nacre_replay::{Stage, Traces};
use nacre_rules::{Genesis, ParameterTable, trials::TrainingVersion};
use nacre_store::{Point, Release};

use super::*;

/// First block whose header and transactions use policy 1.
const ACTIVATION: u64 = 30;
/// One regular pair at r=1 with all 32 families: R = 1544 + 560.
const ROWS: u64 = 2104;
const ROWS_HEIGHT: u64 = ACTIVATION + 1;
/// A target with u64::MAX rows admits the 64-sibling maximum path.
const WIDE_HEIGHT: u64 = ACTIVATION + 2;
const HEAD: u64 = 36;
const V: u32 = 154_880;
const DRAW: Hash = [0xd1; 32];
const BEFORE: Hash = [0xb0; 32];
const AFTER: Hash = [0xaf; 32];
/// Disputed rows in the 2104-row comparison: first, stored and generated.
const FIRST: u64 = 0;
const STORED: u64 = 7;
const GENERATED: u64 = 1544 + 5;

fn traces() -> &'static Traces {
    static TRACES: OnceLock<Traces> = OnceLock::new();
    TRACES
        .get_or_init(|| Traces::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap())
}

fn record(stage: Stage, kind: &str) -> &'static [u8] {
    traces()
        .file(stage)
        .records()
        .find(|record| record.kind() == kind)
        .unwrap()
        .wire()
}

fn trace_header(height: u64) -> BlockHeader {
    let traces = traces();
    let stage = if height <= traces.height(Stage::MainOne) {
        Stage::MainOne
    } else {
        Stage::MainTwo
    };
    let block = traces
        .file(stage)
        .blocks()
        .iter()
        .find(|block| block.height == height)
        .unwrap();
    BlockHeader::decode_exact(traces.get(stage, "BlockHeader", &block.id).unwrap().wire()).unwrap()
}

/// ItemResult 3 with identical endpoints: comparison 1, ordinal 0.
fn item(position: u64, kind: u8, value: u64, checks: &[u64], ids: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    1u64.encode(&mut out);
    position.encode(&mut out);
    kind.encode(&mut out);
    0u32.encode(&mut out);
    for _ in 0..2 {
        value.encode(&mut out);
        VarU64(checks.len() as u64).encode(&mut out);
        for check in checks {
            check.encode(&mut out);
        }
    }
    if !ids.is_empty() {
        for _ in 0..2 {
            VarU64(ids.len() as u64).encode(&mut out);
            for id in ids {
                id.encode(&mut out);
            }
        }
    }
    out
}

fn result_id(draw: Hash, item: &[u8]) -> Hash {
    let mut preimage = Vec::new();
    3u16.encode(&mut preimage);
    draw.encode(&mut preimage);
    BEFORE.encode(&mut preimage);
    AFTER.encode(&mut preimage);
    preimage.extend_from_slice(item);
    h(HashContext::ExamResult, &preimage)
}

fn disputed_rows() -> [(u64, Vec<u8>); 3] {
    [
        (FIRST, item(FIRST, 0, 1 << 40, &[], &[])),
        (STORED, item(STORED, 9, 1 << 31, &[1 << 30], &[])),
        (
            GENERATED,
            item(GENERATED, 25, 1 << 32, &[], &[154_819, 154_842, 154_820]),
        ),
    ]
}

struct Mixed {
    genesis: Genesis,
    prepared: ParameterTable,
    active: ParameterTable,
    headers: Vec<HeaderEnvelope>,
    trial: TrainingVersion,
    leaves: Vec<Hash>,
}

impl Mixed {
    fn new(trial: TrainingVersion) -> Self {
        let genesis = Genesis::decode_exact(record(Stage::Genesis, "Genesis")).unwrap();
        let prepared =
            ParameterTable::decode_exact(record(Stage::Genesis, "ParameterTable")).unwrap();
        let mut leaves: Vec<Hash> = (0..ROWS)
            .map(|index| h(HashContext::ApiObject, &index.to_le_bytes()))
            .collect();
        for (index, row) in disputed_rows() {
            leaves[index as usize] = result_id(DRAW, &row);
        }
        let mut headers: Vec<HeaderEnvelope> = Vec::new();
        for height in 1..=HEAD {
            let mut fields = trace_header(height);
            if height < ACTIVATION {
                headers.push(HeaderEnvelope::new(BlockVersion::Prepared, fields));
                continue;
            }
            fields.parent = headers.last().unwrap().id();
            match height {
                ROWS_HEIGHT => {
                    fields.item_count = ROWS;
                    fields.item_root = merkle_root(&leaves);
                }
                WIDE_HEIGHT => {
                    fields.item_count = u64::MAX;
                    fields.item_root = [5; 32];
                }
                _ => {}
            }
            headers.push(HeaderEnvelope::new(BlockVersion::Active, fields));
        }
        Self {
            genesis,
            prepared,
            active: ParameterTable::active(),
            headers,
            trial,
            leaves,
        }
    }

    fn envelope(&self, height: u64) -> &HeaderEnvelope {
        &self.headers[height as usize - 1]
    }

    fn id(&self, height: u64) -> Hash {
        match height {
            0 => self.genesis.hash(),
            _ => self.envelope(height).id(),
        }
    }

    fn release(&self, height: u64) -> Release {
        let (network, fork, model) = match height {
            0 => (self.genesis.network.id(), 0, self.genesis.zero_model),
            _ => {
                let fields = self.envelope(height).fields();
                (fields.network, fields.fork, fields.model)
            }
        };
        Release::new(network, fork, self.id(height), Point { height, model }).unwrap()
    }

    /// The pin's own rules govern its children, so the pin just below
    /// activation already has policy-1 child rules.
    fn context(&self, height: u64) -> Context<'_> {
        Context {
            at: At::from(self.release(height)),
            genesis: self.genesis.hash(),
            parameters: if height + 1 >= ACTIVATION {
                &self.active
            } else {
                &self.prepared
            },
            edit_limits: nacre_edit::Limits::production(),
            history: self,
            manifest: None,
            local_export: false,
        }
    }

    fn checked(&self, at: At) -> Result<()> {
        if at.height > HEAD || At::from(self.release(at.height)) != at {
            return Err(Code::WrongBranch);
        }
        Ok(())
    }
}

impl History for Mixed {
    fn release_at(&self, height: u64) -> Result<Release> {
        if height > HEAD {
            return Err(Code::NotFound);
        }
        Ok(self.release(height))
    }

    fn training_at(&self, start: u64) -> Result<TrainingWire> {
        if start != 1 {
            return Err(Code::MissingData);
        }
        let table = match self.trial {
            TrainingVersion::Prepared => &self.prepared,
            TrainingVersion::Active => &self.active,
        };
        let authority = AuthorityPolicy::from_table(table).unwrap();
        let zero = self.release(0);
        Ok(TrainingWire {
            attempt: nacre_ledger::TrainingAttempt {
                net: nacre_crypto::Net::new(zero.network.id(), zero.fork).unwrap(),
                anchor: zero.block_id,
                start: 1,
                trial: 0,
            },
            edit: nacre_edit::Limits::production(),
            commitment_bytes: authority.commit_bytes as u128,
            authority,
        })
    }

    fn header_at(&self, at: At) -> Result<HeaderEnvelope> {
        self.checked(at)?;
        match at.height {
            0 => Err(Code::NotFound),
            height => Ok(self.envelope(height).clone()),
        }
    }

    fn transaction_rules(&self, at: At) -> Result<&ParameterTable> {
        self.checked(at)?;
        match at.height {
            0 => Err(Code::NotFound),
            height if height >= ACTIVATION => Ok(&self.active),
            _ => Ok(&self.prepared),
        }
    }

    fn block_height(&self, id: Hash) -> Result<Option<u64>> {
        Ok((0..=HEAD).find(|&height| self.id(height) == id))
    }
}

fn check(context: &Context<'_>, kind: &str, raw: &[u8]) -> Result<Hash> {
    codec(kind)?.verify(context, raw.len() as u64, &mut &*raw)
}

fn transport(kind: u8, raw: &[u8]) -> Hash {
    h(HashContext::TransportObject, &[&[1, 0, kind], raw].concat())
}

fn other(version: BlockVersion) -> BlockVersion {
    match version {
        BlockVersion::Prepared | BlockVersion::Founding => BlockVersion::Active,
        BlockVersion::Active => BlockVersion::Prepared,
    }
}

fn ancestry(chain: &Mixed, version: u16, heights: std::ops::RangeInclusive<u64>) -> Vec<u8> {
    let mut page = Vec::new();
    version.encode(&mut page);
    chain.id(heights.start() - 1).encode(&mut page);
    VarU64(heights.clone().count() as u64).encode(&mut page);
    for height in heights {
        chain.envelope(height).encode(&mut page);
    }
    page
}

/// Set both the SignedTx and the embedded Tx version.
fn with_tx_version(signed: &[u8], version: u16) -> Vec<u8> {
    let mut raw = signed.to_vec();
    raw[..2].copy_from_slice(&version.to_le_bytes());
    raw[2..4].copy_from_slice(&version.to_le_bytes());
    raw
}

fn tx_proof(version: u16, block: Hash, signed: &[u8], path: &ListProof) -> Vec<u8> {
    let mut proof = Vec::new();
    version.encode(&mut proof);
    block.encode(&mut proof);
    proof.extend_from_slice(signed);
    path.encode(&mut proof);
    path.encode(&mut proof);
    proof
}

fn receipt_proof(version: u16, inner: &[u8], receipt: &[u8], path: &ListProof) -> Vec<u8> {
    let mut proof = Vec::new();
    version.encode(&mut proof);
    proof.extend_from_slice(inner);
    proof.extend_from_slice(receipt);
    path.encode(&mut proof);
    proof
}

fn dispute(block: Hash, item: &[u8], path: &ListProof) -> Vec<u8> {
    let mut proof = Vec::new();
    3u16.encode(&mut proof);
    block.encode(&mut proof);
    proof.extend_from_slice(item);
    path.encode(&mut proof);
    proof
}

struct Unread;

impl Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("the owner must refuse the declared length before reading");
    }
}

#[test]
fn old_trace_objects_keep_their_policy_zero_owners() {
    let chain = Mixed::new(TrainingVersion::Prepared);
    let below = chain.context(ACTIVATION - 2);
    assert_eq!(Profile::of_rules(below.parameters), Ok(Profile::Prepared));
    let header = chain.envelope(ACTIVATION - 2).encode_to_vec();
    assert_eq!(header[..2], [6, 0]);
    assert_eq!(
        check(&below, "BlockHeader", &header),
        Ok(h(HashContext::BlockHeader, &header))
    );
    let genesis = record(Stage::Genesis, "Genesis");
    assert_eq!(
        check(&below, "Genesis", genesis),
        Ok(h(HashContext::Genesis, genesis))
    );
    let signed = record(Stage::MainTwo, "SignedTx");
    assert_eq!(check(&below, "SignedTx", signed), Ok(transport(13, signed)));
    assert_eq!(
        check(&below, "SignedTx", &with_tx_version(signed, 2)),
        Err(Code::InvalidArgument)
    );
    let path = ListProof::new(0, 1, Vec::new()).unwrap();
    let legacy = tx_proof(2, below.at.block_id, signed, &path);
    assert_eq!(
        check(&below, "TxProof", &legacy),
        Ok(transport(67, &legacy))
    );
    let active = tx_proof(3, below.at.block_id, &with_tx_version(signed, 2), &path);
    assert_eq!(
        check(&below, "TxProof", &active),
        Err(Code::InvalidArgument)
    );
    let page = ancestry(&chain, 6, 1..=ACTIVATION - 2);
    assert_eq!(check(&below, "Ancestry", &page), Ok(transport(56, &page)));

    // The archived policy-0 dispute keeps the 2648-byte owner bound.
    let dispute = record(Stage::MainTwo, "ItemDispute");
    assert_eq!(
        check(&below, "ItemDispute", dispute),
        Ok(transport(70, dispute))
    );
    let codec = codec("ItemDispute").unwrap();
    assert_eq!(codec.check_length(&below, 2648), Ok(()));
    assert_eq!(codec.check_length(&below, 2649), Err(Code::TooLarge));
    assert_eq!(codec.verify(&below, 2649, &mut Unread), Err(Code::TooLarge));
}

#[test]
fn headers_and_ancestry_follow_each_checked_block_id() {
    let chain = Mixed::new(TrainingVersion::Prepared);
    let head = chain.context(HEAD);
    for height in [ACTIVATION - 1, ACTIVATION, ROWS_HEIGHT, HEAD] {
        let envelope = chain.envelope(height);
        let raw = envelope.encode_to_vec();
        assert_eq!(
            check(&head, "BlockHeader", &raw),
            Ok(h(HashContext::BlockHeader, &raw)),
            "{height}"
        );
        // The same fields in the other version are not the checked block.
        // A 2104-row count does not even frame as v6.
        let swapped = HeaderEnvelope::new(other(envelope.version()), envelope.fields().clone())
            .encode_to_vec();
        let expected = match height {
            ROWS_HEIGHT => Code::InvalidArgument,
            _ => Code::WrongBranch,
        };
        assert_eq!(
            check(&head, "BlockHeader", &swapped),
            Err(expected),
            "{height}"
        );
    }
    // A 2104-row v7 header has no 1544 divisor and reaches the history check.
    let rows = chain.envelope(ROWS_HEIGHT).encode_to_vec();
    assert_eq!(chain.envelope(ROWS_HEIGHT).fields().item_count, ROWS);
    assert!(BlockHeader::decode_exact(&[&[6, 0], &rows[2..]].concat()).is_err());
    for version in [5u8, 8] {
        let mut wrong = rows.clone();
        wrong[0] = version;
        assert_eq!(
            check(&head, "BlockHeader", &wrong),
            Err(Code::InvalidArgument)
        );
    }
    // A pin below the block does not know it.
    assert_eq!(
        check(&chain.context(ACTIVATION), "BlockHeader", &rows),
        Err(Code::WrongBranch)
    );

    // Ancestry 7 ends under active rules. Each header keeps its own version.
    let page = ancestry(&chain, 7, ACTIVATION - 2..=HEAD);
    assert_eq!(check(&head, "Ancestry", &page), Ok(transport(56, &page)));
    let mut six = page.clone();
    six[0] = 6;
    assert_eq!(check(&head, "Ancestry", &six), Err(Code::InvalidArgument));
    let first = chain.context(ACTIVATION);
    let crossing = ancestry(&chain, 7, ACTIVATION - 1..=ACTIVATION);
    assert_eq!(
        check(&first, "Ancestry", &crossing),
        Ok(transport(56, &crossing))
    );
    let last = chain.context(ACTIVATION - 1);
    let prepared = ancestry(&chain, 6, ACTIVATION - 3..=ACTIVATION - 1);
    assert_eq!(
        check(&last, "Ancestry", &prepared),
        Ok(transport(56, &prepared))
    );
    let mut seven = prepared.clone();
    seven[0] = 7;
    assert_eq!(check(&last, "Ancestry", &seven), Err(Code::InvalidArgument));
    // A v6 re-encoding of an active header fails at that header's ID.
    let mut downgraded = Vec::new();
    7u16.encode(&mut downgraded);
    chain.id(ACTIVATION - 1).encode(&mut downgraded);
    VarU64(1).encode(&mut downgraded);
    HeaderEnvelope::new(
        BlockVersion::Prepared,
        chain.envelope(ACTIVATION).fields().clone(),
    )
    .encode(&mut downgraded);
    assert_eq!(
        check(&first, "Ancestry", &downgraded),
        Err(Code::WrongBranch)
    );
    // A page ending above the pin is stale there.
    assert_eq!(check(&last, "Ancestry", &crossing), Err(Code::WrongBranch));

    // Counts are checked before any header bytes: 0, 128 and 129 headers.
    let mut empty = Vec::new();
    7u16.encode(&mut empty);
    chain.id(HEAD).encode(&mut empty);
    let mut none = empty.clone();
    VarU64(0).encode(&mut none);
    assert_eq!(check(&head, "Ancestry", &none), Err(Code::InvalidArgument));
    let mut many = empty.clone();
    VarU64(129).encode(&mut many);
    assert_eq!(check(&head, "Ancestry", &many), Err(Code::TooLarge));
    let mut most = empty;
    VarU64(128).encode(&mut most);
    assert_eq!(check(&head, "Ancestry", &most), Err(Code::InvalidArgument));
    // An option tag other than 0 or 1 frames no header.
    let mut tag = crossing.clone();
    tag[2 + 32 + 1 + nacre_order::HEADER_PREFIX_BYTES] = 2;
    assert_eq!(check(&first, "Ancestry", &tag), Err(Code::InvalidArgument));
}

#[test]
fn tx_2_and_proof_3_follow_the_blocks_own_transaction_rules() {
    let chain = Mixed::new(TrainingVersion::Prepared);
    let prepared = AuthorityPolicy::from_table(&chain.prepared).unwrap();
    let active = AuthorityPolicy::from_table(&chain.active).unwrap();
    assert_eq!(
        (prepared.transaction_version(), active.transaction_version()),
        (1, 2)
    );
    let signed = record(Stage::MainTwo, "SignedTx");
    let signed2 = with_tx_version(signed, 2);
    let core = SignedTx::read(&mut Reader::new(signed), prepared)
        .unwrap()
        .core;
    let core2 = SignedTx::read(&mut Reader::new(&signed2), active)
        .unwrap()
        .core
        .to_vec();
    assert_eq!(&core2[2..], &core[2..]);

    // Tx and SignedTx 2 only where the child rules are active.
    let head = chain.context(HEAD);
    let before = chain.context(ACTIVATION - 2);
    assert_eq!(check(&head, "Tx", &core2), Ok(h(HashContext::Tx, &core2)));
    assert_eq!(
        check(&head, "SignedTx", &signed2),
        Ok(transport(13, &signed2))
    );
    assert_eq!(check(&head, "Tx", core), Err(Code::InvalidArgument));
    assert_eq!(check(&head, "SignedTx", signed), Err(Code::InvalidArgument));
    assert_eq!(check(&before, "Tx", &core2), Err(Code::InvalidArgument));
    assert_eq!(check(&before, "Tx", core), Ok(h(HashContext::Tx, core)));

    // TxProof 3 and ReceiptProof 3 with nested TxProof 3 at an active block.
    let path = ListProof::new(0, 1, Vec::new()).unwrap();
    let proof = tx_proof(3, head.at.block_id, &signed2, &path);
    assert_eq!(check(&head, "TxProof", &proof), Ok(transport(67, &proof)));
    for wrong in [
        tx_proof(2, head.at.block_id, signed, &path),
        tx_proof(3, head.at.block_id, signed, &path),
        tx_proof(2, head.at.block_id, &signed2, &path),
        tx_proof(4, head.at.block_id, &signed2, &path),
    ] {
        assert_eq!(check(&head, "TxProof", &wrong), Err(Code::InvalidArgument));
    }
    let mut receipt = Receipt::decode_exact(record(Stage::MainTwo, "Receipt")).unwrap();
    receipt.tx_id = h(HashContext::Tx, &core2);
    let receipt = receipt.encode_to_vec();
    let full = receipt_proof(3, &proof, &receipt, &path);
    assert_eq!(
        check(&head, "ReceiptProof", &full),
        Ok(transport(55, &full))
    );
    let legacy_inner = tx_proof(2, head.at.block_id, signed, &path);
    for wrong in [
        receipt_proof(3, &legacy_inner, &receipt, &path),
        receipt_proof(2, &proof, &receipt, &path),
        receipt_proof(2, &legacy_inner, &receipt, &path),
    ] {
        assert_eq!(
            check(&head, "ReceiptProof", &wrong),
            Err(Code::InvalidArgument)
        );
    }
    let wide = ListProof::new(0, 2, vec![[3; 32]]).unwrap();
    assert_eq!(
        check(
            &head,
            "ReceiptProof",
            &receipt_proof(3, &proof, &receipt, &wide)
        ),
        Err(Code::InvalidArgument)
    );

    // The last prepared block has active child rules but keeps TxProof 2.
    let last = chain.context(ACTIVATION - 1);
    assert_eq!(Profile::of_rules(last.parameters), Ok(Profile::Active));
    let kept = tx_proof(2, last.at.block_id, signed, &path);
    assert_eq!(check(&last, "TxProof", &kept), Ok(transport(67, &kept)));
    assert_eq!(
        check(
            &last,
            "TxProof",
            &tx_proof(3, last.at.block_id, &signed2, &path)
        ),
        Err(Code::InvalidArgument)
    );
    // The activation block's own transactions use the new column.
    let first = chain.context(ACTIVATION);
    let switched = tx_proof(3, first.at.block_id, &signed2, &path);
    assert_eq!(
        check(&first, "TxProof", &switched),
        Ok(transport(67, &switched))
    );

    // Stale or foreign context: another block at this pin, or a moved pin.
    assert_eq!(
        check(
            &head,
            "TxProof",
            &tx_proof(3, chain.id(HEAD - 1), &signed2, &path)
        ),
        Err(Code::WrongBranch)
    );
    let stale = Context {
        at: At {
            block_id: [9; 32],
            ..head.at
        },
        ..chain.context(HEAD)
    };
    assert_eq!(check(&stale, "TxProof", &proof), Err(Code::WrongBranch));
    assert_eq!(check(&stale, "ReceiptProof", &full), Err(Code::WrongBranch));
    let genesis = chain.context(0);
    assert_eq!(
        check(
            &genesis,
            "TxProof",
            &tx_proof(2, genesis.at.block_id, signed, &path)
        ),
        Err(Code::NotFound)
    );
}

#[test]
fn item_dispute_3_uses_the_bulk_envelope_and_checked_target() {
    let chain = Mixed::new(TrainingVersion::Prepared);
    let rows = chain.context(ROWS_HEIGHT);
    let target = rows.at.block_id;
    let at = |position: u64| ListProof::build(&chain.leaves, position).unwrap();

    // A generated row above the inline threshold is still bulk evidence.
    let ids: Vec<u32> = (0..1000).collect();
    let generated = item(GENERATED, 25, 1 << 32, &[], &ids);
    let proof = dispute(target, &generated, &at(GENERATED));
    assert_eq!(proof.len(), 34 + generated.len() + 19 + 32 * 12);
    assert!(proof.len() > 2648);
    assert_eq!(
        check(&rows, "ItemDispute", &proof),
        Ok(transport(70, &proof))
    );

    // Envelope at limit-1, limit and limit+1, refused before reading.
    let codec = codec("ItemDispute").unwrap();
    for (bytes, expected) in [
        (131_167, Ok(())),
        (131_168, Ok(())),
        (131_169, Err(Code::TooLarge)),
    ] {
        assert_eq!(codec.check_length(&rows, bytes), expected);
    }
    assert_eq!(
        codec.verify(&rows, 131_169, &mut Unread),
        Err(Code::TooLarge)
    );
    // The exact maximum: f=126 histories and 64 siblings at u64::MAX rows.
    let wide = chain.context(WIDE_HEIGHT);
    let widest = ListProof::new(1544, u64::MAX, vec![[1; 32]; 64]).unwrap();
    let max_ids = vec![V - 1; 16_128];
    let largest = dispute(wide.at.block_id, &item(1544, 25, 0, &[], &max_ids), &widest);
    assert_eq!(largest.len(), 131_168);
    assert_eq!(
        check(&wide, "ItemDispute", &largest),
        Ok(transport(70, &largest))
    );

    // Row shapes and value domains, each side of every bound.
    let case = |position: u64, kind: u8, value: u64, checks: &[u64], ids: &[u32]| {
        let row = item(position, kind, value, checks, ids);
        check(&rows, "ItemDispute", &dispute(target, &row, &at(position)))
    };
    let f = 1u64 << 32;
    let loss = 128 * 525 * f;
    let ok = |result: Result<Hash>| assert!(result.is_ok(), "{result:?}");
    let bad = |result: Result<Hash>| assert_eq!(result, Err(Code::InvalidArgument));
    ok(case(STORED, 3, loss - 1, &[], &[]));
    ok(case(STORED, 3, loss, &[], &[]));
    bad(case(STORED, 3, loss + 1, &[], &[]));
    ok(case(STORED, 7, f, &[], &[]));
    bad(case(STORED, 7, f + 1, &[], &[]));
    bad(case(STORED, 7, 0, &[0], &[]));
    ok(case(STORED, 9, f, &[f], &[]));
    bad(case(STORED, 9, f, &[f + 1], &[]));
    bad(case(STORED, 9, f, &[], &[]));
    bad(case(STORED, 9, f, &[0, 0], &[]));
    ok(case(STORED, 15, 0, &[f], &[]));
    bad(case(STORED, 15, 0, &[f - 1], &[]));
    ok(case(STORED, 16, 0, &[f, 0], &[]));
    bad(case(STORED, 16, 0, &[f], &[]));
    bad(case(STORED, 16, 0, &[1, 0], &[]));
    ok(case(STORED, 17, f, &[], &[V - 1; 64]));
    bad(case(STORED, 17, f - 1, &[], &[1]));
    bad(case(STORED, 17, f, &[], &[1; 65]));
    bad(case(STORED, 17, f, &[], &[V]));
    bad(case(STORED, 17, f, &[], &[]));
    bad(case(STORED, 24, f, &[f], &[1]));
    ok(case(1543, 24, 0, &[], &[1]));
    bad(case(1543, 25, 0, &[], &[1]));
    ok(case(1544, 25, 0, &[], &[1]));
    bad(case(1544, 24, 0, &[], &[1]));
    bad(case(1544, 25, 0, &[0], &[1]));
    bad(case(STORED, 26, 0, &[], &[]));
    // Generated histories hold at most 128f IDs for f <= 126.
    ok(case(GENERATED, 25, f, &[], &vec![1; 16_127]));
    ok(case(GENERATED, 25, f, &[], &vec![1; 16_128]));
    bad(case(GENERATED, 25, f, &[], &vec![1; 16_129]));

    // The path uses the target's authenticated count, absolute index and no
    // trailing bytes. Equal-length positions are distinguished.
    let row = item(STORED, 3, 1, &[], &[]);
    let other_count = ListProof::new(STORED, ROWS + 1, at(STORED).siblings().to_vec()).unwrap();
    bad(check(
        &rows,
        "ItemDispute",
        &dispute(target, &row, &other_count),
    ));
    let below = ListProof::build(&chain.leaves, STORED - 1).unwrap();
    bad(check(&rows, "ItemDispute", &dispute(target, &row, &below)));
    let mut trailing = dispute(target, &row, &at(STORED));
    trailing.push(0);
    bad(check(&rows, "ItemDispute", &trailing));

    // Format by target: the older encoding, a compact filing or an unknown
    // version is no ItemDispute 3 for an active target.
    let mut two = dispute(target, &row, &at(STORED));
    two[0] = 2;
    bad(check(&rows, "ItemDispute", &two));
    let mut filing = Vec::new();
    1u16.encode(&mut filing);
    target.encode(&mut filing);
    [0; 32].encode(&mut filing);
    at(STORED).encode(&mut filing);
    bad(check(&rows, "ItemDispute", &filing));
    // A prepared target on a pin with active children keeps ItemDispute 2.
    let last = chain.context(ACTIVATION - 1);
    let three = dispute(last.at.block_id, &row, &at(STORED));
    bad(check(&last, "ItemDispute", &three));
    // Pin the target: a checked ancestor elsewhere, unknown history, or a moved pin.
    let head = chain.context(HEAD);
    let elsewhere = dispute(target, &row, &at(STORED));
    assert_eq!(
        check(&head, "ItemDispute", &elsewhere),
        Err(Code::WrongBranch)
    );
    let unknown = dispute([7; 32], &row, &at(STORED));
    assert_eq!(
        check(&head, "ItemDispute", &unknown),
        Err(Code::MissingData)
    );
    let stale = Context {
        at: At {
            block_id: [8; 32],
            ..rows.at
        },
        ..chain.context(ROWS_HEIGHT)
    };
    assert_eq!(
        check(&stale, "ItemDispute", &dispute([8; 32], &row, &at(STORED))),
        Err(Code::WrongBranch)
    );
}

#[test]
fn compact_filing_dry_run_derives_the_action_from_the_public_proof() {
    let chain = Mixed::new(TrainingVersion::Prepared);
    let rows = chain.context(ROWS_HEIGHT);
    let target = rows.at.block_id;
    for (index, row) in disputed_rows() {
        let path = ListProof::build(&chain.leaves, index).unwrap();
        let proof = dispute(target, &row, &path);
        let draft = compact_filing(&rows, &proof, DRAW, BEFORE, AFTER).unwrap();
        let result = result_id(DRAW, &row);
        let mut expected = Vec::new();
        1u16.encode(&mut expected);
        target.encode(&mut expected);
        result.encode(&mut expected);
        path.encode(&mut expected);
        assert_eq!(draft.action, expected);
        assert_eq!(draft.result, result);
        assert_eq!(draft.action.len(), 85 + 32 * path.siblings().len());
        assert_eq!(draft.proof_bytes, proof.len() as u64);
        assert_eq!(
            draft.proof_bytes,
            (34 + row.len() + 19 + 32 * path.siblings().len()) as u64
        );
        assert_eq!((draft.comparison, draft.position), (1, index));
        assert_eq!((draft.index, draft.count), (index, ROWS));
        let filing = CompactFiling::decode_exact(&draft.action).unwrap();
        assert_eq!((filing.block, filing.result), (target, result));
        assert_eq!(filing.path, path.encode_to_vec());
        // The derived filing is never public evidence at 70.
        assert_eq!(
            check(&rows, "ItemDispute", &draft.action),
            Err(Code::InvalidArgument)
        );
        // A different draw changes the result ID, which the root rejects.
        assert_eq!(
            compact_filing(&rows, &proof, [0xd2; 32], BEFORE, AFTER).map(|d| d.action),
            Err(Code::InvalidArgument)
        );
    }
    // 08:938-946: the first of 2104 rows has 12 siblings and a 469-byte Filing.
    let path = ListProof::build(&chain.leaves, FIRST).unwrap();
    let first = dispute(target, &disputed_rows()[0].1, &path);
    let draft = compact_filing(&rows, &first, DRAW, BEFORE, AFTER).unwrap();
    assert_eq!((path.siblings().len(), draft.action.len()), (12, 469));
    // Another row's bytes at a committed index do not authenticate.
    let swapped = dispute(target, &disputed_rows()[1].1, &path);
    assert_eq!(
        compact_filing(&rows, &swapped, DRAW, BEFORE, AFTER).map(|d| d.action),
        Err(Code::InvalidArgument)
    );
    // A proof for another block is checked at that block's pin.
    let head = chain.context(HEAD);
    assert_eq!(
        compact_filing(&head, &first, DRAW, BEFORE, AFTER).map(|d| d.action),
        Err(Code::WrongBranch)
    );
    // Policy 0 targets have no compact action: unsupported, nothing parsed.
    let old = chain.context(ACTIVATION - 1);
    assert_eq!(
        compact_filing(
            &old,
            record(Stage::MainTwo, "ItemDispute"),
            DRAW,
            BEFORE,
            AFTER
        )
        .map(|d| d.action),
        Err(Code::Unsupported)
    );
}

#[test]
fn commitment_and_reveal_follow_the_frozen_trial_version() {
    let commitment = record(Stage::MainOne, "Commitment");
    let reveal = record(Stage::MainOne, "Reveal");
    let as_version = |raw: &[u8], version: u8| {
        let mut raw = raw.to_vec();
        raw[0] = version;
        raw
    };
    let prepared = Mixed::new(TrainingVersion::Prepared);
    let active = Mixed::new(TrainingVersion::Active);
    for (kind, raw, pin) in [("Commitment", commitment, 1), ("Reveal", reveal, 18)] {
        let tag = match kind {
            "Commitment" => HashContext::Commit,
            _ => HashContext::Reveal,
        };
        let seven = as_version(raw, 7);
        assert_eq!(check(&prepared.context(pin), kind, raw), Ok(h(tag, raw)));
        assert_eq!(
            check(&prepared.context(pin), kind, &seven),
            Err(Code::InvalidArgument),
            "{kind}"
        );
        assert_eq!(
            check(&active.context(pin), kind, &seven),
            Ok(h(tag, &seven))
        );
        assert_eq!(
            check(&active.context(pin), kind, raw),
            Err(Code::InvalidArgument),
            "{kind}"
        );
        for version in [5, 8] {
            assert_eq!(
                check(&active.context(pin), kind, &as_version(raw, version)),
                Err(Code::InvalidArgument),
                "{kind} {version}"
            );
        }
    }
    // A trial start beyond the pin is stale for both versions.
    assert_eq!(
        check(&active.context(0), "Reveal", &as_version(reveal, 7)),
        Err(Code::WrongBranch)
    );
}

#[test]
fn read_limits_precede_any_read_on_both_profiles() {
    let chain = Mixed::new(TrainingVersion::Prepared);
    let old = chain.context(ACTIVATION - 2);
    let head = chain.context(HEAD);
    let object = head.object_limit();
    assert_eq!(object, old.object_limit());
    let tx = object.min(34 + 196_608 + 2 * (19 + 64 * 32));
    for (kind, prepared, active) in [
        ("ItemDispute", 2648, 131_168),
        ("BlockHeader", 3997, 3997),
        (
            "Ancestry",
            object.min(36 + 128 * 3997),
            object.min(36 + 128 * 3997),
        ),
        ("TxProof", tx, tx),
        (
            "ReceiptProof",
            object.min(2 + tx + 79 + 32 * 290 + 19 + 64 * 32),
            object.min(2 + tx + 79 + 32 * 290 + 19 + 64 * 32),
        ),
        ("SignedTx", 196_608, 196_608),
        ("Tx", 196_608, 196_608),
    ] {
        let codec = codec(kind).unwrap();
        for (context, limit) in [(&old, prepared), (&head, active)] {
            assert_eq!(codec.check_length(context, limit), Ok(()), "{kind}");
            assert_eq!(
                codec.check_length(context, limit + 1),
                Err(Code::TooLarge),
                "{kind}"
            );
            assert_eq!(
                codec.verify(context, limit + 1, &mut Unread),
                Err(Code::TooLarge),
                "{kind}"
            );
        }
    }
}

#[test]
fn a_real_pin_answers_history_only_for_its_own_block() {
    use nacre_exam::ObjectKey;
    use nacre_order::node::{BlockInput, Check, Coordinator, Select};
    use nacre_rules::{GenesisBundle, PoolCommitments};

    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tokenizer_dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| repo.join(".local/inputs/tokenizer"));
    assert!(
        tokenizer_dir.is_dir(),
        "set NACRE_TEXT_TOKENIZER_DIR to the pinned tokenizer for the checked node"
    );
    let traces = traces();
    let objects = traces.file(Stage::Genesis);
    let genesis = Genesis::decode_exact(record(Stage::Genesis, "Genesis")).unwrap();
    let table = ParameterTable::decode_exact(record(Stage::Genesis, "ParameterTable")).unwrap();
    let pool = PoolCommitments::from_raw(
        objects.get("Pool", &genesis.pool).unwrap().wire(),
        objects.get("Suites", &genesis.guards).unwrap().wire(),
    )
    .unwrap();
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        nacre_model::Profile::NacreTiny,
        &nacre_replay::live_documents(&repo).unwrap(),
        &table,
        pool,
    )
    .unwrap();
    let tokenizer = nacre_text::Tokenizer::load(&tokenizer_dir).unwrap();
    let source = |key: ObjectKey, max: usize| {
        Ok(objects.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    };
    let archive = crate::local::roots::tests::TestTree::new();
    let mut node = Coordinator::open(
        &archive.0,
        &bundle,
        &table,
        tokenizer.into(),
        source,
        vec![],
        Check::Sample,
    )
    .unwrap();

    let zero = {
        let origin = node.read(Select::Head).unwrap();
        let zero = origin.at();
        assert_eq!(zero.block_id, genesis.hash());
        assert_eq!(origin.header_at(zero).map(|e| e.id()), Err(Code::NotFound));
        assert_eq!(
            origin.transaction_rules(zero).map(|_| ()),
            Err(Code::NotFound)
        );
        zero
    };

    let first = traces.block(Stage::MainOne, 1).unwrap();
    let header = traces
        .get(Stage::MainOne, "BlockHeader", &first.id)
        .unwrap()
        .wire();
    let body_id = BlockHeader::decode_exact(header).unwrap().body_id;
    let body = traces
        .get(Stage::MainOne, "BlockBody", &body_id)
        .unwrap()
        .wire();
    assert_eq!(
        node.stage(BlockInput {
            header: header.to_vec(),
            body: body.to_vec(),
            payloads: Default::default(),
        })
        .unwrap(),
        first.id
    );
    node.follow([]).unwrap();
    let head = node.read(Select::Head).unwrap();
    let at = head.at();
    assert_eq!((at.height, at.block_id), (1, first.id));
    // The stored header's version is the one its checked ID commits to.
    let envelope = head.header_at(at).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Prepared);
    assert_eq!(envelope.encode_to_vec(), header);
    // Block 1's transactions were framed by genesis rules.
    assert_eq!(head.transaction_rules(at).unwrap().hash(), table.hash());
    for stale in [
        zero,
        At {
            block_id: [3; 32],
            ..at
        },
    ] {
        assert_eq!(
            head.header_at(stale).map(|e| e.id()),
            Err(Code::WrongBranch)
        );
        assert_eq!(
            head.transaction_rules(stale).map(|_| ()),
            Err(Code::WrongBranch)
        );
    }
    assert_eq!(head.block_height(first.id), Ok(Some(1)));
    assert_eq!(head.block_height([3; 32]), Ok(None));

    // Owners through the real pin keep the policy-0 formats.
    let context = Context::from_pin(&head, None);
    assert_eq!(
        check(&context, "BlockHeader", header),
        Ok(h(HashContext::BlockHeader, header))
    );
    let signed = record(Stage::MainTwo, "SignedTx");
    let path = ListProof::new(0, 1, Vec::new()).unwrap();
    let proof = tx_proof(2, first.id, signed, &path);
    assert_eq!(
        check(&context, "TxProof", &proof),
        Ok(transport(67, &proof))
    );
    assert_eq!(
        check(
            &context,
            "TxProof",
            &tx_proof(3, first.id, &with_tx_version(signed, 2), &path)
        ),
        Err(Code::InvalidArgument)
    );
    let mut page = Vec::new();
    6u16.encode(&mut page);
    genesis.hash().encode(&mut page);
    VarU64(1).encode(&mut page);
    page.extend_from_slice(header);
    assert_eq!(check(&context, "Ancestry", &page), Ok(transport(56, &page)));
    page[0] = 7;
    assert_eq!(
        check(&context, "Ancestry", &page),
        Err(Code::InvalidArgument)
    );
}
