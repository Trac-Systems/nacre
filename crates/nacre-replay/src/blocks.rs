//! The subset of 06 used by the four tiny files. The order and ledger
//! integration tests replay these same bytes through their production codecs.
mod body;
mod current;
mod items;
mod proofs;

use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::exam::{DRAW_ROWS, DrawReceipt};
use nacre_codec::{
    BoundedBytes, Decode, Encode, HashContext, Hasher, ListProof, MerkleFrontier, Reader, VarU64,
    Versioned, h, merkle_root_iter,
};
use nacre_rules::outcome::{OutcomeDraw, PairedBand, PairedOutcome, Schedule, score_outcomes};
use nacre_rules::trials::{RevealCore, TrainingVersion};
use nacre_rules::{Genesis, State};
use nacre_rules::{
    GenesisBundle, ParameterTable, Proposal, ProposalKind, ProposalStatus, Transition,
    TransitionOutcome, UpgradeState,
};
use serde_json::{Value, json};

use crate::definitions::NodeRules;
use crate::metadata::{as_unsigned, unsigned};
use crate::record::{finish, read_node_item, read_node_receipt, read_training_authority, version};
use crate::{
    Archive, Error, Hash, NodePins, NodeTrace, Record, Result, Stage, Traces, hex, summary_hash,
};

/// One selected block. The summary retains the fixture's detailed test vectors.
#[derive(Debug)]
pub struct Block {
    pub id: Hash,
    pub height: u64,
    pub parent: Hash,
    pub body: Hash,
    pub state: Hash,
    pub model: Hash,
    pub chainwork: u128,
    pub closing_supply: u128,
    pub summary: Value,
}

fn fields(value: &Value, required: &[&str], extra: &[&str]) -> Result<()> {
    if !value.as_object().is_some_and(|map| {
        map.len() == required.len() + extra.len()
            && required
                .iter()
                .chain(extra)
                .all(|key| map.contains_key(*key))
    }) {
        return Err(Error::invalid("missing or unknown block field"));
    }
    Ok(())
}

pub(super) fn digest(value: &Value, name: &str) -> Result<Hash> {
    summary_hash(value.get(name), name)
}

fn number(value: &Value, name: &str) -> Result<u64> {
    value[name]
        .as_u64()
        .ok_or_else(|| Error::invalid(format!("invalid {name}")))
}

pub(super) fn amount(value: &Value, name: &str) -> Result<u128> {
    as_unsigned(&value[name]).ok_or_else(|| Error::invalid(format!("invalid {name}")))
}

fn extend_chainwork(parent: u128, work: u64) -> Result<u128> {
    parent
        .checked_add(u128::from(work))
        .ok_or_else(|| Error::invalid("chainwork overflow"))
}

pub(super) fn array<'a>(value: &'a Value, name: &str) -> Result<&'a [Value]> {
    value[name]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| Error::invalid(format!("invalid {name}")))
}

impl Block {
    pub(super) fn parse(archive: Archive, row: Value) -> Result<Self> {
        let scored = !row["improvement"].is_null();
        let required = [
            "height",
            "block",
            "parent",
            "body",
            "state",
            "model",
            "chainwork",
            "trial",
            "improvement",
            "inputs",
            "settlement",
            "proofs",
            "verification",
            "undo",
            "status",
        ];
        let mut extra = Vec::new();
        if scored {
            extra.extend(["scoring", "model_change", "vector", "negative", "malformed"]);
        }
        if archive == Archive::Current {
            extra.extend(["capacity", "delivery", "recovering", "score_denominator"]);
            current::check_fields(&row)?;
        }
        fields(&row, &required, &extra)?;
        fields(
            &row["inputs"],
            &["registrations", "transactions", "payloads"],
            &[],
        )?;
        fields(
            &row["proofs"],
            &["ancestry", "balances"],
            if scored { &["registration"] } else { &[] },
        )?;
        let money = &row["settlement"];
        fields(
            money,
            &[
                "mint",
                "payout",
                "bond",
                "burned",
                "admission",
                "tx_units",
                "tips",
                "base_before",
                "base_after",
                "ledger",
                "changes",
                "opening_supply",
                "closing_supply",
            ],
            if money.get("gross").is_some() {
                &["gross", "block_pay", "producer_pay"]
            } else {
                &[]
            },
        )?;
        if scored {
            fields(
                &row["improvement"],
                &[
                    "anchor",
                    "draw_block",
                    "delay",
                    "seed",
                    "view",
                    "draw",
                    "ordered",
                    "ignored",
                    "admitted",
                    "demand",
                    "registration_root",
                    "accepted",
                ],
                &[],
            )?;
            fields(
                &row["model_change"],
                &["patch", "missing", "transfer_bytes"],
                &[],
            )?;
            fields(
                &row["malformed"],
                &["body", "list_proof", "ledger_proof", "dispute"],
                &[],
            )?;
            fields(
                &row["scoring"],
                &[
                    "budget",
                    "change",
                    "comparison",
                    "footprint",
                    "generation",
                    "paired_test",
                    "receipts",
                    "total",
                    "work",
                ],
                &[],
            )?;
        }
        Ok(Self {
            id: digest(&row, "block")?,
            height: number(&row, "height")?,
            parent: digest(&row, "parent")?,
            body: digest(&row, "body")?,
            state: digest(&row, "state")?,
            model: digest(&row, "model")?,
            chainwork: amount(&row, "chainwork")?,
            closing_supply: amount(money, "closing_supply")?,
            summary: row,
        })
    }

    /// Decode one deliberately invalid sample supplied with a scored block.
    pub fn malformed(&self, name: &str) -> Result<Vec<u8>> {
        let text = self.summary["malformed"][name]
            .as_str()
            .ok_or_else(|| Error::invalid("missing malformed sample"))?;
        crate::decode_hex(text, crate::record::MAX_WIRE_BYTES)
    }

    pub fn improved(&self) -> bool {
        !self.summary["improvement"].is_null()
    }
}

// Decode sequentially. In particular the authority is counted, and only the
// bytes preceding its option tag form the signed ScoreCore.
pub(super) struct Header<'a> {
    pub(crate) version: u16,
    tx_roots: [Hash; 3],
    tx_count: u32,
    item_count: u64,
    bond: u128,
    net: [u8; 8],
    genesis: Hash,
    height: u64,
    parent: Hash,
    time: u64,
    work: u64,
    producer: Hash,
    rules: Hash,
    parameters: Hash,
    pool: Hash,
    guards: Hash,
    model: Hash,
    state: Hash,
    pub(super) item_root: Hash,
    gain: u64,
    target: u64,
    improvements: u64,
    pub(super) body: Hash,
    package: Option<(u64, Hash)>,
    core: &'a [u8],
    authority: Option<&'a [u8]>,
}

impl<'a> Header<'a> {
    pub(super) fn read(archive: Archive, wire: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(wire);
        let header = Self::read_from(archive, &mut r)?;
        if r.remaining() != 0 {
            return Err(Error::invalid("trailing tiny header bytes"));
        }
        Ok(header)
    }

    pub(super) fn read_from(archive: Archive, r: &mut Reader<'a>) -> Result<Self> {
        let wire = r.remaining_bytes();
        let selected = match archive {
            Archive::First => 2,
            Archive::Current => 6,
        };
        version(r, selected, selected)?;
        Self::read_fields(r, wire, selected, false)
    }

    pub(super) fn read_node(wire: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(wire);
        let header = Self::read_node_from(&mut reader)?;
        finish(&reader, "node header")?;
        Ok(header)
    }

    pub(super) fn read_node_from(r: &mut Reader<'a>) -> Result<Self> {
        let wire = r.remaining_bytes();
        let selected = version(r, 6, 7)?;
        Self::read_fields(r, wire, selected, true)
    }

    fn read_fields(r: &mut Reader<'a>, wire: &'a [u8], version: u16, node: bool) -> Result<Self> {
        let net = <[u8; 8]>::decode(r)?;
        let genesis = Hash::decode(r)?;
        let height = u64::decode(r)?;
        let parent = Hash::decode(r)?;
        let time = u64::decode(r)?;
        let work = u64::decode(r)?;
        let producer = Hash::decode(r)?;
        let rules = Hash::decode(r)?;
        let parameters = Hash::decode(r)?;
        let pool = Hash::decode(r)?;
        let guards = Hash::decode(r)?;
        let model = Hash::decode(r)?;
        let state = Hash::decode(r)?;
        let empty = h(HashContext::MerkleEmpty, &[]);
        let tx_count = u32::decode(r)?;
        let tx_roots = [Hash::decode(r)?, Hash::decode(r)?, Hash::decode(r)?];
        if (!node && tx_count != 0) || (tx_count == 0 && tx_roots != [empty; 3]) {
            return Err(Error::invalid("tiny transaction roots"));
        }
        let count = if version == 2 {
            u64::from(u32::decode(r)?)
        } else {
            u64::decode(r)?
        };
        let item_root = Hash::decode(r)?;
        let gain = u64::decode(r)?;
        let target = u64::decode(r)?;
        let improvements = u64::decode(r)?;
        let body = Hash::decode(r)?;
        let package = if version >= 6 {
            Some((u64::decode(r)?, Hash::decode(r)?))
        } else {
            None
        };
        let bond = u128::decode(r)?;
        if (!node && (bond != 0 || count != if gain > 0 { 1544 } else { 0 }))
            || (count == 0) != (item_root == empty)
            || (node && (count == 0 && bond != 0 || package.is_some_and(|(len, _)| len == 0)))
        {
            return Err(Error::invalid("tiny comparison count, root or bond"));
        }
        let core = &wire[..wire.len() - r.remaining()];
        let signed = if node {
            bond != 0
        } else {
            version == 2 && gain > 0
        };
        if bool::decode(r)? != signed {
            return Err(Error::invalid("score authority presence"));
        }
        let authority = if node && signed {
            let proof = r.take(3406)?;
            if proof[32] != 0 {
                return Err(Error::invalid("mining proof witness tag"));
            }
            Some(proof)
        } else if signed {
            let start = r.remaining_bytes();
            BoundedBytes::<32_768>::decode(r)?;
            Some(&start[..start.len() - r.remaining()])
        } else {
            None
        };
        u128::decode(r)?;
        if wire.len() - r.remaining() > 65_536 {
            return Err(Error::invalid("tiny header byte limit"));
        }
        Ok(Self {
            version,
            tx_count,
            tx_roots,
            item_count: count,
            bond,
            net,
            genesis,
            height,
            parent,
            time,
            work,
            producer,
            rules,
            parameters,
            pool,
            guards,
            model,
            state,
            item_root,
            gain,
            target,
            improvements,
            body,
            package,
            core,
            authority,
        })
    }
}

struct Progress {
    id: Hash,
    state: State,
    model: Hash,
    work: u128,
    ids: Vec<Hash>,
    reset: u64,
    improvements: u64,
    target: u64,
}

impl Traces {
    pub(super) fn verify_histories(&self) -> Result<()> {
        let origin = self.genesis()?;
        let initial_work = u64::try_from(self.trace_parameter(6, "InitialWork")?)
            .map_err(|_| Error::invalid("tiny work width"))?;
        self.genesis_proof()?;
        for path in [&[Stage::MainOne, Stage::MainTwo][..], &[Stage::Retry]] {
            let mut p = Progress {
                id: origin.hash(),
                state: self.initial_state()?,
                model: origin.zero_model,
                work: 0,
                ids: vec![origin.hash()],
                reset: 0,
                improvements: 0,
                target: 17180,
            };
            for &stage in path {
                let file = self.file(stage);
                let first = self.height(stage.parent().expect("non-genesis file")) + 1;
                for (height, row) in (first..).zip(file.blocks()) {
                    if row.height != height
                        || row.parent != p.id
                        || row.improved() != (height == self.height(stage))
                    {
                        return Err(Error::invalid(format!(
                            "{}: incorrect link at height {height}",
                            stage.filename()
                        )));
                    }
                    self.verify_block(stage, row, &origin, &mut p, initial_work)
                        .map_err(|e| {
                            Error::invalid(format!("{} height {height}: {e}", stage.filename()))
                        })?;
                }
                if p.id != file.tip()
                    || summary_hash(file.summary("genesis"), "genesis")? != origin.hash()
                    || file.summary("chainwork").and_then(as_unsigned) != Some(p.work)
                    || file.summary("improvements") != Some(&json!(p.improvements))
                    || file.summary("last_target") != Some(&json!(p.target))
                    || file.summary("supply").and_then(as_unsigned) != Some(p.state.supply)
                {
                    return Err(Error::invalid("wrong stage totals or tip"));
                }
            }
        }
        let main = Stage::MainTwo;
        let retry = Stage::Retry;
        let split = self.height(Stage::MainOne);
        for height in 1..=split {
            if (self.block(main, height)?.id == self.block(retry, height)?.id) != (height < split) {
                return Err(Error::invalid("incorrect branch divergence"));
            }
        }
        let fork = self.file(retry).summary("fork").expect("required field");
        let (before, after) = match self.archive() {
            Archive::First => ("at_five", "after_six"),
            Archive::Current => ("before_pin", "after_pin"),
        };
        fields(
            fork,
            &[
                "first_difference",
                "main",
                "retry",
                "tie_winner",
                "conflicting_pin",
                before,
                after,
                "stale",
                "retarget",
            ],
            &[],
        )?;
        let retarget = array(fork, "retarget")?;
        if retarget.len() != 2
            || fork[before] != "rollback"
            || fork[after] != "finality-conflict"
            || fork["stale"]
                != json!({"block":hex(&self.block(main,split + 1)?.id),
                "reason":"wrong-branch","selected_parent":hex(&self.block(retry,split)?.id)})
        {
            return Err(Error::invalid("invalid fork cases"));
        }
        // A definition binding WorkMemory recomputes each branch from
        // genesis at its constant spacing. Archived summaries keep the
        // periodic rule of their own definition.
        let per_block = self.trace_parameter(6, "WorkMemory").is_ok();
        for branch in retarget {
            fields(
                branch,
                &["block", "height", "step_ms", "work", "chainwork"],
                &[],
            )?;
            digest(branch, "block")?;
            for key in ["height", "step_ms", "work"] {
                number(branch, key)?;
            }
            let total = amount(branch, "chainwork")?;
            if per_block {
                let (work, chainwork) = self.spaced_branch(
                    origin.time_ms,
                    initial_work,
                    number(branch, "height")?,
                    number(branch, "step_ms")?,
                )?;
                if number(branch, "work")? != work || total != chainwork {
                    return Err(Error::invalid("incorrect fork branch work"));
                }
            }
        }
        let winner = self.file(main).tip().min(self.file(retry).tip());
        let loser = if winner == self.file(main).tip() {
            retry
        } else {
            main
        };
        if number(fork, "first_difference")? != split
            || digest(fork, "main")? != self.block(main, split)?.id
            || digest(fork, "retry")? != self.block(retry, split)?.id
            || digest(fork, "tie_winner")? != winner
            || digest(fork, "conflicting_pin")? != self.block(loser, split)?.id
        {
            return Err(Error::invalid("incorrect fork summary"));
        }
        self.verify_funded_examples()
    }

    /// Work of the block at `height` and chainwork through it on a branch
    /// with t[i] = genesis + i·step under the per-block rule.
    fn spaced_branch(
        &self,
        genesis: u64,
        initial: u64,
        height: u64,
        step: u64,
    ) -> Result<(u64, u128)> {
        let param = |name: &str| -> Result<u64> {
            u64::try_from(self.trace_parameter(6, name)?)
                .map_err(|_| Error::invalid("trace work parameter width"))
        };
        let time = |i: u64| {
            i.checked_mul(step)
                .and_then(|offset| offset.checked_add(genesis))
                .ok_or_else(|| Error::invalid("time overflow"))
        };
        let mut times = vec![genesis];
        let (mut work, mut chainwork) = (initial, 0);
        for h in 1..=height {
            if h > 1 {
                work = per_block_work(&param, h - 1, &times, work)?;
            }
            chainwork = extend_chainwork(chainwork, work)?;
            times.push(time(h)?);
        }
        Ok((work, chainwork))
    }

    // Isolated examples. Their balances never enter a selected history.
    fn verify_funded_examples(&self) -> Result<()> {
        let stage = Stage::MainTwo;
        let funded = self
            .file(stage)
            .summary("funded_exam")
            .expect("required field");
        fields(
            funded,
            &[
                "account",
                "agreement",
                "alternative_mismatch",
                "deposit",
                "family",
                "problem",
                "seal",
                "starting_balance",
                "trial",
                "unlock",
                "view",
                "zero_seed_draw",
            ],
            &[],
        )?;
        for (key, kind) in [("view", "View"), ("zero_seed_draw", "Draw")] {
            self.get(stage, kind, &digest(funded, key)?)?;
        }
        // The funded post supplies a derived problem ID, outside the genesis catalog.
        for key in ["account", "family", "problem"] {
            digest(funded, key)?;
        }
        for key in ["starting_balance", "deposit", "unlock"] {
            number(funded, key)?;
        }
        if funded["trial"] != json!({"a":501,"b":518,"c":502,"f":508,"j":0,"s":505}) {
            return Err(Error::invalid("incorrect funded trial"));
        }
        for case in ["seal", "agreement", "alternative_mismatch"] {
            let tx = &funded[case];
            fields(
                tx,
                &[
                    "balance", "burned", "escrow", "height", "receipt", "roots", "signed", "tx",
                    "units", "witness",
                ],
                &[],
            )?;
            for key in ["balance", "burned", "escrow", "height", "units"] {
                number(tx, key)?;
            }
            self.get(stage, "SignedTx", &digest(tx, "signed")?)?;
            let roots = array(tx, "roots")?;
            if roots.len() != 3 {
                return Err(Error::invalid("incorrect funded root count"));
            }
            for ((key, kind), root) in [
                ("tx", "Tx"),
                ("witness", "WitnessBundle"),
                ("receipt", "Receipt"),
            ]
            .into_iter()
            .zip(roots)
            {
                let record = self.get(stage, kind, &digest(tx, key)?)?;
                let id = record.id();
                let leaf = if kind == "Receipt" {
                    record.wire()
                } else {
                    &id
                };
                if nacre_codec::merkle_root(&[leaf]) != summary_hash(Some(root), "funded root")? {
                    return Err(Error::invalid("incorrect funded root"));
                }
            }
        }
        Ok(())
    }

    fn verify_block(
        &self,
        stage: Stage,
        row: &Block,
        origin: &Genesis,
        p: &mut Progress,
        initial_work: u64,
    ) -> Result<()> {
        let file = self.file(stage);
        let record = file
            .get("BlockHeader", &row.id)
            .ok_or_else(|| Error::invalid("missing local block header"))?;
        let header = Header::read(self.archive(), record.wire())?;
        let body = self.get(stage, "BlockBody", &row.body)?;
        let state = State::decode_exact(self.get(stage, "State", &row.state)?.wire())?;
        let height = row.height;
        // Exact target spacing gives s = T and an exact factor of one, so W
        // stays fixed under the per-block rule as under the archived one.
        if header.net != *b"NT1\0\0\0\0\0"
            || header.genesis != origin.hash()
            || header.height != height
            || header.parent != p.id
            || header.body != row.body
            || header.model != row.model
            || header.rules != origin.rules
            || header.parameters != origin.parameters
            || header.pool != origin.pool
            || header.guards != origin.guards
            || header.state != row.state
            || header.time
                != origin
                    .time_ms
                    .checked_add(
                        height
                            .checked_mul(600000)
                            .ok_or_else(|| Error::invalid("time overflow"))?,
                    )
                    .ok_or_else(|| Error::invalid("time overflow"))?
            || header.work != initial_work
            || row.chainwork != extend_chainwork(p.work, header.work)?
        {
            return Err(Error::invalid("header, work or domain mismatch"));
        }
        let key_height = usize::try_from(nacre_rules::work_key_height(height)?)
            .map_err(|_| Error::invalid("work key height"))?;
        let key = p.ids.get(key_height).ok_or(nacre_rules::WORK_UNAVAILABLE)?;
        nacre_rules::verify_work_bytes(key, record.wire(), header.work)?;
        if self.archive() == Archive::Current {
            return self.verify_current_block(stage, row, &header, record, body, state, p);
        }
        let data = &row.summary;
        let j = (height - p.reset - 1) / 18;
        let a = p.reset + 1 + j * 18;
        let trial = json!({"a":a, "b":a+17, "c":a+1, "s":a+4, "f":a+7, "j":j});
        let undo = json!({"chainwork":unsigned(p.work), "improvements":p.improvements,"last_target":p.target,
            "model":hex(&p.model),"parent_state":hex(&p.state.hash()),"reset":p.reset,
            "supply":unsigned(p.state.supply),"epoch_supply":unsigned(p.state.epoch_supply),
            "tail":u8::from(p.state.tail),"base_rate":unsigned(p.state.base_rate)});
        if data["trial"] != trial || data["undo"] != undo {
            return Err(Error::invalid("trial or undo mismatch"));
        }
        let status = if row.improved() {
            "accepted"
        } else if height == a + 17 {
            "expired-unopened"
        } else {
            "ordinary"
        };
        if data["status"] != status
            || header.improvements != p.improvements + u64::from(row.improved())
            || row.improved() != (header.gain > 0)
            || row.improved() != (p.model != row.model)
        {
            return Err(Error::invalid("incorrect improvement or ordinary model"));
        }
        if row.improved() {
            let core = summary_hash(record.inputs().get("core"), "score core")?;
            let auth = summary_hash(record.inputs().get("score_auth"), "score authority")?;
            if header.core != self.get(stage, "ScoreCore", &core)?.wire()
                || header.authority != Some(self.get(stage, "Authority", &auth)?.wire())
            {
                return Err(Error::invalid("score signature framing"));
            }
        }
        let charged = self.verify_body(stage, row, &header, body, p.model)?;
        let (mode, checked, work) = if row.improved() {
            p.improvements += 1;
            p.reset = height;
            p.target = (p.target >> j).max(4295);
            if header.gain < p.target || number(&data["improvement"], "demand")? != p.target {
                return Err(Error::invalid("incorrect improvement demand"));
            }
            ("unbonded-all", 1544, number(&data["scoring"], "total")?)
        } else {
            ("empty", 0, 0)
        };
        if header.target != p.target
            || data["verification"]
                != json!({"bytes":charged+record.wire().len(),"checked":checked,"mode":mode,"work":work})
        {
            return Err(Error::invalid("progress or verification mismatch"));
        }
        let ancestry = self.get(stage, "Ancestry", &digest(&data["proofs"], "ancestry")?)?;
        let mut r = Reader::new(ancestry.wire());
        if Versioned::<Hash, 2>::decode(&mut r)?.0 != p.id
            || VarU64::decode(&mut r)?.0 != 1
            || r.remaining_bytes() != record.wire()
        {
            return Err(Error::invalid("incorrect ancestry"));
        }
        self.verify_money(stage, row, &header, &state, &p.state)?;
        p.id = row.id;
        p.state = state;
        p.model = row.model;
        p.work = row.chainwork;
        p.ids.push(row.id);
        Ok(())
    }
}

const PART_BYTES: usize = 1_048_576;
const STORED_ROWS: u64 = DRAW_ROWS as u64;

struct NodeTx<'a> {
    signed: &'a [u8],
    tx: Hash,
    witness: Hash,
    receipt: &'a [u8],
    burns: u128,
}

struct NodePanel {
    draw: Hash,
    before: Hash,
    after: Hash,
    rows: u64,
    claim: PanelClaim,
}

enum PanelClaim {
    Regular {
        quality: i64,
        gain: u64,
        signals: u32,
    },
    Migration {
        installed: bool,
    },
}

impl NodePanel {
    fn migration(&self) -> bool {
        matches!(self.claim, PanelClaim::Migration { .. })
    }

    fn verify_score(&self, score: PairedOutcome, floor: u128) -> Result<()> {
        let margin = 8 * score.standard_error;
        let delta = score.gain();
        let valid = match self.claim {
            PanelClaim::Regular { quality, gain, .. } => {
                score.guards_pass
                    && delta == i128::from(quality)
                    && u128::from(gain) >= floor + margin
            }
            PanelClaim::Migration { installed } => {
                let passed =
                    score.guards_pass && u128::try_from(delta).is_ok_and(|delta| delta >= margin);
                passed == installed
            }
        };
        if !valid {
            return Err(Error::invalid("test comparison statistics or acceptance"));
        }
        Ok(())
    }
}

struct CheckedNode<'a> {
    header: Option<Header<'a>>,
    wire: &'a [u8],
    state: State,
    upgrade: UpgradeState,
    model: Hash,
    chainwork: u128,
    reset: u64,
    last_transition: u64,
    transactions: Vec<NodeTx<'a>>,
    panels: Vec<NodePanel>,
}

impl NodeTrace {
    pub(super) fn verify_node(&self, pins: &NodePins<'_>) -> Result<()> {
        let origin = self.node_genesis(pins)?;
        self.node_genesis_aux(&origin)?;
        if !self.files[0].blocks.is_empty() {
            return Err(Error::invalid("test genesis contains positive-height rows"));
        }
        let mut checked = BTreeMap::new();
        checked.insert(
            pins.genesis,
            CheckedNode {
                header: None,
                wire: &[],
                state: origin.state.clone(),
                upgrade: origin.upgrade.clone(),
                model: origin.genesis.zero_model,
                chainwork: 0,
                reset: 0,
                last_transition: 0,
                transactions: Vec::new(),
                panels: Vec::new(),
            },
        );
        let mut headers = BTreeMap::new();
        for (file, pin) in pins.files.iter().enumerate() {
            let mut parent = pin.parent.unwrap_or(pins.genesis);
            let mut height = checked[&parent]
                .header
                .as_ref()
                .map_or(0, |header| header.height);
            for row in &self.files[file].blocks {
                height = height
                    .checked_add(1)
                    .ok_or_else(|| Error::invalid("test height overflow"))?;
                let id = digest(row, "block")?;
                let description = format!("{} height {height}", pin.name);
                let node = self
                    .verify_node_block(NodeBlockContext {
                        file,
                        id,
                        parent,
                        height,
                        row,
                        origin: &origin,
                        checked: &checked,
                        pins,
                    })
                    .map_err(|error| Error::invalid(format!("{description}: {error}")))?;
                if let Some(previous) = checked.get(&id) {
                    if previous.wire != node.wire {
                        return Err(Error::invalid("inconsistent repeated checked header"));
                    }
                } else {
                    checked.insert(id, node);
                }
                headers.insert((file, id), ());
                parent = id;
            }
            if parent != pin.tip
                || height != pin.height
                || checked[&parent].state.hash() != pin.state
            {
                return Err(Error::invalid(format!(
                    "{}: closing state, height or branch tip",
                    pin.name
                )));
            }
        }
        for (file, pin) in pins.files.iter().enumerate() {
            for record in self.files[file].records.values() {
                if record.kind() == "BlockHeader" {
                    // A header may recur as a dependency in a later file, but
                    // the reader must have checked an occurrence on that path.
                    let from_path = std::iter::successors(Some(file), |&i| self.files[i].parent)
                        .any(|i| headers.contains_key(&(i, record.id())));
                    if !from_path {
                        return Err(Error::invalid(format!(
                            "{}: header occurrence outside checked path",
                            pin.name
                        )));
                    }
                }
                self.verify_node_evidence(file, record, &checked, pins)
                    .map_err(|error| {
                        Error::invalid(format!(
                            "{} {} {}: {error}",
                            pin.name,
                            record.kind(),
                            hex(&record.id())
                        ))
                    })?;
            }
        }
        Ok(())
    }

    fn verify_node_block<'a>(
        &'a self,
        context: NodeBlockContext<'_, 'a>,
    ) -> Result<CheckedNode<'a>> {
        let NodeBlockContext {
            file,
            id,
            parent,
            height,
            row,
            origin,
            checked,
            pins,
        } = context;
        let prior = &checked[&parent];
        let wire = self.files[file]
            .records
            .get(&("BlockHeader".to_owned(), id))
            .ok_or_else(|| Error::invalid("missing file-local test header"))?
            .wire();
        let header = Header::read_node(wire)?;
        if header.parent != parent
            || header.height != height
            || header.genesis != origin.genesis.hash()
            || header.net[..4] != origin.genesis.network.id().to_le_bytes()
            || number(row, "height")? != height
            || digest(row, "parent")? != parent
            || digest(row, "body")? != header.body
            || digest(row, "state")? != header.state
            || digest(row, "model")? != header.model
        {
            return Err(Error::invalid("test block links or domain"));
        }
        let parent_active = prior.header.as_ref().is_some_and(|h| h.version == 7);
        let prior_rules = self.node_rules(file, prior.upgrade.active, parent_active, pins)?;
        let body = self.node_record(file, "BlockBody", header.body)?.wire();
        let mut reader = Reader::new(body);
        version(&mut reader, header.version, header.version)?;
        let inputs = &row["inputs"];
        let registrations = array(inputs, "registrations")?;
        if VarU64::decode(&mut reader)?.0 != registrations.len() as u64 {
            return Err(Error::invalid("test registration count"));
        }
        let mut last = None;
        for value in registrations {
            let id = summary_hash(Some(value), "registration")?;
            let record = self.node_record(file, "Commitment", id)?;
            if last.is_some_and(|raw| raw >= record.wire()) {
                return Err(Error::invalid("test registration order"));
            }
            last = Some(record.wire());
            embed_node(&mut reader, record.wire(), header.version, "registration")?;
        }
        let transactions = self.node_transactions(file, &header, inputs, &mut reader)?;
        let transition_id = Option::<Hash>::decode(&mut reader)?;
        let scheduled: Vec<_> = prior
            .upgrade
            .proposals()
            .iter()
            .filter(|p| p.status == ProposalStatus::LockedIn && p.activation == Some(height))
            .collect();
        let selection = match (transition_id, scheduled.as_slice()) {
            (None, []) => None,
            (Some(id), [scheduled]) if registrations.is_empty() => {
                let transition =
                    Transition::decode_exact(self.node_record(file, "Transition", id)?.wire())?;
                let proposal = Proposal::decode_exact(
                    self.node_record(file, "Proposal", scheduled.id)?.wire(),
                )?;
                if transition.proposal != scheduled.id
                    || proposal.base != prior.upgrade.active
                    || proposal.artifact != transition.artifact
                {
                    return Err(Error::invalid("test scheduled proposal or artifact"));
                }
                check_node_lock(checked, parent, height, scheduled, &proposal)?;
                let candidate = self.node_successor(file, &proposal, &prior_rules, pins)?;
                let installed = if transition.outcome == TransitionOutcome::Active {
                    proposal.successor
                } else {
                    proposal.base
                };
                if header.rules != installed || transition.rules != installed {
                    return Err(Error::invalid("test transition effective rules"));
                }
                Some((transition, proposal, candidate))
            }
            _ => return Err(Error::invalid("test transition schedule")),
        };
        let installed = match &selection {
            Some((transition, _, candidate)) if transition.outcome == TransitionOutcome::Active => {
                candidate
            }
            _ => &prior_rules,
        };
        let active = installed.pool.policy() == 1;
        if header.version != if active { 7 } else { 6 }
            || header.rules != installed.rules.hash()
            || header.parameters != installed.rules.parameters
            || header.pool != installed.rules.pool
            || header.guards != installed.rules.guards
            || u128::from(header.tx_count)
                > installed
                    .table
                    .value(6, "BlockTx")
                    .expect("validated table")
        {
            return Err(Error::invalid("test header historical profile or counts"));
        }
        let state = State::decode_exact(self.node_record(file, "State", header.state)?.wire())?;
        let upgrade = UpgradeState::decode_exact(
            self.node_record(file, "UpgradeState", state.upgrade)?
                .wire(),
        )?;
        if upgrade.active != header.rules
            || selection.as_ref().is_some_and(|(transition, _, _)| {
                upgrade
                    .proposals()
                    .iter()
                    .any(|proposal| proposal.id == transition.proposal)
            })
        {
            return Err(Error::invalid("test closing upgrade state"));
        }
        let expected_fork = match &selection {
            Some((transition, _, _)) if transition.outcome == TransitionOutcome::Rejected => {
                node_split(
                    checked,
                    parent,
                    height,
                    transition.proposal,
                    origin.genesis.network.id(),
                )?
            }
            _ => prior.header.as_ref().map_or(0, node_fork),
        };
        if node_fork(&header) != expected_fork {
            return Err(Error::invalid("test transition network fork"));
        }
        let parent_header = prior.header.as_ref();
        let target = parent_header.map_or(origin.initial_target, |p| p.target);
        let improvements = parent_header.map_or(0, |p| p.improvements);
        let has_improvement = bool::decode(&mut reader)?;
        if has_improvement && selection.is_some() {
            return Err(Error::invalid("test transition carries regular edits"));
        }
        let panel_context = NodePanelContext {
            file,
            header: &header,
            parent,
            checked,
            pins,
        };
        let (draw, panels, payloads) = if has_improvement {
            self.node_improvement(&panel_context, row, &mut reader, &installed.table)?
        } else if let Some((transition, proposal, _)) = &selection {
            self.node_transition_panel(&panel_context, row, transition, proposal)?
        } else {
            (None, Vec::new(), Vec::new())
        };
        if !has_improvement
            && (header.gain != 0 || header.target != target || header.improvements != improvements)
        {
            return Err(Error::invalid("test non-landing improvement counters"));
        }
        if has_improvement
            && (header.gain < header.target
                || header.target != node_demand(checked, parent, origin, &installed.table)?
                || improvements.checked_add(1) != Some(header.improvements))
        {
            return Err(Error::invalid("test landing improvement counters"));
        }
        let model = nacre_store::Manifest::decode(
            self.node_record(file, "Manifest", header.model)?.wire(),
        )?;
        let minimum = if has_improvement {
            panels
                .iter()
                .try_fold(prior.state.minimum, |minimum, panel| {
                    let manifest = self.node_record(file, "Manifest", panel.after)?;
                    Ok::<_, Error>(
                        minimum.min(
                            nacre_store::Manifest::decode(manifest.wire())?
                                .stats()
                                .parameters,
                        ),
                    )
                })?
        } else if let Some((transition, _, _)) = &selection {
            let minimum = if transition.artifact.is_some()
                && transition.outcome == TransitionOutcome::Active
            {
                prior.state.minimum.min(model.stats().parameters)
            } else {
                if header.model != prior.model {
                    return Err(Error::invalid("test non-migrating transition model"));
                }
                prior.state.minimum
            };
            if transition.model != header.model || transition.minimum != minimum {
                return Err(Error::invalid("test transition effects"));
            }
            minimum
        } else {
            if header.model != prior.model {
                return Err(Error::invalid("test ordinary block model"));
            }
            prior.state.minimum
        };
        if model.config().profile != nacre_model::Profile::NacreTiny || state.minimum != minimum {
            return Err(Error::invalid("test closing model profile or minimum"));
        }
        if array(inputs, "payloads")?.len() != payloads.len() {
            return Err(Error::invalid("test payload occurrence count"));
        }
        check_node_package(&header, body, &payloads)?;
        self.node_columns(file, &header, draw.as_ref(), &panels, &mut reader)?;
        let chainwork = check_node_work(&header, wire, parent, checked, origin, &prior_rules)?;
        if amount(row, "chainwork")? != chainwork {
            return Err(Error::invalid("test accumulated chainwork"));
        }
        check_node_money(
            row,
            &header,
            &state,
            &prior.state,
            &transactions,
            has_improvement,
        )?;
        Ok(CheckedNode {
            header: Some(header),
            wire,
            state,
            upgrade,
            model: model.model_hash(),
            chainwork,
            reset: if has_improvement || selection.is_some() {
                height
            } else {
                prior.reset
            },
            last_transition: if selection.is_some() {
                height
            } else {
                prior.last_transition
            },
            transactions,
            panels,
        })
    }

    fn node_transactions<'a>(
        &'a self,
        file: usize,
        header: &Header<'_>,
        inputs: &Value,
        reader: &mut Reader<'_>,
    ) -> Result<Vec<NodeTx<'a>>> {
        let count = VarU64::decode(reader)?.0;
        let signed = array(inputs, "transactions")?;
        let receipts = array(inputs, "receipts")?;
        if count != u64::from(header.tx_count)
            || count != signed.len() as u64
            || signed.len() != receipts.len()
        {
            return Err(Error::invalid("test transaction occurrence count"));
        }
        let mut transactions = Vec::new();
        let mut unique = BTreeSet::new();
        let selected = header.version - 5;
        for (signed, receipt) in signed.iter().zip(receipts) {
            let signed =
                self.node_record(file, "SignedTx", summary_hash(Some(signed), "SignedTx")?)?;
            let tx =
                self.node_record(file, "Tx", summary_hash(signed.inputs().get("tx"), "Tx")?)?;
            let witness = self.node_record(
                file,
                "WitnessBundle",
                summary_hash(signed.inputs().get("witness"), "WitnessBundle")?,
            )?;
            let receipt =
                self.node_record(file, "Receipt", summary_hash(Some(receipt), "Receipt")?)?;
            embed_node(reader, signed.wire(), selected, "SignedTx")?;
            let mut signed_reader = Reader::new(&signed.wire()[2..]);
            let (id, burns) = read_node_receipt(&mut Reader::new(receipt.wire()))?;
            if !tx.wire().starts_with(&selected.to_le_bytes())
                || tx.wire().get(2..10) != Some(&header.net)
                || signed_reader.take(tx.wire().len())? != tx.wire()
                || signed_reader.remaining_bytes() != &witness.wire()[2..]
                || id != tx.id()
                || !unique.insert(id)
            {
                return Err(Error::invalid(
                    "test transaction, witness or receipt binding",
                ));
            }
            transactions.push(NodeTx {
                signed: signed.wire(),
                tx: id,
                witness: witness.id(),
                receipt: receipt.wire(),
                burns,
            });
        }
        let roots = [
            merkle_root_iter(transactions.iter().map(|tx| tx.tx)),
            merkle_root_iter(transactions.iter().map(|tx| tx.witness)),
            merkle_root_iter(transactions.iter().map(|tx| tx.receipt)),
        ];
        if roots != header.tx_roots {
            return Err(Error::invalid("test transaction, witness or receipt root"));
        }
        Ok(transactions)
    }
}

struct NodeBlockContext<'a, 'wire> {
    file: usize,
    id: Hash,
    parent: Hash,
    height: u64,
    row: &'a Value,
    origin: &'a GenesisBundle,
    checked: &'a BTreeMap<Hash, CheckedNode<'wire>>,
    pins: &'a NodePins<'a>,
}

struct NodePanelContext<'a, 'wire> {
    file: usize,
    header: &'a Header<'wire>,
    parent: Hash,
    checked: &'a BTreeMap<Hash, CheckedNode<'wire>>,
    pins: &'a NodePins<'a>,
}

/// The 04 growth charge K of S′ over S for `[GrowthCells,
/// GrowthCellsPerTick]`, in exact u128 with `m = max(S, GrowthCells)`:
/// `ceil(ceil(added × GrowthCells / m) × icbrt(2^90 × GrowthCells / m) /
/// (2^30 × GrowthCellsPerTick))`.
fn growth_charge(size: u128, after: u128, [cells, per_tick]: [u128; 2]) -> Option<u128> {
    let added = after - size.min(after);
    let scale = size.max(cells);
    let target = cells.checked_shl(90)? / scale;
    // Floor cube root by bisection; the root of a u128 is below 2^43.
    let (mut low, mut high) = (0u128, 1u128 << 43);
    while high - low > 1 {
        let mid = (low + high) / 2;
        if mid.checked_pow(3).is_some_and(|cube| cube <= target) {
            low = mid;
        } else {
            high = mid;
        }
    }
    let relative = added.checked_mul(cells)?.div_ceil(scale);
    Some(
        relative
            .checked_mul(low)?
            .div_ceil(per_tick.checked_shl(30)?),
    )
}

fn embed_node(reader: &mut Reader<'_>, wire: &[u8], selected: u16, name: &str) -> Result<()> {
    if !wire.starts_with(&selected.to_le_bytes()) || reader.take(wire.len())? != wire {
        return Err(Error::invalid(format!(
            "test embedded {name} bytes or version"
        )));
    }
    Ok(())
}

fn node_fork(header: &Header<'_>) -> u32 {
    u32::from_le_bytes(header.net[4..].try_into().expect("four-byte fork"))
}

fn node_split(
    checked: &BTreeMap<Hash, CheckedNode<'_>>,
    parent: Hash,
    height: u64,
    proposal: Hash,
    network: u32,
) -> Result<u32> {
    let old = checked[&parent].header.as_ref().map_or(0, node_fork);
    let used: BTreeSet<_> = node_ancestry(checked, parent)
        .map(|(_, node)| node.header.as_ref().map_or(0, node_fork))
        .collect();
    let mut input = 1u16.encode_to_vec();
    network.encode(&mut input);
    old.encode(&mut input);
    height.encode(&mut input);
    proposal.encode(&mut input);
    for counter in 0..=u32::MAX {
        let mut hash = Hasher::new(HashContext::ForkId);
        hash.update(&input);
        hash.update(&counter.to_le_bytes());
        let fork = u32::from_le_bytes(hash.finalize()[..4].try_into().expect("four-byte fork"));
        if !used.contains(&fork) {
            return Ok(fork);
        }
    }
    Err(Error::invalid("test fork counter exhausted"))
}

fn node_ancestry<'a, 'wire>(
    checked: &'a BTreeMap<Hash, CheckedNode<'wire>>,
    tip: Hash,
) -> impl Iterator<Item = (Hash, &'a CheckedNode<'wire>)> {
    std::iter::successors(Some(tip), |id| {
        checked[id].header.as_ref().map(|header| header.parent)
    })
    .map(|id| (id, &checked[&id]))
}

fn node_ancestor<'a, 'wire>(
    checked: &'a BTreeMap<Hash, CheckedNode<'wire>>,
    tip: Hash,
    height: u64,
) -> Result<(Hash, &'a CheckedNode<'wire>)> {
    node_ancestry(checked, tip)
        .find(|(_, node)| node.header.as_ref().map_or(0, |h| h.height) == height)
        .ok_or_else(|| Error::invalid("missing test ancestor"))
}

fn node_parameter(table: &ParameterTable, name: &str) -> Result<u64> {
    u64::try_from(
        table
            .value(6, name)
            .ok_or_else(|| Error::invalid("missing test parameter"))?,
    )
    .map_err(|_| Error::invalid("test parameter width"))
}

/// 06 per-block work for the child of parent height `p` (at least 1) from
/// t[p−3..=p] in height order, fewer only at genesis, before narrowing.
fn per_block_work(
    param: &dyn Fn(&str) -> Result<u64>,
    p: u64,
    times: &[u64],
    parent: u64,
) -> Result<u64> {
    let invalid = || Error::invalid("test work arithmetic");
    let lower = param("WorkMin")?;
    let upper = param("WorkMax")?;
    if !(lower..=upper).contains(&parent) || times.len() < (p.min(3) + 1) as usize {
        return Err(Error::invalid("test parent work or history"));
    }
    let period = i128::from(param("BlockMillis")?);
    let drift = i128::from(param("BlockDrift")?);
    let t = |i: u64| i128::from(times[times.len() - 1 - (p - i) as usize]);
    let filtered = |i: u64| -> Option<i128> {
        if i == 0 {
            return Some(t(0));
        }
        let b = t(i - 1).checked_add(period)?;
        let c = if i == 1 {
            b
        } else {
            t(i - 2).checked_add(2 * period)?
        };
        let mut three = [t(i), b, c];
        three.sort_unstable();
        Some(t(i).clamp(three[1] - period / 2, three[1] + period / 2))
    };
    let s = filtered(p)
        .zip(filtered(p - 1))
        .and_then(|(now, before)| now.checked_sub(before))
        .ok_or_else(invalid)?
        .clamp(-drift, drift);
    let x = period - s;
    let d = (1i128 << 17) * i128::from(param("WorkMemory")?) * period;
    let near = |a: u128, b: u128| a.checked_add(b / 2).map(|a| a / b).ok_or_else(invalid);
    let scale: u128 = 1 << 56;
    let numerator = u128::try_from(d + x).map_err(|_| invalid())?;
    let denominator = u128::try_from(d - x)
        .ok()
        .filter(|&d| d > 0)
        .ok_or_else(invalid)?;
    let mut f = near(scale * numerator, denominator)?;
    for _ in 0..16 {
        f = near(f.checked_mul(f).ok_or_else(invalid)?, scale)?;
    }
    let w = u128::from(parent);
    let mut v = near(w.checked_mul(f).ok_or_else(invalid)?, scale)?;
    if v == w && 2 * w * x.unsigned_abs() > s.max(0) as u128 {
        v = if x > 0 { w + 1 } else { w - 1 };
    }
    u64::try_from(v.clamp(u128::from(lower), u128::from(upper))).map_err(|_| invalid())
}

fn check_node_work(
    header: &Header<'_>,
    wire: &[u8],
    parent: Hash,
    checked: &BTreeMap<Hash, CheckedNode<'_>>,
    origin: &GenesisBundle,
    rules: &NodeRules,
) -> Result<u128> {
    let table = &rules.table;
    let count = node_parameter(table, "Median")? as usize;
    // Ordered parent timestamps, oldest first, back to genesis if shorter.
    let mut times: Vec<_> = node_ancestry(checked, parent)
        .take(count.max(4))
        .map(|(_, node)| {
            node.header
                .as_ref()
                .map_or(origin.genesis.time_ms, |h| h.time)
        })
        .collect();
    times.reverse();
    let mut sorted = times[times.len().saturating_sub(count)..].to_vec();
    sorted.sort_unstable();
    let med = sorted[sorted.len() / 2];
    let parent_height = header.height - 1;
    let work = match checked[&parent].header.as_ref() {
        None => node_parameter(table, "InitialWork")?,
        Some(h) => per_block_work(
            &|name| node_parameter(table, name),
            parent_height,
            &times,
            h.work,
        )?,
    };
    if header.work != work
        || header.time <= med
        || header.time - med > node_parameter(table, "BlockDrift")?
    {
        return Err(Error::invalid("test work or median time"));
    }
    let (key, _) = node_ancestor(
        checked,
        parent,
        nacre_rules::work_key_height(header.height)?,
    )?;
    nacre_rules::verify_work_bytes(&key, wire, work)?;
    extend_chainwork(checked[&parent].chainwork, work)
}

fn check_node_lock(
    checked: &BTreeMap<Hash, CheckedNode<'_>>,
    parent: Hash,
    height: u64,
    scheduled: &nacre_rules::ProposalState,
    proposal: &Proposal,
) -> Result<()> {
    let window = nacre_rules::UPGRADE_WINDOW;
    let lock = scheduled
        .lock
        .ok_or_else(|| Error::invalid("test missing lock height"))?;
    if lock.checked_add(window) != Some(height)
        || scheduled.window_start.checked_add(window) != Some(lock)
        || scheduled.window_start % window != 1
        || scheduled.window_start < proposal.start
        || lock > proposal.timeout
        || scheduled.bit != proposal.bit
        || !scheduled.refunded
    {
        return Err(Error::invalid("test transition lock window"));
    }
    let (_, last) = node_ancestor(checked, parent, lock - 1)?;
    let end = last
        .header
        .as_ref()
        .ok_or_else(|| Error::invalid("test lock window end"))?;
    let last_id = h(HashContext::BlockHeader, last.wire);
    let mut total = 0u128;
    let mut yes = 0u128;
    for (_, node) in node_ancestry(checked, last_id).take(window as usize) {
        for panel in &node.panels {
            if let PanelClaim::Regular { gain, signals, .. } = panel.claim {
                let gain = u128::from(gain);
                total += gain;
                if signals & (1u32 << proposal.bit) != 0 {
                    yes += gain;
                }
            }
        }
        if node
            .header
            .as_ref()
            .is_none_or(|header| header.height < scheduled.window_start)
        {
            return Err(Error::invalid("test incomplete lock window"));
        }
    }
    if end.height + 1 != lock || total == 0 || yes < total - total / 10 {
        return Err(Error::invalid(
            "test transition lacks qualifying checked gain",
        ));
    }
    Ok(())
}

fn node_demand(
    checked: &BTreeMap<Hash, CheckedNode<'_>>,
    parent: Hash,
    origin: &GenesisBundle,
    table: &ParameterTable,
) -> Result<u64> {
    let prior = &checked[&parent];
    let (height, improvements, target) = prior
        .header
        .as_ref()
        .map_or((0, 0, origin.initial_target), |header| {
            (header.height, header.improvements, header.target)
        });
    let floor = node_parameter(table, "Floor")?;
    let trial = node_parameter(table, "TrialBlocks")?;
    let window = node_parameter(table, "Window")?;
    let median = node_parameter(table, "Median")?;
    let base = if improvements == 0 {
        origin.initial_target
    } else if improvements < window + median {
        target
    } else {
        let middle = ((median - 1) / 2) as usize;
        let successes: Vec<_> = node_ancestry(checked, parent)
            .filter_map(|(_, node)| {
                node.header
                    .as_ref()
                    .filter(|header| header.gain > 0)
                    .map(|header| header.height)
            })
            .take(window as usize + middle + 1)
            .collect();
        let earlier = successes
            .get(window as usize + middle)
            .ok_or_else(|| Error::invalid("test demand history"))?;
        let actual = successes[middle] - earlier;
        let goal = window * node_parameter(table, "ImprovementBlocks")?;
        if actual < goal {
            return Err(Error::invalid("test demand window span"));
        }
        let raw = (u128::from(target) * u128::from(goal)) / u128::from(actual.min(2 * goal));
        (raw as u64).max(floor).max(target - target / 8)
    };
    Ok(floor.max(base >> ((height - prior.reset) / trial).min(63)))
}

fn check_node_money(
    row: &Value,
    header: &Header<'_>,
    state: &State,
    parent: &State,
    txs: &[NodeTx<'_>],
    improved: bool,
) -> Result<()> {
    use nacre_rewards::{BLOCK_PAY, MonetaryState, closing_supply, reward};
    let (gross, epoch, tail) = if improved {
        reward(
            header.improvements,
            MonetaryState {
                supply: parent.supply,
                epoch_supply: parent.epoch_supply,
                tail: u8::from(parent.tail),
            },
        )
        .map_err(|error| Error::invalid(error.to_string()))?
    } else {
        (0, parent.epoch_supply, u8::from(parent.tail))
    };
    let mint = BLOCK_PAY
        .checked_add(gross)
        .ok_or_else(|| Error::invalid("test mint overflow"))?;
    let receipt_burns = txs
        .iter()
        .try_fold(0u128, |burns, tx| burns.checked_add(tx.burns))
        .ok_or_else(|| Error::invalid("test receipt burn overflow"))?;
    let settlement = &row["settlement"];
    let burns = amount(settlement, "burned")?;
    if receipt_burns > burns
        || amount(settlement, "closing_supply")? != state.supply
        || closing_supply(parent.supply, burns, mint).ok() != Some(state.supply)
        || state.epoch_supply != epoch
        || u8::from(state.tail) != tail
    {
        return Err(Error::invalid("test closing monetary state"));
    }
    Ok(())
}

fn check_node_package(header: &Header<'_>, body: &[u8], payloads: &[&[u8]]) -> Result<()> {
    let (len, root) = header.package.expect("node header has package");
    let actual = payloads.iter().try_fold(body.len() as u64, |len, payload| {
        len.checked_add(payload.len() as u64)
    });
    if actual != Some(len) {
        return Err(Error::invalid("test availability byte count"));
    }
    let mut parts = MerkleFrontier::default();
    let mut part = Hasher::new(HashContext::MerkleLeaf);
    let mut used = 0;
    for mut bytes in std::iter::once(body).chain(payloads.iter().copied()) {
        while !bytes.is_empty() {
            let take = bytes.len().min(PART_BYTES - used);
            part.update(&bytes[..take]);
            used += take;
            bytes = &bytes[take..];
            if used == PART_BYTES {
                parts.push_leaf(part.finalize())?;
                part = Hasher::new(HashContext::MerkleLeaf);
                used = 0;
            }
        }
    }
    if used != 0 {
        parts.push_leaf(part.finalize())?;
    }
    if parts.count() != len.div_ceil(PART_BYTES as u64) || parts.root() != root {
        return Err(Error::invalid("test availability part root"));
    }
    Ok(())
}

struct NodeDraw {
    id: Hash,
    receipt: DrawReceipt,
    ordinals: Vec<u32>,
    schedule: Option<Schedule>,
    margins: [i128; 3],
    floor: u128,
}

impl NodeDraw {
    fn rows(&self) -> u64 {
        self.schedule.as_ref().map_or(STORED_ROWS, Schedule::rows)
    }

    fn item(&self, position: u64) -> Result<(u8, u32, usize)> {
        if position < STORED_ROWS {
            let position = position as usize;
            return Ok((
                self.receipt.rows.as_slice()[position].kind,
                self.ordinals[position],
                0,
            ));
        }
        let schedule = self
            .schedule
            .as_ref()
            .ok_or_else(|| Error::invalid("missing active draw schedule"))?;
        let job = schedule.job(self.receipt.seed, position)?;
        let band = schedule.bands()[schedule
            .bands()
            .partition_point(|band| band.first() <= position)
            - 1];
        Ok((25, job.ordinal, band.output_ids()))
    }
}

type NodePanels<'a> = (Option<NodeDraw>, Vec<NodePanel>, Vec<&'a [u8]>);

impl NodeTrace {
    fn node_improvement<'a>(
        &'a self,
        context: &NodePanelContext<'_, 'a>,
        row: &Value,
        reader: &mut Reader<'_>,
        table: &ParameterTable,
    ) -> Result<NodePanels<'a>> {
        let NodePanelContext {
            file,
            header,
            parent,
            checked,
            pins,
            ..
        } = *context;
        let anchor = Hash::decode(reader)?;
        let start = u64::decode(reader)?;
        let trial = u64::decode(reader)?;
        let input_height = u64::decode(reader)?;
        let input_block = Hash::decode(reader)?;
        let seed = Hash::decode(reader)?;
        let view = Hash::decode(reader)?;
        let draw_id = Hash::decode(reader)?;
        let anchor_height = start
            .checked_sub(1)
            .ok_or_else(|| Error::invalid("test trial start"))?;
        let (expected, anchor_node) = node_ancestor(checked, parent, anchor_height)?;
        let trial_blocks = node_parameter(table, "TrialBlocks")?;
        let expected_input = start
            .checked_add(node_parameter(table, "RegisterBlocks")?)
            .and_then(|height| height.checked_add(2));
        if expected != anchor
            || trial != (anchor_height - anchor_node.reset) / trial_blocks
            || checked[&parent].last_transition > anchor_height
            || start.checked_add(trial_blocks - 1) != Some(header.height)
            || expected_input != Some(input_height)
            || input_height
                .checked_add(node_parameter(table, "K")?)
                .is_none_or(|buried| buried >= header.height)
            || node_ancestor(checked, parent, input_height)?.0 != input_block
        {
            return Err(Error::invalid("test trial ancestry or timing"));
        }
        let anchor_active = anchor_node
            .header
            .as_ref()
            .is_some_and(|header| header.version == 7);
        let rules = self.node_rules(file, anchor_node.upgrade.active, anchor_active, pins)?;
        if rules.pool.policy() != header.version - 6 {
            return Err(Error::invalid("test frozen trial version"));
        }
        let segments = node_parameter(&rules.table, "Segments")?;
        let steps = node_parameter(&rules.table, "Steps")?;
        version(reader, 1, 1)?;
        if VarU64::decode(reader)?.0 != segments {
            return Err(Error::invalid("test delay segment count"));
        }
        let mut input = [0; 50];
        input[..2].copy_from_slice(&[1, 0]);
        input[2..10].copy_from_slice(&header.net);
        input[10..18].copy_from_slice(&input_height.to_le_bytes());
        input[18..].copy_from_slice(&input_block);
        let mut end = h(HashContext::DrawInput, &input);
        let mut step = [0; 34];
        step[0] = 1;
        for _ in 0..segments {
            for _ in 0..steps {
                step[2..].copy_from_slice(&end);
                end = h(HashContext::DrawStep, &step);
            }
            if Hash::decode(reader)? != end {
                return Err(Error::invalid("test delay checkpoint"));
            }
        }
        input[18..].copy_from_slice(&end);
        if h(HashContext::Seed, &input) != seed {
            return Err(Error::invalid("test draw seed"));
        }
        let view_wire = self.node_record(file, "View", view)?.wire();
        let mut view_reader = Reader::new(view_wire);
        version(&mut view_reader, 1, 1)?;
        if Hash::decode(&mut view_reader)? != rules.rules.pool {
            return Err(Error::invalid("test View base Pool"));
        }
        let post_count = VarU64::decode(&mut view_reader)?.0;
        if post_count > 4 {
            return Err(Error::invalid("test View opening count"));
        }
        let mut posts = Vec::new();
        let earlier = input_height - 2;
        let mut openings = BTreeMap::new();
        for height in earlier..input_height {
            let (_, node) = node_ancestor(checked, parent, height)?;
            for (index, tx) in node.transactions.iter().enumerate() {
                openings.insert(tx.tx, (height, index, tx));
            }
        }
        let mut previous = None;
        for _ in 0..post_count {
            let id = Hash::decode(&mut view_reader)?;
            let &(height, index, tx) = openings
                .get(&id)
                .ok_or_else(|| Error::invalid("test View opening outside trial"))?;
            if previous.is_some_and(|last| last >= (height, index)) || !node_opened(tx.receipt)? {
                return Err(Error::invalid("test View opening order or verdict"));
            }
            previous = Some((height, index));
            let record = self.node_record(file, "Tx", id)?;
            posts.push(self.node_post(file, record)?);
        }
        let draw = self.node_draw(context, &rules, draw_id, seed, view, &posts)?;
        let registration_root = Hash::decode(reader)?;
        let count = VarU64::decode(reader)?.0;
        let listed = array(&row["inputs"], "payloads")?;
        if count == 0
            || count != listed.len() as u64
            || count > reader.remaining() as u64 / 287
            || count.checked_mul(draw.rows()) != Some(header.item_count)
        {
            return Err(Error::invalid("test accepted/count shape"));
        }
        let mut panels = Vec::new();
        let mut payloads = Vec::new();
        let mut commits = MerkleFrontier::default();
        let mut minimum = checked[&parent].state.minimum;
        let mut before = checked[&parent].model;
        let mut before_size =
            nacre_store::Manifest::decode(self.node_record(file, "Manifest", before)?.wire())?
                .stats()
                .parameters;
        let cells_per_tick = rules
            .table
            .value(4, "CellsPerTick")
            .expect("validated table");
        // Tables without the two 04 growth rows (the legacy schema) charge nothing.
        let growth = rules
            .table
            .value(4, "GrowthCells")
            .zip(rules.table.value(4, "GrowthCellsPerTick"));
        let mut total_gain = 0u64;
        let training = if anchor_active {
            TrainingVersion::Active
        } else {
            TrainingVersion::Prepared
        };
        for entry in listed {
            let reveal = RevealCore::decode_for(reader, training)?;
            read_training_authority(reader)?;
            let quality = i64::decode(reader)?;
            let credit = u64::decode(reader)?;
            let gain = u64::decode(reader)?;
            let after = Hash::decode(reader)?;
            let manifest =
                nacre_store::Manifest::decode(self.node_record(file, "Manifest", after)?.wire())?;
            let after_size = manifest.stats().parameters;
            let next_minimum = minimum.min(after_size);
            let derived_credit = (minimum - next_minimum) / cells_per_tick;
            let charge = match growth {
                Some((cells, per_tick)) => {
                    growth_charge(before_size, after_size, [cells, per_tick])
                        .ok_or_else(|| Error::invalid("test growth charge"))?
                }
                None => 0,
            };
            // G = D + C − K, positive and exact.
            let paid = u128::try_from(quality)
                .ok()
                .and_then(|quality| quality.checked_add(derived_credit))
                .and_then(|gross| gross.checked_sub(charge))
                .filter(|&gain| gain > 0);
            if reveal.draw != draw_id
                || reveal.context.anchor != anchor
                || reveal.context.start != start
                || reveal.context.trial != trial
                || reveal.context.net.0.to_le_bytes() != header.net[..4]
                || reveal.context.net.1.to_le_bytes() != header.net[4..]
                || u128::from(credit) != derived_credit
                || quality < 0
                || (quality == 0 && (after_size >= before_size || credit == 0))
                || paid != Some(u128::from(gain))
                || u128::from(gain) < rules.table.value(6, "Floor").expect("validated table")
            {
                return Err(Error::invalid("test reveal context, credit or gain"));
            }
            minimum = next_minimum;
            before_size = after_size;
            total_gain = total_gain
                .checked_add(gain)
                .ok_or_else(|| Error::invalid("test gain overflow"))?;
            let payload = self.node_record(file, "EditPayload", reveal.payload)?;
            if reveal.payload != summary_hash(Some(entry), "detached payload")?
                || reveal.length != payload.wire().len() as u64
            {
                return Err(Error::invalid("test detached payload ID or length"));
            }
            let commit = self.node_record(file, "Commitment", reveal.commit)?;
            if !commit.wire().starts_with(&header.version.to_le_bytes()) {
                return Err(Error::invalid("test accepted commitment version"));
            }
            commits.push(&reveal.commit)?;
            panels.push(NodePanel {
                draw: draw_id,
                before,
                after,
                rows: draw.rows(),
                claim: PanelClaim::Regular {
                    quality,
                    gain,
                    signals: reveal.signals,
                },
            });
            payloads.push(payload.wire());
            before = after;
        }
        if commits.root() != registration_root
            || before != header.model
            || total_gain != header.gain
        {
            return Err(Error::invalid(
                "test registration root, final model or gain",
            ));
        }
        Ok((Some(draw), panels, payloads))
    }

    fn node_transition_panel<'a>(
        &'a self,
        context: &NodePanelContext<'_, 'a>,
        row: &Value,
        transition: &Transition,
        proposal: &Proposal,
    ) -> Result<NodePanels<'a>> {
        let NodePanelContext {
            file,
            header,
            parent,
            checked,
            pins,
            ..
        } = *context;
        if header.item_count == 0 {
            if proposal.kind == ProposalKind::Migration
                && transition.outcome == TransitionOutcome::Active
            {
                return Err(Error::invalid(
                    "test successful migration requires its comparison",
                ));
            }
            return Ok((None, Vec::new(), Vec::new()));
        }
        if proposal.kind != ProposalKind::Migration
            || transition.outcome == TransitionOutcome::Rejected
            || header.item_count != STORED_ROWS
        {
            return Err(Error::invalid("test migration comparison shape"));
        }
        let artifact_id = proposal
            .artifact
            .ok_or_else(|| Error::invalid("test missing migration artifact"))?;
        let artifact = nacre_rules::Migration::decode_exact(
            self.node_record(file, "Migration", artifact_id)?.wire(),
        )?;
        if artifact.old_rules != proposal.base
            || artifact.comparison != proposal.base
            || artifact.mapping != 0
            || transition.outcome == TransitionOutcome::Active && artifact.candidate != header.model
        {
            return Err(Error::invalid("test migration artifact binding"));
        }
        self.node_record(file, "Manifest", artifact.candidate)?;
        self.node_record(file, "MigrationTransform", artifact.transform)?;
        let draw_id = digest(&row["migration"], "draw")?;
        let mut seed_input = [1u8, 0].to_vec();
        seed_input.extend_from_slice(&header.net);
        transition.proposal.encode(&mut seed_input);
        parent.encode(&mut seed_input);
        let seed = h(HashContext::MigrationDraw, &seed_input);
        let rules = self.node_rules(file, proposal.base, header.version == 7, pins)?;
        let draw = self.node_draw(context, &rules, draw_id, seed, rules.rules.pool, &[])?;
        if draw.rows() != STORED_ROWS {
            return Err(Error::invalid(
                "test migration cannot include generated rows",
            ));
        }
        Ok((
            Some(draw),
            vec![NodePanel {
                draw: draw_id,
                before: checked[&parent].model,
                after: artifact.candidate,
                rows: STORED_ROWS,
                claim: PanelClaim::Migration {
                    installed: transition.outcome == TransitionOutcome::Active,
                },
            }],
            Vec::new(),
        ))
    }

    fn node_draw(
        &self,
        context: &NodePanelContext<'_, '_>,
        rules: &NodeRules,
        id: Hash,
        seed: Hash,
        view: Hash,
        posts: &[NodePost],
    ) -> Result<NodeDraw> {
        let NodePanelContext { file, pins, .. } = *context;
        let wire = self.node_record(file, "Draw", id)?.wire();
        let (receipt, schedule) = if rules.pool.policy() == 1 {
            let registry = &pins
                .activation
                .as_ref()
                .ok_or_else(|| Error::invalid("missing test registry"))?
                .registry;
            let draw = OutcomeDraw::decode_exact(wire, registry)?;
            if view == rules.rules.pool && draw.plan.levels().iter().any(|&level| level != 0) {
                return Err(Error::invalid("test migration requires zero levels"));
            }
            (draw.base, Some(draw.plan.schedule(registry)?))
        } else {
            (DrawReceipt::decode_exact(wire)?, None)
        };
        if (receipt.seed, receipt.pool) != (seed, view) {
            return Err(Error::invalid("test draw seed or catalog binding"));
        }
        let ordinals = self.node_draw_ordinals(file, rules, &receipt, posts)?;
        Ok(NodeDraw {
            id,
            receipt,
            ordinals,
            schedule,
            margins: ["LossMargin", "GradedMargin", "StrictMargin"]
                .map(|name| rules.table.value(5, name).expect("validated table") as i128),
            floor: rules.table.value(6, "Floor").expect("validated table"),
        })
    }

    fn node_draw_ordinals(
        &self,
        file: usize,
        rules: &NodeRules,
        draw: &DrawReceipt,
        posts: &[NodePost],
    ) -> Result<Vec<u32>> {
        let mut pool = Reader::new(self.node_record(file, "Pool", rules.rules.pool)?.wire());
        pool.take(5)?;
        VarU64::decode(&mut pool)?;
        let mut suites = Reader::new(self.node_record(file, "Suites", rules.rules.guards)?.wire());
        suites.take(2)?;
        VarU64::decode(&mut suites)?;
        let mut ordinals = Vec::with_capacity(DRAW_ROWS);
        for (kind, quota) in nacre_codec::exam::QUOTAS.into_iter().enumerate() {
            let kind = kind as u8;
            let reader = if kind < 7 { &mut pool } else { &mut suites };
            if u8::decode(reader)? != kind {
                return Err(Error::invalid("test draw bucket kind"));
            }
            let base_count = u32::decode(reader)?;
            let ids = nacre_codec::List::<Hash, 1024>::decode(reader)?;
            let mut buckets = Vec::new();
            for id in ids.as_slice() {
                let wire = self.node_record(file, "Shard", *id)?.wire();
                let mut shard = Reader::new(wire);
                version(&mut shard, 2, 2)?;
                if u8::decode(&mut shard)? != kind {
                    return Err(Error::invalid("test Shard bucket kind"));
                }
                let count = VarU64::decode(&mut shard)?.0;
                let remaining = u64::from(base_count)
                    - buckets
                        .iter()
                        .map(|bytes: &&[u8]| (bytes.len() / 64) as u64)
                        .sum::<u64>();
                if count != remaining.min(1024) || shard.remaining() as u64 != count * 64 {
                    return Err(Error::invalid("test Shard entry count"));
                }
                buckets.push(shard.remaining_bytes());
            }
            let base_entry = |index: u32| -> &[u8] {
                let offset = index as usize % 1024 * 64;
                &buckets[index as usize / 1024][offset..offset + 64]
            };
            let mut additions: Vec<(_, _)> = posts
                .iter()
                .filter(|post| post.kind == kind)
                .map(|post| {
                    let mut low = 0;
                    let mut high = base_count;
                    while low < high {
                        let mid = low + (high - low) / 2;
                        if base_entry(mid)[..32] < post.family[..] {
                            low = mid + 1;
                        } else {
                            high = mid;
                        }
                    }
                    (low, post)
                })
                .collect();
            additions.sort_by_key(|&(index, post)| (index, post.family));
            let count = base_count + additions.len() as u32;
            let mut swaps = BTreeMap::new();
            for i in 0..quota {
                let row = &draw.rows.as_slice()[ordinals.len()];
                let j = i + node_pick(draw, 0, kind, i, count - i)?;
                let at_i = swaps.remove(&i).unwrap_or(i);
                let ordinal = if i == j {
                    at_i
                } else {
                    let selected = swaps.remove(&j).unwrap_or(j);
                    swaps.insert(j, at_i);
                    selected
                };
                let mut index = ordinal;
                let mut posted = None;
                for (offset, &(at, post)) in additions.iter().enumerate() {
                    let effective = at + offset as u32;
                    if ordinal == effective {
                        posted = Some(post);
                        break;
                    }
                    if ordinal > effective {
                        index -= 1;
                    }
                }
                let selected = match posted {
                    Some(post) => (row.family, row.problem) == (post.family, post.problem),
                    None => {
                        index < base_count
                            && base_entry(index)[..32] == row.family
                            && base_entry(index)[32..] == row.problem
                    }
                };
                if !selected {
                    return Err(Error::invalid(format!(
                        "test draw selected entry {kind}/{i}"
                    )));
                }
                if kind < 7 {
                    let problem = self.node_record(file, "Problem", row.problem)?;
                    let mut problem = Reader::new(problem.wire());
                    version(&mut problem, 2, 2)?;
                    if Hash::decode(&mut problem)? != row.family {
                        return Err(Error::invalid("test loss problem family"));
                    }
                    nacre_codec::SortedSet::<Hash, 4096>::decode(&mut problem)?;
                    if u8::decode(&mut problem)? != kind {
                        return Err(Error::invalid("test loss problem kind"));
                    }
                    let document = Hash::decode_exact(problem.remaining_bytes())?;
                    let record = self.node_record(file, "Document", document)?;
                    let mut tokens = Reader::new(record.wire());
                    version(&mut tokens, 1, 1)?;
                    nacre_codec::SortedSet::<Hash, 4096>::decode(&mut tokens)?;
                    Hash::decode(&mut tokens)?;
                    let ids = VarU64::decode(&mut tokens)?.0;
                    if ids > 2_097_152 || ids * 4 != tokens.remaining() as u64 {
                        return Err(Error::invalid("test loss document token framing"));
                    }
                    let width = if kind == 6 { 2048 } else { 160 };
                    let choices = (ids as u32)
                        .checked_sub(width)
                        .ok_or_else(|| Error::invalid("test loss document length"))?
                        + 1;
                    if row.start != node_pick(draw, 1, kind, i, choices)? {
                        return Err(Error::invalid("test loss window start"));
                    }
                }
                ordinals.push(ordinal);
            }
        }
        Ok(ordinals)
    }

    fn node_columns(
        &self,
        file: usize,
        header: &Header<'_>,
        draw: Option<&NodeDraw>,
        panels: &[NodePanel],
        reader: &mut Reader<'_>,
    ) -> Result<()> {
        let count = VarU64::decode(reader)?.0;
        let rows = draw.map_or(0, NodeDraw::rows);
        let active = header.version == 7;
        let minimum = if active { 39 } else { 33 };
        if count != header.item_count
            || rows.checked_mul(panels.len() as u64) != Some(count)
            || count > reader.remaining() as u64 / minimum
            || header.bond == 0 && panels.len() > 1
        {
            return Err(Error::invalid("test item count or bond shape"));
        }
        let mut root = MerkleFrontier::default();
        let mut previous = None;
        for (index, panel) in panels.iter().enumerate() {
            let draw = draw.ok_or_else(|| Error::invalid("test comparison requires draw"))?;
            let start = reader.remaining_bytes();
            let comparison = if panel.migration() {
                0
            } else {
                index as u64 + 1
            };
            let mut scores = [panel.before, panel.after].map(|model| {
                let mut hash = Hasher::new(HashContext::ExamScores);
                hash.update(&[if active { 2 } else { 1 }, 0]);
                hash.update(&draw.id);
                hash.update(&model);
                hash.update(&VarU64(rows).encode_to_vec());
                hash
            });
            let mut statistics = NodeStatistics::new(draw.schedule.as_ref());
            for position in 0..rows {
                let (kind, ordinal, cap) = draw.item(position)?;
                let item = read_node_item(reader, active, Some(cap)).map_err(|error| {
                    Error::invalid(format!("comparison {comparison} row {position}: {error}"))
                })?;
                if (item.comparison, item.position, item.kind, item.ordinal)
                    != (comparison, position, kind, ordinal)
                {
                    return Err(Error::invalid(format!(
                        "test item coordinates at comparison {comparison} row {position}"
                    )));
                }
                if let Some(previous) = &mut previous {
                    let earlier = read_node_item(previous, active, Some(cap))?;
                    if earlier.score[1] != item.score[0] || earlier.history[1] != item.history[0] {
                        return Err(Error::invalid(format!(
                            "test adjacent columns at comparison {comparison} row {position}"
                        )));
                    }
                }
                statistics.push(draw.schedule.as_ref(), position, kind, item.score);
                root.push(&node_result_id(active, panel, item.raw))?;
                for (hash, row) in scores.iter_mut().zip(item.score) {
                    hash.update(row);
                }
            }
            panel.verify_score(statistics.finish(draw)?, draw.floor)?;
            for (model, scores) in [panel.before, panel.after].into_iter().zip(scores) {
                let id = scores.finalize();
                // Report an exported Scores projection that disagrees even
                // when its producer replaced the record's ID and checksum.
                for i in std::iter::successors(Some(file), |&i| self.files[i].parent) {
                    for ((kind, _), record) in self.files[i]
                        .records
                        .range(("Scores".to_owned(), [0; 32])..)
                        .take_while(|((kind, _), _)| kind == "Scores")
                    {
                        debug_assert_eq!(kind, "Scores");
                        if record.wire()[2..34] == draw.id
                            && record.wire()[34..66] == model
                            && record.id() != id
                        {
                            return Err(Error::invalid("test exported Scores projection"));
                        }
                    }
                }
            }
            previous = Some(Reader::new(&start[..start.len() - reader.remaining()]));
        }
        if root.root() != header.item_root {
            return Err(Error::invalid("test item root"));
        }
        finish(reader, "test body")
    }

    fn node_post(&self, file: usize, record: &Record) -> Result<NodePost> {
        // The producer identifies the original action offset for this record.
        // Verify the exact tail, the committed source, and the derived document
        // and problem preimages before using its entry in bucket selection.
        let annotation = record
            .inputs()
            .get("exam_open")
            .ok_or_else(|| Error::invalid("test View opening provenance"))?;
        let offset = number(annotation, "offset")?;
        let offset = usize::try_from(offset).map_err(|_| Error::invalid("test ExamOpen offset"))?;
        let source_id = digest(annotation, "source")?;
        let source = self.node_record(file, "Source", source_id)?;
        let mut open = Reader::new(
            record
                .wire()
                .get(offset..)
                .ok_or_else(|| Error::invalid("test ExamOpen framing"))?,
        );
        if u8::decode(&mut open)? != 57 {
            return Err(Error::invalid("test ExamOpen action"));
        }
        open.take(96)?;
        let kind = u8::decode(&mut open)?;
        if kind >= 7 || open.take(source.wire().len())? != source.wire() {
            return Err(Error::invalid("test ExamOpen source or kind"));
        }
        let original = open.remaining_bytes();
        version(&mut open, 1, 1)?;
        let length = VarU64::decode(&mut open)?.0;
        if !(1..=8192).contains(&length) {
            return Err(Error::invalid("test ExamOpen original byte count"));
        }
        let text = open.take(length as usize)?;
        std::str::from_utf8(text).map_err(|_| Error::invalid("test ExamOpen original UTF-8"))?;
        let family = h(
            HashContext::ExamBlob,
            &original[..original.len() - open.remaining()],
        );
        for _ in 0..2 {
            version(&mut open, 1, 1)?;
            let length = VarU64::decode(&mut open)?.0;
            if !(1..=4096).contains(&length) {
                return Err(Error::invalid("test ExamOpen provenance byte count"));
            }
            open.take(length as usize)?;
        }
        let tokens = open.remaining_bytes();
        let count = VarU64::decode(&mut open)?.0;
        if !(1..=4096).contains(&count) {
            return Err(Error::invalid("test ExamOpen token count"));
        }
        open.take(count as usize * 4)?;
        let tokens = &tokens[..tokens.len() - open.remaining()];
        u128::decode(&mut open)?;
        BoundedBytes::<256>::decode(&mut open)?;
        finish(&open, "test ExamOpen")?;
        let mut document = vec![1, 0, 1];
        source_id.encode(&mut document);
        family.encode(&mut document);
        document.extend_from_slice(tokens);
        let mut problem = vec![2, 0];
        family.encode(&mut problem);
        1u8.encode(&mut problem);
        source_id.encode(&mut problem);
        kind.encode(&mut problem);
        let document_id = h(HashContext::ExamDocument, &document);
        document_id.encode(&mut problem);
        let problem_id = h(HashContext::ExamProblem, &problem);
        self.node_record(file, "Document", document_id)?;
        self.node_record(file, "Problem", problem_id)?;
        Ok(NodePost {
            kind,
            family,
            problem: problem_id,
        })
    }
}

struct NodePost {
    kind: u8,
    family: Hash,
    problem: Hash,
}

fn node_opened(wire: &[u8]) -> Result<bool> {
    let mut reader = Reader::new(wire);
    reader.take(34)?;
    let status = u8::decode(&mut reader)?;
    Option::<u16>::decode(&mut reader)?;
    reader.take(40)?;
    if status != 0 || VarU64::decode(&mut reader)?.0 != 1 {
        return Ok(false);
    }
    let topic = Hash::decode(&mut reader)?;
    let data = BoundedBytes::<256>::decode(&mut reader)?;
    Ok(topic == <Hash>::decode_exact(&wire[2..34])? && data.as_slice() == [1, 0, 0])
}

fn node_pick(draw: &DrawReceipt, purpose: u8, kind: u8, i: u32, count: u32) -> Result<u32> {
    let mut key = [1, 0].to_vec();
    draw.seed.encode(&mut key);
    draw.pool.encode(&mut key);
    purpose.encode(&mut key);
    kind.encode(&mut key);
    i.encode(&mut key);
    Ok(nacre_codec::exam::pick(
        h(HashContext::ExamDraw, &key),
        u64::from(count),
    )?)
}

#[derive(Clone, Copy, Default)]
struct StoredTally {
    sums: [[i128; 3]; 2],
    squares: i128,
}

struct NodeStatistics {
    stored: [StoredTally; 25],
    bands: Vec<PairedBand>,
}

impl NodeStatistics {
    fn new(schedule: Option<&Schedule>) -> Self {
        Self {
            stored: [StoredTally::default(); 25],
            bands: vec![
                PairedBand::default();
                schedule.map_or(0, |schedule| schedule.bands().len())
            ],
        }
    }

    fn push(&mut self, schedule: Option<&Schedule>, position: u64, kind: u8, rows: [&[u8]; 2]) {
        let value = |row: &[u8]| {
            i128::from(u64::from_le_bytes(
                row[..8].try_into().expect("checked score"),
            ))
        };
        if kind == 25 {
            let bands = schedule.expect("checked generated position").bands();
            let index = bands.partition_point(|band| band.first() <= position) - 1;
            let band = &mut self.bands[index];
            match (value(rows[0]) > 0, value(rows[1]) > 0) {
                (false, true) => band.wins += 1,
                (true, false) => band.losses += 1,
                (true, true) => band.both_pass += 1,
                (false, false) => {}
            }
            return;
        }
        let tally = &mut self.stored[kind as usize];
        let endpoints = rows.map(|row| {
            let value = value(row);
            if kind < 7 {
                -node_round(value, 128)
            } else {
                value
            }
        });
        tally.squares += (endpoints[1] - endpoints[0]).pow(2);
        for (sum, (value, raw)) in tally.sums.iter_mut().zip(endpoints.into_iter().zip(rows)) {
            sum[0] += value;
            for (total, bytes) in sum[1..].iter_mut().zip(raw[9..].as_chunks::<8>().0) {
                *total += i128::from(u64::from_le_bytes(*bytes));
            }
        }
    }

    fn finish(self, draw: &NodeDraw) -> Result<PairedOutcome> {
        let mut base = [0; 2];
        let mut variance = 0u128;
        let mut guards = true;
        for (kind, (quota, tally)) in nacre_codec::exam::QUOTAS
            .into_iter()
            .zip(self.stored)
            .enumerate()
        {
            let quota = i128::from(quota);
            let margin = draw.margins[if kind < 7 {
                0
            } else if kind < 17 {
                1
            } else {
                2
            }];
            let [before, after] = tally.sums;
            guards &= after[0] + quota * margin >= before[0];
            for index in 1..=2 {
                guards &= after[index] + quota * draw.margins[2] >= before[index];
            }
            if kind < 17 {
                let normalization: i128 = if kind < 7 { 1000 } else { 2048 };
                let weight = 2_048_000 / normalization;
                base[0] += weight * before[0];
                base[1] += weight * after[0];
                // The row domains and fixed stored quotas bound these terms.
                let numerator = (quota * tally.squares - (after[0] - before[0]).pow(2)) as u128;
                variance += numerator.div_ceil(((quota - 1) * normalization.pow(2)) as u128);
            }
        }
        let score = if let Some(schedule) = &draw.schedule {
            score_outcomes(schedule, base, variance, &self.bands)?
        } else {
            let root = variance.isqrt();
            PairedOutcome {
                before: node_round(base[0], 2_048_000),
                after: node_round(base[1], 2_048_000),
                standard_error: root + u128::from(root * root != variance),
                guards_pass: true,
            }
        };
        Ok(PairedOutcome {
            guards_pass: score.guards_pass && guards,
            ..score
        })
    }
}

fn node_round(value: i128, divisor: i128) -> i128 {
    let q = value.div_euclid(divisor);
    let r = value.rem_euclid(divisor);
    q + i128::from(2 * r > divisor || (2 * r == divisor && q % 2 != 0))
}

fn node_result_id(active: bool, panel: &NodePanel, row: &[u8]) -> Hash {
    let mut hash = Hasher::new(HashContext::ExamResult);
    hash.update(&[if active { 3 } else { 2 }, 0]);
    hash.update(&panel.draw);
    hash.update(&panel.before);
    hash.update(&panel.after);
    hash.update(row);
    hash.finalize()
}

impl NodeTrace {
    fn verify_node_evidence(
        &self,
        file: usize,
        record: &Record,
        checked: &BTreeMap<Hash, CheckedNode<'_>>,
        pins: &NodePins<'_>,
    ) -> Result<()> {
        let kind = record.kind();
        let mut reader = Reader::new(record.wire());
        match kind {
            "Ancestry" => {
                let mode = version(&mut reader, 6, 7)?;
                let mut ancestor = Hash::decode(&mut reader)?;
                for _ in 0..VarU64::decode(&mut reader)?.0 {
                    let bytes = reader.remaining_bytes();
                    let header = Header::read_node_from(&mut reader)?;
                    let bytes = &bytes[..bytes.len() - reader.remaining()];
                    let id = h(HashContext::BlockHeader, bytes);
                    let (_, node) = self.node_target(file, id, checked)?;
                    if header.parent != ancestor || node.wire != bytes || header.version > mode {
                        return Err(Error::invalid("test Ancestry checked links or bytes"));
                    }
                    ancestor = id;
                }
            }
            "TxProof" | "ReceiptProof" => {
                let mode = version(&mut reader, 2, 3)?;
                if kind == "ReceiptProof" {
                    version(&mut reader, mode, mode)?;
                }
                let id = Hash::decode(&mut reader)?;
                let (header, node) = self.node_target(file, id, checked)?;
                if mode != header.version - 4 {
                    return Err(Error::invalid("test settlement proof historical version"));
                }
                let tx = node
                    .transactions
                    .iter()
                    .find(|tx| reader.remaining_bytes().starts_with(tx.signed))
                    .ok_or_else(|| Error::invalid("test proof SignedTx occurrence"))?;
                reader.take(tx.signed.len())?;
                let tx_path = ListProof::decode(&mut reader)?;
                let witness_path = ListProof::decode(&mut reader)?;
                let count = u64::from(header.tx_count);
                let index = tx_path.index();
                if node.transactions.get(index as usize).map(|tx| tx.tx) != Some(tx.tx)
                    || !tx_path.verify(&tx.tx, &header.tx_roots[0], index, count, count)
                    || !witness_path.verify(&tx.witness, &header.tx_roots[1], index, count, count)
                {
                    return Err(Error::invalid(
                        "test settlement transaction or witness path",
                    ));
                }
                if kind == "ReceiptProof" {
                    let receipt = reader.take(tx.receipt.len())?;
                    if receipt != tx.receipt
                        || !ListProof::decode(&mut reader)?.verify(
                            receipt,
                            &header.tx_roots[2],
                            index,
                            count,
                            count,
                        )
                    {
                        return Err(Error::invalid("test settlement receipt path"));
                    }
                }
            }
            "PartProof" => {
                version(&mut reader, 1, 1)?;
                let id = Hash::decode(&mut reader)?;
                let (header, _) = self.node_target(file, id, checked)?;
                let (size, root) = header.package.expect("node package header");
                let len = VarU64::decode(&mut reader)?.0;
                let bytes = reader.take(len as usize)?;
                let path = ListProof::decode(&mut reader)?;
                let count = size.div_ceil(PART_BYTES as u64);
                let offset = u128::from(path.index()) * PART_BYTES as u128;
                if offset >= u128::from(size)
                    || u128::from(len) != (u128::from(size) - offset).min(PART_BYTES as u128)
                    || !path.verify(bytes, &root, path.index(), count, count)
                {
                    return Err(Error::invalid("test package part proof"));
                }
            }
            "ItemDispute" => {
                self.node_dispute(file, &mut reader, checked, None)?;
            }
            "ComparisonProof" => {
                let mode = version(&mut reader, 1, 2)?;
                let id = Hash::decode(&mut reader)?;
                let draw = Hash::decode(&mut reader)?;
                let before = Hash::decode(&mut reader)?;
                let after = Hash::decode(&mut reader)?;
                let (header, node) = self.node_target(file, id, checked)?;
                if mode != header.version - 5 {
                    return Err(Error::invalid("test comparison proof historical version"));
                }
                let outer = if mode == 2 {
                    Some((u64::decode(&mut reader)?, u64::decode(&mut reader)?))
                } else {
                    None
                };
                let count = VarU64::decode(&mut reader)?.0;
                let mut first_index = None;
                for position in 0..count {
                    let (target, index, panel) =
                        self.node_dispute(file, &mut reader, checked, Some(id))?;
                    let offset = index / panel.rows;
                    let first = index % panel.rows;
                    if target != id
                        || (draw, before, after) != (panel.draw, panel.before, panel.after)
                    {
                        return Err(Error::invalid("test comparison shared context"));
                    }
                    let start = *first_index.get_or_insert(index);
                    let required = if mode == 1 {
                        STORED_ROWS
                    } else {
                        (panel.rows - start % panel.rows).min(31)
                    };
                    if index != start + position
                        || index / panel.rows != start / panel.rows
                        || position == 0
                            && outer.is_some_and(|location| location != (offset, first))
                        || (count != required && (mode == 1 || count != 1))
                        || node.panels.is_empty()
                    {
                        return Err(Error::invalid("test comparison proof page coverage"));
                    }
                }
            }
            "BalanceProof" => {
                version(&mut reader, 2, 2)?;
                let id = Hash::decode(&mut reader)?;
                let node = if self.node_record(file, "Genesis", id).is_ok() {
                    checked
                        .get(&id)
                        .ok_or_else(|| Error::invalid("test balance proof origin"))?
                } else {
                    self.node_target(file, id, checked)?.1
                };
                if State::decode(&mut reader)? != node.state {
                    return Err(Error::invalid("test balance proof State"));
                }
                check_node_balance(&mut reader, node.state.ledger)?;
            }
            "LedgerProof" => {
                // A standalone sparse path must identify the State that
                // authenticates it, or be embedded in a checked BalanceProof.
                if let Some(state) = record.inputs().get("state") {
                    let id = summary_hash(Some(state), "ledger proof state")?;
                    let state = State::decode_exact(self.node_record(file, "State", id)?.wire())?;
                    check_node_balance(&mut reader, state.ledger)?;
                } else {
                    return Ok(());
                }
            }
            "Draw" if record.wire()[0] == 2 => {
                // A used draw is further checked against the exact trial and panel.
                let approval = pins
                    .activation
                    .as_ref()
                    .ok_or_else(|| Error::invalid("missing isolated registry for Draw"))?;
                OutcomeDraw::decode_exact(record.wire(), &approval.registry)?;
                return Ok(());
            }
            _ => return Ok(()),
        }
        finish(&reader, kind)
    }

    fn node_target<'a, 'wire>(
        &self,
        file: usize,
        id: Hash,
        checked: &'a BTreeMap<Hash, CheckedNode<'wire>>,
    ) -> Result<(&'a Header<'wire>, &'a CheckedNode<'wire>)> {
        let record = self.node_record(file, "BlockHeader", id)?;
        let node = checked
            .get(&id)
            .ok_or_else(|| Error::invalid("test proof has unchecked target"))?;
        if record.wire() != node.wire {
            return Err(Error::invalid("test proof target bytes"));
        }
        Ok((
            node.header
                .as_ref()
                .ok_or_else(|| Error::invalid("test proof target header"))?,
            node,
        ))
    }

    fn node_dispute<'a>(
        &self,
        file: usize,
        reader: &mut Reader<'_>,
        checked: &'a BTreeMap<Hash, CheckedNode<'_>>,
        target: Option<Hash>,
    ) -> Result<(Hash, u64, &'a NodePanel)> {
        let mode = version(reader, 2, 3)?;
        let id = Hash::decode(reader)?;
        let (header, node) = self.node_target(file, id, checked)?;
        if mode != header.version - 4 || target.is_some_and(|target| target != id) {
            return Err(Error::invalid("test dispute target version or ID"));
        }
        let item = read_node_item(reader, mode == 3, None)?;
        let path = ListProof::decode(reader)?;
        let rows = node
            .panels
            .first()
            .ok_or_else(|| Error::invalid("test dispute target has no panels"))?
            .rows;
        let offset = path.index() / rows;
        let panel = node
            .panels
            .get(offset as usize)
            .ok_or_else(|| Error::invalid("test dispute comparison"))?;
        if item.position != path.index() % rows
            || item.comparison != if panel.migration() { 0 } else { offset + 1 }
            || !path.verify(
                &node_result_id(mode == 3, panel, item.raw),
                &header.item_root,
                path.index(),
                header.item_count,
                header.item_count,
            )
        {
            return Err(Error::invalid("test dispute path or row position"));
        }
        Ok((id, path.index(), panel))
    }
}

fn check_node_balance(reader: &mut Reader<'_>, root: Hash) -> Result<()> {
    version(reader, 1, 1)?;
    let key = Hash::decode(reader)?;
    let value = Option::<BoundedBytes<1024>>::decode(reader)?;
    let siblings = nacre_codec::List::<Hash, 256>::decode(reader)?;
    let siblings = siblings.as_slice();
    if siblings.last() == Some(&[0; 32]) {
        return Err(Error::invalid("test nonminimal sparse proof"));
    }
    let bit = |key: &Hash, depth: usize| key[depth / 8] & (0x80 >> (depth % 8)) != 0;
    let mut node = match u8::decode(reader)? {
        0 if value.is_none() => [0; 32],
        1 => {
            let witness = Hash::decode(reader)?;
            let digest = Hash::decode(reader)?;
            let valid = match value {
                Some(value) => {
                    witness == key && h(HashContext::StateValue, value.as_slice()) == digest
                }
                None => {
                    witness != key
                        && (0..siblings.len()).all(|depth| bit(&witness, depth) == bit(&key, depth))
                }
            };
            if !valid {
                return Err(Error::invalid("test sparse terminal binding"));
            }
            h(HashContext::StateLeaf, &[witness, digest].concat())
        }
        _ => return Err(Error::invalid("test sparse terminal tag")),
    };
    for (depth, &sibling) in siblings.iter().enumerate().rev() {
        let children = if bit(&key, depth) {
            [sibling, node]
        } else {
            [node, sibling]
        };
        node = h(HashContext::StateNode, &children.concat());
    }
    if node != root {
        return Err(Error::invalid("test sparse proof root"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_columns_reject_a_rehashed_adjacent_history() {
        use nacre_codec::exam::{QUOTAS, Row};
        use nacre_rules::outcome::{Plan, Registry};
        let registry = Registry::new(
            Registry::launch()
                .families()
                .iter()
                .map(|&family| nacre_rules::outcome::Family {
                    enabled: true,
                    ..family
                })
                .collect(),
        )
        .unwrap();
        let schedule = Plan::new(&registry, 1, vec![0; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        assert_eq!(schedule.rows(), 2104);
        let rows: Vec<_> = QUOTAS
            .into_iter()
            .enumerate()
            .flat_map(|(kind, quota)| {
                (0..quota).map(move |i| Row {
                    kind: kind as u8,
                    i,
                    family: [0; 32],
                    problem: [0; 32],
                    start: 0,
                })
            })
            .collect();
        let draw = NodeDraw {
            id: [4; 32],
            receipt: DrawReceipt {
                seed: [0; 32],
                pool: [1; 32],
                rows: nacre_codec::List::new(rows).unwrap(),
            },
            ordinals: (0..1544).collect(),
            schedule: Some(schedule),
            margins: [0; 3],
            floor: 4295,
        };
        let panels = [
            NodePanel {
                draw: draw.id,
                before: [10; 32],
                after: [11; 32],
                rows: 2104,
                claim: PanelClaim::Regular {
                    quality: 10_000,
                    gain: 10_000,
                    signals: 0,
                },
            },
            NodePanel {
                draw: draw.id,
                before: [11; 32],
                after: [12; 32],
                rows: 2104,
                claim: PanelClaim::Regular {
                    quality: 0,
                    gain: 4295,
                    signals: 0,
                },
            },
        ];
        let trace = NodeTrace {
            files: vec![crate::NodeFile {
                parent: None,
                blocks: Vec::new(),
                records: BTreeMap::new(),
            }],
        };
        let vector: Value = serde_json::from_str(include_str!(
            "../../../reference/traces-node/wire/active-proof-inputs.json"
        ))
        .unwrap();
        let wire = crate::decode_hex(vector["header"].as_str().unwrap(), 591).unwrap();
        let mut header = Header::read_node(&wire).unwrap();
        header.bond = 1;
        header.item_count = 4208;
        let build = |changed| {
            let mut list = VarU64(4208).encode_to_vec();
            let mut ids = Vec::new();
            for (index, panel) in panels.iter().enumerate() {
                let comparison = index as u64 + 1;
                for position in 0..2104 {
                    let (kind, ordinal, _) = draw.item(position).unwrap();
                    let offset = list.len();
                    comparison.encode(&mut list);
                    position.encode(&mut list);
                    kind.encode(&mut list);
                    ordinal.encode(&mut list);
                    for side in 0..2 {
                        let value = if index == 0 && side == 0 && kind < 7 {
                            1_280_000
                        } else {
                            0
                        };
                        (value as u64).encode(&mut list);
                        match kind {
                            9 | 15 => list.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0]),
                            16 => {
                                list.push(2);
                                list.extend_from_slice(&[0; 16]);
                            }
                            _ => list.push(0),
                        }
                    }
                    if kind >= 17 {
                        for side in 0..2 {
                            let token =
                                u32::from(changed && index == 1 && side == 0 && position == 1544);
                            list.push(2);
                            token.encode(&mut list);
                            154_820u32.encode(&mut list);
                        }
                    }
                    let mut raw = vec![3, 0];
                    raw.extend_from_slice(&panel.draw);
                    raw.extend_from_slice(&panel.before);
                    raw.extend_from_slice(&panel.after);
                    raw.extend_from_slice(&list[offset..]);
                    ids.push(h(HashContext::ExamResult, &raw));
                }
            }
            (list, nacre_codec::merkle_root(&ids))
        };
        let (body, root) = build(false);
        header.item_root = root;
        trace
            .node_columns(0, &header, Some(&draw), &panels, &mut Reader::new(&body))
            .unwrap();
        let (body, root) = build(true);
        assert_ne!(root, header.item_root);
        header.item_root = root;
        let error = trace
            .node_columns(0, &header, Some(&draw), &panels, &mut Reader::new(&body))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("adjacent columns at comparison 2 row 1544"),
            "{error}"
        );
    }

    #[test]
    fn active_proofs_bind_the_python_wires() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../reference/traces-node/wire/active-proof-inputs.json"
        ))
        .unwrap();
        let extract =
            |name: &str| crate::decode_hex(vector[name].as_str().unwrap(), 1_048_576).unwrap();
        let wire = extract("header");
        let signed = extract("signed_tx");
        let tx_length = vector["tx_bytes"].as_u64().unwrap() as usize;
        let receipt = extract("receipt");
        let tx = digest(&vector, "tx_id").unwrap();
        let id = digest(&vector, "block_id").unwrap();
        let header = Header::read_node(&wire).unwrap();
        assert_eq!(header.version, 7);
        let mut witness = vec![1, 0];
        assert_eq!(h(HashContext::Tx, &signed[2..2 + tx_length]), tx);
        witness.extend_from_slice(&signed[2 + tx_length..]);
        let witness = h(HashContext::TxWitness, &witness);
        assert_eq!(h(HashContext::BlockHeader, &wire), id);
        let state = State {
            ledger: [0; 32],
            minimum: 0,
            supply: 0,
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: [0; 32],
        };
        let checked = BTreeMap::from([(
            id,
            CheckedNode {
                header: Some(header),
                wire: &wire,
                state,
                upgrade: UpgradeState::genesis([0; 32]),
                model: [0; 32],
                chainwork: 8,
                reset: 0,
                last_transition: 0,
                panels: Vec::new(),
                transactions: vec![NodeTx {
                    signed: &signed,
                    tx,
                    witness,
                    receipt: &receipt,
                    burns: 0,
                }],
            },
        )]);
        let make = |kind: &str, tag: HashContext, prefix: &[u8], bytes: &[u8]| {
            Record::authenticate_node(crate::RawRecord {
                kind: kind.to_owned(),
                tag: tag.as_str().to_owned(),
                id: hex(&h(tag, &[prefix, bytes].concat())),
                nbe: hex(bytes),
                prefix: hex(prefix),
                skip: 0,
                inputs: crate::Metadata(BTreeMap::new()),
            })
        };
        let header = make("BlockHeader", HashContext::BlockHeader, &[], &wire).unwrap();
        let trace = NodeTrace {
            files: vec![crate::NodeFile {
                parent: None,
                blocks: Vec::new(),
                records: BTreeMap::from([(("BlockHeader".to_owned(), id), header)]),
            }],
        };
        let pins = NodePins {
            source_revision: [0; 32],
            genesis: [0; 32],
            activation: None,
            files: &[],
        };
        let path = ListProof::new(0, 1, Vec::new()).unwrap().encode_to_vec();
        let tx_proof = [&[3, 0][..], &id, &signed, &path, &path].concat();
        let receipt_proof = [&[3, 0][..], &tx_proof, &receipt, &path].concat();
        for (kind, tag, raw) in [
            ("TxProof", 67, tx_proof),
            ("ReceiptProof", 55, receipt_proof.clone()),
        ] {
            let item = make(kind, HashContext::TransportObject, &[1, 0, tag], &raw).unwrap();
            trace
                .verify_node_evidence(0, &item, &checked, &pins)
                .unwrap();
        }
        let mut wrong = receipt_proof;
        wrong[2] = 2;
        assert!(
            make(
                "ReceiptProof",
                HashContext::TransportObject,
                &[1, 0, 55],
                &wrong
            )
            .unwrap_err()
            .to_string()
            .contains("mixed ReceiptProof")
        );
        wrong[2] = 3;
        let receipt_start = wrong.len() - path.len() - receipt.len();
        wrong[receipt_start + 36] ^= 1;
        let wrong = make(
            "ReceiptProof",
            HashContext::TransportObject,
            &[1, 0, 55],
            &wrong,
        )
        .unwrap();
        assert!(
            trace
                .verify_node_evidence(0, &wrong, &checked, &pins)
                .unwrap_err()
                .to_string()
                .contains("receipt path")
        );
    }

    #[test]
    fn wide_chainwork_is_exact_in_summaries_and_checked_on_extension() {
        let value: crate::metadata::Metadata = serde_json::from_str(
            r#"{"nested":{"chainwork":340282366920938463463374607431768211455}}"#,
        )
        .unwrap();
        assert_eq!(amount(&value.0["nested"], "chainwork").unwrap(), u128::MAX);
        assert!(extend_chainwork(u128::MAX, 1).is_err());
        assert_eq!(
            extend_chainwork(u128::from(u64::MAX), 1).unwrap(),
            1u128 << 64
        );
        assert!(amount(&json!({"chainwork":"18446744073709551616"}), "chainwork").is_err());
        assert!(amount(&json!({"chainwork":-1}), "chainwork").is_err());
        assert!(amount(&json!({"chainwork":1.0}), "chainwork").is_err());
        assert!(
            serde_json::from_str::<crate::metadata::Metadata>(
                r#"{"nested":{"chainwork":{"$nacre::u128":"18446744073709551616"}}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<crate::metadata::Metadata>(
                r#"{"nested":{"chainwork":340282366920938463463374607431768211456}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn intermediate_commitments_and_scored_expectations_are_checked() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = crate::fixture_dir(root);
        let traces = Traces::load_records(&dir).unwrap();
        let archive = traces.archive();
        let landing = traces.height(Stage::MainOne) as usize;
        traces.verify_histories().unwrap();
        let other = traces.block(Stage::MainOne, 1).unwrap().summary.clone();
        let scored = traces
            .block(Stage::MainOne, landing as u64)
            .unwrap()
            .summary
            .clone();
        for (height, path, value) in [
            (3, "/chainwork", json!(16)),
            (4, "/model", scored["model"].clone()),
            (5, "/body", other["body"].clone()),
            (5, "/state", other["state"].clone()),
            (6, "/trial/s", json!(0)),
            (7, "/undo/chainwork", json!(0)),
            (8, "/proofs/ancestry", other["proofs"]["ancestry"].clone()),
            (
                8,
                "/proofs/balances/0",
                other["proofs"]["balances"][0].clone(),
            ),
            (landing, "/settlement/payout/pay/0", json!(0)),
            (landing, "/scoring/budget", json!(12_600_000_000_000_000u64)),
            (landing, "/scoring/comparison/se", json!(0)),
            (landing, "/improvement/ignored/0/height", json!(1)),
            (landing, "/negative/5/upheld", json!(false)),
            (landing, "/negative/6/work", json!(0)),
            (landing, "/malformed/dispute", json!("00")),
        ] {
            let stage = Stage::MainOne;
            let height = height as u64;
            let original = traces.block(stage, height).unwrap();
            let undo = &original.summary["undo"];
            let parent_state = digest(undo, "parent_state").unwrap();
            let ids = (0..height)
                .map(|h| traces.release_at(stage, h).unwrap().block_id)
                .collect();
            let mut parent = Progress {
                id: original.parent,
                state: State::decode_exact(
                    traces.get(stage, "State", &parent_state).unwrap().wire(),
                )
                .unwrap(),
                model: digest(undo, "model").unwrap(),
                work: amount(undo, "chainwork").unwrap(),
                ids,
                reset: number(undo, "reset").unwrap(),
                improvements: number(undo, "improvements").unwrap(),
                target: number(undo, "last_target").unwrap(),
            };
            let mut row = original.summary.clone();
            *row.pointer_mut(path).unwrap() = value;
            let row = Block::parse(archive, row).unwrap();
            assert!(
                traces
                    .verify_block(stage, &row, &traces.genesis().unwrap(), &mut parent, 8)
                    .is_err(),
                "{path} at height {height}"
            );
        }
    }

    #[test]
    fn block_rows_require_typed_links_and_exact_fields() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = crate::fixture_dir(root);
        let archive = Archive::from_revision(crate::source_revision(&dir).unwrap()).unwrap();
        let file = std::fs::read(dir.join(Stage::MainOne.filename())).unwrap();
        let data: Value = serde_json::from_slice(&file).unwrap();
        let last = archive.height(Stage::MainOne) as usize - 1;
        for (index, path, value) in [
            (0, "/parent", json!("ab")),
            (0, "/height", json!("1")),
            (3, "/chainwork", json!(-1)),
            (last, "/improvement", Value::Null),
            (last, "/scoring", json!([])),
            (last, "/proofs", json!({"ancestry": "ab","balances":[]})),
        ] {
            let mut row = data["blocks"][index].clone();
            *row.pointer_mut(path).unwrap() = value;
            assert!(Block::parse(archive, row).is_err(), "{path}");
        }
        for path in [
            "",
            "/inputs",
            "/proofs",
            "/settlement",
            "/model_change",
            "/improvement",
            "/malformed",
        ] {
            let mut row = data["blocks"][last].clone();
            row.pointer_mut(path).unwrap()["unknown"] = json!(1);
            assert!(Block::parse(archive, row).is_err(), "{path}");
        }
    }
}
