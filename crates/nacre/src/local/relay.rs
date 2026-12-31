//! Relay of pending signed items between nodes (11 §2.2).
//!
//! A node announces every signed transaction, training commitment and
//! training opening it holds that is not yet on its selected branch with a
//! kind 74 inventory to each peer whose Hello advertises the kind. A
//! receiver fetches an unknown item by Get, checks it against its own
//! checked selected branch and only then keeps and forwards it. Every new
//! head checks the whole pool again, so an included, expired or
//! reorganized item leaves. The pool is bounded per peer and in total and
//! evicts by lowest fee per byte, then oldest. Nothing survives a restart:
//! local items are read again from their durable queues and checked anew.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nacre_codec::{BoundedBytes, Decode, Encode, Hash, HashContext, Reader, h};
use nacre_order::{
    DelayProof, TrialProof,
    node::{Omission, ReadPin, Select, TransactionOutcome},
};
use nacre_p2p::{
    Data, Get, Inv, Part,
    gossip::{PENDING_BYTES, PENDING_KIND, transport_hasher},
};

use crate::failure::Failure as Startup;

use super::{
    admit::Admission,
    daemon::Node,
    human_tx::{Pending, TxClass, openings, relayable, safety, tx_facts},
    manifest::schema::Code,
    network::Network,
    training_host::{Landing, local_registrations, opening_fields, preview_payout},
};

/// The Hello kind of a pending signed item.
pub(super) const KIND: u8 = PENDING_KIND;
const VERSION: u16 = 1;
/// Signed transaction bytes, as the 13 SignedTx owner bounds them.
const TX_BYTES: usize = 196_608;
/// Signed commitment bytes.
pub(super) const COMMITMENT_BYTES: usize = 1_048_576;
/// Signed opening bytes, as the 9 Reveal owner bounds them.
const REVEAL_BYTES: usize = 262_144;
const OBJECT_BYTES: usize = PENDING_BYTES as usize;

/// Staged items and bytes in total and from one peer (11 Parameters).
pub(super) const TOTAL_ITEMS: usize = 1024;
pub(super) const TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub(super) const PEER_ITEMS: usize = 128;
pub(super) const PEER_BYTES: usize = 16 * 1024 * 1024;
/// Locators refused on the current head. Cleared when the head moves.
const REFUSED: usize = 4096;
/// Peer offers waiting for a fetch. Later ones are dropped: the peer
/// announces again after the next head.
pub(super) const OFFERS: usize = 256;
/// Inventories sent to one peer per tick, below the 128/s InventoryRate.
const ANNOUNCE_STEP: usize = 8;
const TICK: Duration = Duration::from_millis(100);
/// Local queues are read again this often while the head stays.
const LOCAL_EVERY: Duration = Duration::from_secs(2);
/// One part of a fetched item.
const PART_TIMEOUT: Duration = Duration::from_secs(5);
/// A peer that failed to supply an announced item is not asked again for
/// this long.
const BACKOFF: Duration = Duration::from_secs(30);
const BACKOFF_PEERS: usize = 1024;

fn count_bytes(length: u64) -> u64 {
    u64::from((u64::BITS - length.leading_zeros()).div_ceil(7).max(1))
}

fn pending_bytes(fields: &[u64]) -> Result<u64, Code> {
    let length = fields
        .iter()
        .try_fold(3u64, |total, length| total.checked_add(*length));
    length
        .filter(|&length| length <= PENDING_BYTES)
        .ok_or(Code::TooLarge)
}

pub(super) fn commitment_bytes(signed: u64) -> Result<u64, Code> {
    if signed > COMMITMENT_BYTES as u64 {
        return Err(Code::TooLarge);
    }
    pending_bytes(&[count_bytes(signed), signed])
}

/// Count the complete pending opening without allocating its detached bytes.
pub(super) fn opening_bytes(reveal: u64, segments: u64, payload: u64) -> Result<u64, Code> {
    if reveal > REVEAL_BYTES as u64 || payload > PENDING_BYTES {
        return Err(Code::TooLarge);
    }
    let hashes = segments.checked_mul(32).ok_or(Code::TooLarge)?;
    pending_bytes(&[
        count_bytes(reveal),
        reveal,
        3 * 32 + 3 * 8,
        2,
        count_bytes(segments),
        hashes,
        count_bytes(payload),
        payload,
    ])
}

/// One pending signed item: `Pending = v, class:u8, fields` (11 §2.2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Item {
    /// Class 0: a SignedTx.
    Tx(Vec<u8>),
    /// Class 1: a signed training commitment.
    Commitment(Vec<u8>),
    /// Class 2: a signed training opening with the trial proof and edit
    /// payload a producer needs to land it.
    Opening {
        reveal: Vec<u8>,
        proof: TrialProof,
        payload: Vec<u8>,
    },
}

impl Item {
    pub(super) fn encode(&self) -> Result<Vec<u8>, Code> {
        let mut out = VERSION.encode_to_vec();
        match self {
            Self::Tx(raw) => {
                0u8.encode(&mut out);
                bounded::<TX_BYTES>(raw)?.encode(&mut out);
            }
            Self::Commitment(raw) => {
                commitment_bytes(raw.len() as u64)?;
                1u8.encode(&mut out);
                bounded::<COMMITMENT_BYTES>(raw)?.encode(&mut out);
            }
            Self::Opening {
                reveal,
                proof,
                payload,
            } => {
                opening_bytes(
                    reveal.len() as u64,
                    proof.delay.ends().len() as u64,
                    payload.len() as u64,
                )?;
                2u8.encode(&mut out);
                bounded::<REVEAL_BYTES>(reveal)?.encode(&mut out);
                proof.anchor.encode(&mut out);
                proof.start.encode(&mut out);
                proof.trial.encode(&mut out);
                proof.draw_height.encode(&mut out);
                proof.draw_block.encode(&mut out);
                proof.seed.encode(&mut out);
                proof.delay.encode(&mut out);
                bounded::<OBJECT_BYTES>(payload)?.encode(&mut out);
            }
        }
        if out.len() > OBJECT_BYTES {
            return Err(Code::TooLarge);
        }
        Ok(out)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, nacre_codec::Error> {
        if bytes.len() > OBJECT_BYTES {
            return Err(nacre_codec::Error::InvalidValue("pending item length"));
        }
        let mut reader = Reader::new(bytes);
        let version = u16::decode(&mut reader)?;
        if version != VERSION {
            return Err(nacre_codec::Error::UnsupportedVersion {
                expected: VERSION,
                actual: version,
            });
        }
        let item = match u8::decode(&mut reader)? {
            0 => Self::Tx(BoundedBytes::<TX_BYTES>::decode(&mut reader)?.into_inner()),
            1 => Self::Commitment(
                BoundedBytes::<COMMITMENT_BYTES>::decode(&mut reader)?.into_inner(),
            ),
            2 => {
                let reveal = BoundedBytes::<REVEAL_BYTES>::decode(&mut reader)?.into_inner();
                let proof = TrialProof {
                    anchor: Hash::decode(&mut reader)?,
                    start: u64::decode(&mut reader)?,
                    trial: u64::decode(&mut reader)?,
                    draw_height: u64::decode(&mut reader)?,
                    draw_block: Hash::decode(&mut reader)?,
                    seed: Hash::decode(&mut reader)?,
                    delay: DelayProof::decode(&mut reader)?,
                };
                let payload = BoundedBytes::<OBJECT_BYTES>::decode(&mut reader)?.into_inner();
                Self::Opening {
                    reveal,
                    proof,
                    payload,
                }
            }
            tag => return Err(nacre_codec::Error::UnknownEnumTag(tag)),
        };
        if reader.remaining() != 0 {
            return Err(nacre_codec::Error::TrailingBytes(reader.remaining()));
        }
        Ok(item)
    }

    /// The owner ID that deduplicates the item: the Tx ID, the signed
    /// commitment ID or the opening ID.
    fn owner(&self, pin: &ReadPin<'_>) -> Option<Hash> {
        match self {
            Self::Tx(raw) => tx_facts(raw, pin).ok().map(|facts| facts.id),
            Self::Commitment(raw) => Some(h(HashContext::Commit, raw)),
            Self::Opening { reveal, .. } => Some(h(HashContext::Reveal, reveal)),
        }
    }
}

fn bounded<const MAX: usize>(raw: &[u8]) -> Result<BoundedBytes<MAX>, Code> {
    BoundedBytes::new(raw.to_vec()).map_err(|_| Code::TooLarge)
}

/// The transport locator of an encoded item: `H("transport-object",
/// NBE(v, 74) || bytes)`.
pub(super) fn locator(bytes: &[u8]) -> Hash {
    let mut hasher = transport_hasher(KIND).expect("pending items use a transport locator");
    hasher.update(bytes);
    hasher.finalize()
}

/// What the branch check decided for one item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Meta {
    Tx {
        class: TxClass,
        valid_until: u64,
    },
    Commitment,
    /// An opening that lands at this height.
    Opening {
        landing: u64,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Verdict {
    Keep {
        owner: Hash,
        meta: Meta,
        tip: u128,
    },
    /// Not valid now: included, expired, out of its window, or omitted by
    /// the preview. No fault is implied.
    Drop,
    /// The copy is malformed under the checked branch: the sender's fault.
    Invalid,
}

struct Entry {
    owner: Hash,
    bytes: Vec<u8>,
    meta: Meta,
    tip: u128,
    /// The peer that supplied the item, none for a local item.
    source: Option<Hash>,
    order: u64,
    /// Peers this item was announced to since the head last moved.
    announced: BTreeSet<Hash>,
    /// A local item announced to at least one peer.
    sent: bool,
    /// The parent a relayed opening was last handed to the producer on.
    tried: Option<Hash>,
}

impl Entry {
    /// Ranks lower when its fee per byte is lower, then when older.
    fn below(&self, other: &Self) -> bool {
        let mine = self.tip.saturating_mul(other.bytes.len() as u128);
        let theirs = other.tip.saturating_mul(self.bytes.len() as u128);
        mine < theirs || (mine == theirs && self.order < other.order)
    }
}

/// Counts for `node/status` (13 RelayStatus).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Counts {
    /// Local items announced to a peer and not yet included.
    pub(super) sent: u64,
    /// Local items included on the selected branch since the node started.
    pub(super) included: u64,
    /// Items from peers held for inclusion.
    pub(super) relayed: u64,
}

/// The relayed items the producer tries next to its own, by class.
#[derive(Default)]
pub(in crate::local) struct Relayed {
    pub(in crate::local) claims: Vec<Vec<u8>>,
    pub(in crate::local) exams: Vec<Vec<u8>>,
    pub(in crate::local) payments: Vec<Vec<u8>>,
    pub(in crate::local) registrations: Vec<(Hash, Vec<u8>)>,
}

/// Why an item was not staged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    Duplicate,
    /// The caps are full of items that rank above it.
    Full,
}

/// The bounded staging of pending signed items.
#[derive(Default)]
pub(super) struct Pool {
    entries: BTreeMap<Hash, Entry>,
    owners: HashMap<Hash, Hash>,
    refused: VecDeque<Hash>,
    refused_set: HashSet<Hash>,
    bytes: usize,
    sequence: u64,
    included: u64,
    /// The head block this pool was last checked against.
    checked: Option<Hash>,
    /// The transport child generation the announcement sets belong to.
    generation: u64,
    /// Encoded class 0 items this process originates for its own external
    /// sender, as the sender last published them. They travel as local
    /// items: checked on every head and announced to every relay peer.
    origin: Vec<Vec<u8>>,
}

impl Pool {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(super) fn contains(&self, locator: &Hash) -> bool {
        self.entries.contains_key(locator)
    }

    /// Staged bytes in total.
    #[cfg(test)]
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    fn holds_owner(&self, owner: &Hash) -> bool {
        self.owners.contains_key(owner)
    }

    /// Whether `locator` is staged or was refused on the current head.
    pub(super) fn known(&self, locator: &Hash) -> bool {
        self.entries.contains_key(locator) || self.refused_set.contains(locator)
    }

    fn refuse(&mut self, locator: Hash) {
        if self.refused_set.insert(locator) {
            self.refused.push_back(locator);
            while self.refused.len() > REFUSED {
                if let Some(old) = self.refused.pop_front() {
                    self.refused_set.remove(&old);
                }
            }
        }
    }

    /// Stage a checked item, evicting lower-ranked items from the same
    /// peer and then from the whole pool when a cap is reached.
    pub(super) fn insert(
        &mut self,
        bytes: Vec<u8>,
        verdict: (Hash, Meta, u128),
        source: Option<Hash>,
    ) -> Result<Hash, Refusal> {
        let (owner, meta, tip) = verdict;
        let locator = locator(&bytes);
        if self.entries.contains_key(&locator) || self.owners.contains_key(&owner) {
            return Err(Refusal::Duplicate);
        }
        self.sequence += 1;
        let mut entry = Entry {
            owner,
            bytes,
            meta,
            tip,
            source,
            order: self.sequence,
            announced: BTreeSet::new(),
            sent: false,
            tried: None,
        };
        if let Some(peer) = source {
            // Never announce an item back to the peer that supplied it.
            entry.announced.insert(peer);
            self.make_room(&entry, Some(peer), PEER_ITEMS, PEER_BYTES)?;
        }
        self.make_room(&entry, None, TOTAL_ITEMS, TOTAL_BYTES)?;
        self.bytes += entry.bytes.len();
        self.owners.insert(owner, locator);
        self.entries.insert(locator, entry);
        Ok(locator)
    }

    /// Evict the lowest-ranked items in scope until `entry` fits, unless it
    /// ranks lowest itself. Nothing is evicted when it would not fit.
    fn make_room(
        &mut self,
        entry: &Entry,
        peer: Option<Hash>,
        items: usize,
        bytes: usize,
    ) -> Result<(), Refusal> {
        let in_scope = |candidate: &Entry| peer.is_none() || candidate.source == peer;
        let (mut count, mut used) = (0, 0);
        let mut ranked: Vec<(&Hash, &Entry)> = Vec::new();
        for (locator, candidate) in &self.entries {
            if in_scope(candidate) {
                count += 1;
                used += candidate.bytes.len();
                ranked.push((locator, candidate));
            }
        }
        ranked.sort_by(|(_, a), (_, b)| {
            if a.below(b) {
                std::cmp::Ordering::Less
            } else if b.below(a) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });
        let mut evict = Vec::new();
        for (locator, candidate) in ranked {
            if count < items && used + entry.bytes.len() <= bytes {
                break;
            }
            if !candidate.below(entry) {
                return Err(Refusal::Full);
            }
            count -= 1;
            used -= candidate.bytes.len();
            evict.push(*locator);
        }
        if count >= items || used + entry.bytes.len() > bytes {
            return Err(Refusal::Full);
        }
        for locator in evict {
            self.remove(&locator);
        }
        Ok(())
    }

    /// Remove the local items whose owner IDs are not `current`.
    fn retain_local(&mut self, current: &HashSet<Hash>) {
        let stale: Vec<Hash> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.source.is_none() && !current.contains(&entry.owner))
            .map(|(locator, _)| *locator)
            .collect();
        for locator in stale {
            self.remove(&locator);
        }
    }

    fn remove(&mut self, locator: &Hash) -> Option<Entry> {
        let entry = self.entries.remove(locator)?;
        self.owners.remove(&entry.owner);
        self.bytes -= entry.bytes.len();
        Some(entry)
    }

    /// One part of a staged item for a peer's Get, or absent.
    pub(super) fn copy(&self, get: Get) -> Option<Data> {
        let raw = &self.entries.get(&get.id)?.bytes;
        let rest = raw
            .get(usize::try_from(get.offset).ok()?..)
            .filter(|rest| !rest.is_empty())?;
        let data = Data {
            get,
            total: raw.len() as u64,
            content: Some(Part::new(rest[..rest.len().min(get.length as usize)].to_vec()).ok()?),
        };
        data.check().ok()?;
        Some(data)
    }

    pub(super) fn counts(&self) -> Counts {
        let mut counts = Counts {
            included: self.included,
            ..Counts::default()
        };
        for entry in self.entries.values() {
            match entry.source {
                None if entry.sent => counts.sent += 1,
                None => {}
                Some(_) => counts.relayed += 1,
            }
        }
        counts
    }

    /// The relayed transactions and commitments current at `next`.
    pub(in crate::local) fn relayed(&self, next: u64) -> Relayed {
        let mut relayed = Relayed::default();
        let mut ordered: Vec<&Entry> = self
            .entries
            .values()
            .filter(|entry| entry.source.is_some())
            .collect();
        ordered.sort_by_key(|entry| entry.order);
        for entry in ordered {
            let Ok(item) = Item::decode(&entry.bytes) else {
                continue;
            };
            match (entry.meta, item) {
                (Meta::Tx { class, valid_until }, Item::Tx(raw)) if valid_until >= next => {
                    match class {
                        TxClass::Claim if valid_until == next => relayed.claims.push(raw),
                        TxClass::Claim => {}
                        TxClass::Exam => relayed.exams.push(raw),
                        TxClass::Payment => relayed.payments.push(raw),
                    }
                }
                (Meta::Commitment, Item::Commitment(raw)) => {
                    relayed.registrations.push((entry.owner, raw));
                }
                _ => {}
            }
        }
        relayed
    }

    /// The relayed openings that land at `next` and were not yet handed to
    /// a producer on `parent`. Scoring one is costly, so each is tried once
    /// per parent.
    pub(in crate::local) fn openings(&mut self, parent: Hash, next: u64) -> Vec<Landing> {
        let mut landings = Vec::new();
        for entry in self.entries.values_mut() {
            if entry.source.is_none()
                || entry.meta != (Meta::Opening { landing: next })
                || entry.tried == Some(parent)
            {
                continue;
            }
            let Ok(Item::Opening {
                reveal,
                proof,
                payload,
            }) = Item::decode(&entry.bytes)
            else {
                continue;
            };
            entry.tried = Some(parent);
            landings.push(Landing {
                principal: String::new(),
                proof,
                signed: reveal,
                payloads: BTreeMap::from([(h(HashContext::EditPayload, &payload), payload)]),
                memory: None,
            });
        }
        landings
    }

    /// Forget every announcement and refusal: a new head or a new child
    /// makes each item worth announcing and fetching once more.
    fn reset_rounds(&mut self) {
        self.refused.clear();
        self.refused_set.clear();
        for entry in self.entries.values_mut() {
            entry.announced.clear();
            if let Some(peer) = entry.source {
                entry.announced.insert(peer);
            }
        }
    }

    /// Up to `step` inventories for `peer` not yet announced to it, oldest
    /// first. Each returned item counts as announced.
    pub(super) fn announce(&mut self, peer: Hash, step: usize) -> Vec<(Hash, u64)> {
        let mut due: Vec<(&Hash, &mut Entry)> = self
            .entries
            .iter_mut()
            .filter(|(_, entry)| !entry.announced.contains(&peer))
            .collect();
        due.sort_by_key(|(_, entry)| entry.order);
        due.into_iter()
            .take(step)
            .map(|(locator, entry)| {
                entry.announced.insert(peer);
                if entry.source.is_none() {
                    entry.sent = true;
                }
                (*locator, entry.bytes.len() as u64)
            })
            .collect()
    }
}

/// Check one item against the selected branch at `pin`. `others` are the
/// staged transactions the item must fit after under the consensus order.
pub(super) fn check(node: &Node, pin: &ReadPin<'_>, item: &Item, others: &[&[u8]]) -> Verdict {
    let at = pin.at();
    let next = at.height.saturating_add(1);
    match item {
        Item::Tx(raw) => {
            let Ok(facts) = tx_facts(raw, pin) else {
                return Verdict::Invalid;
            };
            // Node-local upgrade policy: a paused node neither stages nor
            // forwards exam posts. Blocks carrying them still validate.
            if !super::exam_pause::carries(super::exam_pause::paused(), facts.class) {
                return Verdict::Drop;
            }
            if facts.domain != (at.network, at.fork)
                || facts.valid_until < next
                || !pin.history_matches(facts.id).is_empty()
            {
                return Verdict::Drop;
            }
            let mut batch = others.to_vec();
            batch.push(raw);
            let Ok(outcome) = preview(node, pin, &batch) else {
                return Verdict::Drop;
            };
            if fits(&outcome, others.len(), facts.id) {
                Verdict::Keep {
                    owner: facts.id,
                    meta: Meta::Tx {
                        class: facts.class,
                        valid_until: facts.valid_until,
                    },
                    tip: facts.tip,
                }
            } else {
                Verdict::Drop
            }
        }
        Item::Commitment(raw) => {
            let id = h(HashContext::Commit, raw);
            if pin.registration(id, &mut 16).is_ok() {
                return Verdict::Drop;
            }
            let Ok(time) = pin.next_training_block_time() else {
                return Verdict::Drop;
            };
            match node.0.prepare_registration_block_with_budget(
                pin.snapshot(),
                preview_payout(node),
                time,
                [raw.as_slice()],
                1,
                raw.len(),
            ) {
                Ok((_, _, _, registered)) if registered.contains(&id) => Verdict::Keep {
                    owner: id,
                    meta: Meta::Commitment,
                    tip: 0,
                },
                _ => Verdict::Drop,
            }
        }
        Item::Opening {
            reveal,
            proof,
            payload,
        } => {
            let Ok((commit, payload_id, start)) = opening_fields(pin, reveal) else {
                return Verdict::Invalid;
            };
            if h(HashContext::EditPayload, payload) != payload_id || proof.start != start {
                return Verdict::Invalid;
            }
            if pin.registration(commit, &mut 16).is_err() {
                return Verdict::Drop;
            }
            match pin.trial(start) {
                Ok(trial) if trial.heights.b >= next => Verdict::Keep {
                    owner: h(HashContext::Reveal, reveal),
                    meta: Meta::Opening {
                        landing: trial.heights.b,
                    },
                    tip: 0,
                },
                _ => Verdict::Drop,
            }
        }
    }
}

/// Whether the transaction at `position` is included or only waits for
/// room in a later block.
fn fits(outcome: &TransactionOutcome, position: usize, id: Hash) -> bool {
    outcome.included.contains(&id)
        || outcome
            .omitted
            .iter()
            .any(|&(at, reason)| at == position && reason == Omission::Capacity)
}

fn preview(node: &Node, pin: &ReadPin<'_>, batch: &[&[u8]]) -> Result<TransactionOutcome, ()> {
    let time = pin.next_training_block_time().map_err(drop)?;
    node.0
        .prepare_transaction_block(
            pin.snapshot(),
            preview_payout(node),
            time,
            [],
            batch.iter().copied(),
        )
        .map(|template| template.transactions)
        .map_err(drop)
}

/// Check the whole pool again on a new head. An included local item is
/// counted. A failed preview leaves the pool for the next round.
fn recheck(node: &Node, pin: &ReadPin<'_>, pool: &mut Pool) {
    let head = pin.at().block_id;
    if pool.checked == Some(head) {
        return;
    }
    let mut txs: Vec<(Hash, Vec<u8>)> = Vec::new();
    let mut others: Vec<(Hash, Item)> = Vec::new();
    for (locator, entry) in &pool.entries {
        match Item::decode(&entry.bytes) {
            Ok(Item::Tx(raw)) => txs.push((*locator, raw)),
            Ok(item) => others.push((*locator, item)),
            Err(_) => others.push((*locator, Item::Tx(Vec::new()))),
        }
    }
    let mut gone = Vec::new();
    if !txs.is_empty() {
        let batch: Vec<&[u8]> = txs.iter().map(|(_, raw)| raw.as_slice()).collect();
        let Ok(outcome) = preview(node, pin, &batch) else {
            return;
        };
        for (position, (locator, raw)) in txs.iter().enumerate() {
            let at = pin.at();
            let current = tx_facts(raw, pin).is_ok_and(|facts| {
                facts.valid_until > at.height
                    && pin.history_matches(facts.id).is_empty()
                    && fits(&outcome, position, facts.id)
            });
            if !current {
                let included =
                    tx_facts(raw, pin).is_ok_and(|facts| !pin.history_matches(facts.id).is_empty());
                gone.push((*locator, included));
            }
        }
    }
    for (locator, item) in others {
        let included = match &item {
            Item::Commitment(raw) => pin
                .registration(h(HashContext::Commit, raw), &mut 16)
                .is_ok(),
            _ => false,
        };
        if !matches!(check(node, pin, &item, &[]), Verdict::Keep { .. }) {
            gone.push((locator, included));
        }
    }
    for (locator, included) in gone {
        if let Some(entry) = pool.remove(&locator)
            && included
            && entry.source.is_none()
        {
            pool.included += 1;
        }
    }
    pool.reset_rounds();
    pool.checked = Some(head);
}

/// This node's own signed items that are current on `pin`. An opening is
/// released on its landing parent, so every round reads the openings too.
fn local_items(node: &Node, pin: &ReadPin<'_>) -> Vec<Item> {
    let next = pin.at().height.saturating_add(1);
    let mut items: Vec<Item> = relayable(&node.2, pin)
        .unwrap_or_default()
        .into_iter()
        .map(Item::Tx)
        .collect();
    // Exam and safety openings signed at review wait in the obligations
    // store until their window opens; once released they travel like any
    // other signed transaction, so a node that wins no block still lands them.
    let mut released = Pending {
        claim: None,
        payments: Vec::new(),
        exams: Vec::new(),
    };
    if openings::release(&node.0, pin, &node.5, &mut released).is_ok() {
        items.extend(
            released
                .exams
                .into_iter()
                .chain(released.payments)
                .map(Item::Tx),
        );
    }
    let registrations = local_registrations(node, pin, next)
        .unwrap_or_default()
        .into_iter()
        .chain(safety::training::pending(&node.2, pin).unwrap_or_default());
    items.extend(registrations.map(|(_, signed)| Item::Commitment(signed)));
    for landing in Landing::local(node, next, true).unwrap_or_default() {
        let Some(payload) = landing.payloads.into_values().next() else {
            continue;
        };
        items.push(Item::Opening {
            reveal: landing.signed,
            proof: landing.proof,
            payload,
        });
    }
    items
}

/// One relay round on the node: check the pool on a new head, then stage
/// the local items it does not hold yet. A local item that left its
/// durable queue, as a reviewed filing whose parent moved does, leaves the
/// pool too. Returns whether the head moved.
pub(super) fn refresh(node: &Node, network: &Network, local: bool) -> bool {
    let Ok(pin) = node.0.read(Select::Head) else {
        return false;
    };
    let head = pin.at().block_id;
    let mut pool = network.relay_pool();
    let moved = pool.checked != Some(head);
    recheck(node, &pin, &mut pool);
    if pool.checked != Some(head) || !(local || moved) {
        return moved;
    }
    let originated = pool
        .origin
        .iter()
        .filter_map(|bytes| Item::decode(bytes).ok());
    let items: Vec<(Hash, Item)> = local_items(node, &pin)
        .into_iter()
        .chain(originated.collect::<Vec<_>>())
        .filter_map(|item| Some((item.owner(&pin)?, item)))
        .collect();
    let current: HashSet<Hash> = items.iter().map(|(owner, _)| *owner).collect();
    pool.retain_local(&current);
    for (owner, item) in items {
        if pool.holds_owner(&owner) {
            continue;
        }
        let Ok(bytes) = item.encode() else {
            continue;
        };
        let locator = locator(&bytes);
        if pool.known(&locator) {
            continue;
        }
        let staged = staged_txs(&pool);
        let others: Vec<&[u8]> = staged.iter().map(Vec::as_slice).collect();
        match check(node, &pin, &item, &others) {
            Verdict::Keep { owner, meta, tip } => {
                if pool.insert(bytes, (owner, meta, tip), None).is_err() {
                    pool.refuse(locator);
                }
            }
            Verdict::Drop | Verdict::Invalid => pool.refuse(locator),
        }
    }
    moved
}

/// Replace the items this process originates for its own external sender
/// with `items`, the encoded pending items it published on the current
/// head. Only class 0 signed transactions are accepted; they enter the
/// pool on the next refresh under the same checks as every local item,
/// and an item the sender no longer publishes leaves it then.
pub(super) fn originate(network: &Network, items: Vec<Vec<u8>>) -> Result<(), Code> {
    if items
        .iter()
        .any(|bytes| !matches!(Item::decode(bytes), Ok(Item::Tx(_))))
    {
        return Err(Code::InvalidArgument);
    }
    network.relay_pool().origin = items;
    Ok(())
}

fn staged_txs(pool: &Pool) -> Vec<Vec<u8>> {
    let mut staged: Vec<&Entry> = pool
        .entries
        .values()
        .filter(|entry| matches!(entry.meta, Meta::Tx { .. }))
        .collect();
    staged.sort_by_key(|entry| entry.order);
    staged
        .into_iter()
        .filter_map(|entry| match Item::decode(&entry.bytes) {
            Ok(Item::Tx(raw)) => Some(raw),
            _ => None,
        })
        .collect()
}

/// The outcome of one offered item.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Offered {
    Staged,
    Known,
    Dropped,
    /// The copy was malformed: its peer is scored down.
    Invalid,
    /// The peer did not supply it.
    Absent,
}

/// Fetch, check and stage one item a peer announced. The fetch runs with
/// no lock held. The check takes the writer only for its read.
pub(super) fn offer(
    admission: &Admission<Node>,
    network: &Network,
    peer: Hash,
    inv: Inv,
) -> Offered {
    if inv.kind != KIND || network.relay_pool().known(&inv.id) {
        return Offered::Known;
    }
    let bytes = match network.fetch_pending(peer, inv, PART_TIMEOUT) {
        Ok(bytes) => bytes,
        Err(Fetch::Absent) => return Offered::Absent,
        Err(Fetch::Invalid) => {
            network.invalid_copy(peer);
            return Offered::Invalid;
        }
    };
    let Ok(item) = Item::decode(&bytes) else {
        network.relay_pool().refuse(inv.id);
        network.invalid_copy(peer);
        return Offered::Invalid;
    };
    let result = admission.update(|_, node| {
        let pin = node.0.read(Select::Head).ok()?;
        let mut pool = network.relay_pool();
        recheck(node, &pin, &mut pool);
        if pool.known(&inv.id) {
            return Some(Offered::Known);
        }
        let staged = staged_txs(&pool);
        let others: Vec<&[u8]> = staged.iter().map(Vec::as_slice).collect();
        Some(match check(node, &pin, &item, &others) {
            Verdict::Keep { owner, meta, tip } => {
                match pool.insert(bytes, (owner, meta, tip), Some(peer)) {
                    Ok(_) => Offered::Staged,
                    Err(_) => {
                        pool.refuse(inv.id);
                        Offered::Dropped
                    }
                }
            }
            Verdict::Drop => {
                pool.refuse(inv.id);
                Offered::Dropped
            }
            Verdict::Invalid => {
                pool.refuse(inv.id);
                Offered::Invalid
            }
        })
    });
    let outcome = result.ok().flatten().unwrap_or(Offered::Dropped);
    if outcome == Offered::Invalid {
        network.invalid_copy(peer);
    }
    outcome
}

/// Why a fetch returned no item.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Fetch {
    /// Absent, timed out or the peer is gone.
    Absent,
    /// The bytes do not match the announced locator or length.
    Invalid,
}

/// Announce the pool to every relay peer, a few inventories per peer.
pub(super) fn announce(network: &Network) {
    let (generation, peers) = network.relay_peers();
    let mut pool = network.relay_pool();
    if pool.generation != generation {
        pool.generation = generation;
        pool.reset_rounds();
    }
    for peer in peers {
        for (id, length) in pool.announce(peer, ANNOUNCE_STEP) {
            network.announce_pending(generation, peer, id, length);
        }
    }
}

/// The background relay owner: peer offers, local items and announcements.
pub(super) struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub(super) fn start(
        admission: &Arc<Admission<Node>>,
        network: &Network,
    ) -> Result<Self, Startup> {
        let offers = network.offers();
        let stop = Arc::new(AtomicBool::new(false));
        let (admission, network, flag) =
            (Arc::clone(admission), network.clone(), Arc::clone(&stop));
        let thread = thread::Builder::new()
            .name("nacre-relay".into())
            .spawn(move || run(&admission, &network, &offers, &flag))
            .map_err(|error| Startup::required_io(error, Code::Unavailable))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    pub(super) fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.halt();
    }
}

fn run(
    admission: &Admission<Node>,
    network: &Network,
    offers: &Receiver<(u64, Hash, Inv)>,
    stop: &AtomicBool,
) {
    let mut backoff: HashMap<Hash, Instant> = HashMap::new();
    let mut local = Instant::now()
        .checked_sub(LOCAL_EVERY)
        .unwrap_or_else(Instant::now);
    while !stop.load(Ordering::Acquire) {
        match offers.recv_timeout(TICK) {
            Ok((generation, peer, inv)) => {
                let now = Instant::now();
                backoff.retain(|_, until| *until > now);
                // A peer that did not supply an announced item rests.
                if generation == network.current_generation()
                    && !backoff.contains_key(&peer)
                    && offer(admission, network, peer, inv) == Offered::Absent
                {
                    if backoff.len() >= BACKOFF_PEERS {
                        backoff.clear();
                    }
                    backoff.insert(peer, now + BACKOFF);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let due = local.elapsed() >= LOCAL_EVERY;
        if due {
            local = Instant::now();
        }
        // A closed admission means the daemon is stopping.
        if admission
            .update(|_, node| refresh(node, network, due))
            .is_err()
        {
            return;
        }
        announce(network);
    }
}

#[cfg(test)]
mod tests;
