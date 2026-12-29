//! Indexed identities derived from the exact transactions executed by replay.

use std::ops::Range;

use nacre_ledger::SignedTx;
use nacre_p2p::gossip::transport_hasher;

use super::*;

pub(super) struct Transaction {
    pub(super) tx_id: Hash,
    pub(super) signed_id: Hash,
    pub(super) receipt_id: Hash,
    pub(super) sender: Hash,
    pub(super) wire: Range<usize>,
    /// The full receipt bytes of the settling profile, as committed by the
    /// receipt root.
    pub(super) receipt: Box<[u8]>,
}

fn locator(kind: u8, wire: &[u8]) -> Hash {
    let mut hash = transport_hasher(kind).expect("history object kind");
    hash.update(wire);
    hash.finalize()
}

/// Index the executed transactions with the receipt bytes the settlement
/// committed, so lookup and proofs use the settled receipt ID of each
/// profile.
pub(super) fn transactions(
    body: &[u8],
    txs: &[SignedTx<'_>],
    receipts: &[Receipt],
    receipt_bytes: Vec<Vec<u8>>,
) -> Result<Arc<[Transaction]>> {
    require(
        txs.len() == receipts.len() && receipts.len() == receipt_bytes.len(),
        "history receipt count",
    )?;
    let mut rows = Vec::new();
    rows.try_reserve_exact(txs.len())
        .map_err(|_| Failure::StagingCapacity("chain history transactions"))?;
    for ((tx, receipt), bytes) in txs.iter().zip(receipts).zip(receipt_bytes) {
        let (tx_id, sender) = tx.identity();
        require(tx_id == receipt.tx_id, "history receipt transaction")?;
        // Body framing borrows the exact signed bytes from this input.
        let start = tx.wire.as_ptr().addr() - body.as_ptr().addr();
        rows.push(Transaction {
            tx_id,
            signed_id: locator(13, tx.wire),
            receipt_id: locator(57, &bytes),
            sender,
            wire: start..start + tx.wire.len(),
            receipt: bytes.into_boxed_slice(),
        });
    }
    Ok(rows.into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HistoryKind {
    Block,
    Tx,
    SignedTx,
    Receipt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HistoryMatch {
    pub height: u64,
    pub kind: HistoryKind,
    pub index: usize,
}

pub struct HistoryTransaction<'a> {
    pub at: At,
    pub sender: Hash,
    pub signed_id: Hash,
    pub receipt_id: Hash,
    pub receipt: &'a Receipt,
    /// The full settled receipt bytes behind `receipt_id`.
    pub receipt_bytes: &'a [u8],
    pub(super) wire: Range<usize>,
    pub(super) inputs: &'a retained::RetainedInputs,
    pub(super) capacity_source: &'a dyn capacity::Source,
}

impl HistoryTransaction<'_> {
    pub fn signed_len(&self) -> usize {
        self.wire.len()
    }

    /// Read the authenticated transaction bytes from the committed journal.
    pub fn signed(&self) -> Result<Vec<u8>> {
        self.inputs
            .load_body_range(&self.at.block_id, self.wire.clone(), self.capacity_source)
    }
}

pub(super) struct Index {
    objects: BTreeMap<Hash, Vec<HistoryMatch>>,
    views: BTreeMap<Hash, u64>,
    /// Attached blocks by the account that received their block pay.
    paid: BTreeMap<Hash, u64>,
}

impl Index {
    pub(super) fn new(genesis: Hash) -> Self {
        Self {
            objects: BTreeMap::from([(
                genesis,
                vec![HistoryMatch {
                    height: 0,
                    kind: HistoryKind::Block,
                    index: 0,
                }],
            )]),
            views: BTreeMap::new(),
            paid: BTreeMap::new(),
        }
    }

    pub(super) fn attach<D>(&mut self, state: &Snapshot<D>) {
        for (id, location) in matches(state) {
            self.objects.entry(id).or_default().push(location);
        }
        if let Some(view) = closing_view(state) {
            self.views
                .entry(view.hash())
                .or_insert(state.release.point.height);
        }
        if let Some(account) = paid(state) {
            *self.paid.entry(account).or_default() += 1;
        }
    }

    pub(super) fn detach<D>(&mut self, state: &Snapshot<D>) {
        // Remove a whole suffix from newest to oldest, including all
        // occurrences if the same ID was indexed more than once.
        for (id, location) in matches(state).rev() {
            let rows = self.objects.get_mut(&id).expect("indexed history");
            assert!(rows.pop() == Some(location), "history detach order");
            if rows.is_empty() {
                self.objects.remove(&id);
            }
        }
        if let Some(view) = closing_view(state) {
            let id = view.hash();
            if self.views.get(&id) == Some(&state.release.point.height) {
                self.views.remove(&id);
            }
        }
        if let Some(account) = paid(state) {
            let blocks = self.paid.get_mut(&account).expect("attached block pay");
            *blocks -= 1;
            if *blocks == 0 {
                self.paid.remove(&account);
            }
        }
    }

    /// Attached blocks whose block pay went to `account`.
    pub(super) fn paid(&self, account: Hash) -> u64 {
        self.paid.get(&account).copied().unwrap_or_default()
    }

    pub(super) fn matches(&self, id: Hash, through: u64) -> &[HistoryMatch] {
        let rows = self.objects.get(&id).map_or(&[][..], Vec::as_slice);
        &rows[..rows.partition_point(|row| row.height <= through)]
    }

    pub(super) fn view_height(&self, id: Hash, through: u64) -> Option<u64> {
        self.views
            .get(&id)
            .copied()
            .filter(|&height| height <= through)
    }
}

/// The account that received this block's pay. Genesis pays nobody.
pub(super) fn paid<D>(state: &Snapshot<D>) -> Option<Hash> {
    state
        .wallet_events
        .iter()
        .find(|event| event.kind == nacre_ledger::WalletKind::BlockPay)
        .map(|event| event.account)
}

pub(super) fn closing_view<D>(state: &Snapshot<D>) -> Option<&nacre_exam::View> {
    let start = replay::exam_closing_start(state.release.point.height, &state.rules)?;
    let trial = state.windows.get(&start)?.exam_trial();
    let view = state.trial_exams.get(&start)?.view(trial)?;
    (trial.draw_height == state.release.point.height).then(|| view.view())
}

fn matches<D>(state: &Snapshot<D>) -> impl DoubleEndedIterator<Item = (Hash, HistoryMatch)> {
    use HistoryKind::{Block, Receipt, SignedTx, Tx};

    let height = state.release.point.height;
    let row = move |id, kind, index| {
        (
            id,
            HistoryMatch {
                height,
                kind,
                index,
            },
        )
    };
    std::iter::once(row(state.release.block_id, Block, 0)).chain(
        state
            .history_transactions
            .iter()
            .enumerate()
            .flat_map(move |(i, tx)| {
                [
                    row(tx.tx_id, Tx, i),
                    row(tx.tx_id, Receipt, i),
                    row(tx.signed_id, SignedTx, i),
                    row(tx.receipt_id, Receipt, i),
                ]
            }),
    )
}
