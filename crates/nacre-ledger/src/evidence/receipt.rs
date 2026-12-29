//! Receipt 2 and the TxProof 4 and ReceiptProof 4 envelopes.

use nacre_codec::{Decode, Encode, Error, Hash, ListProof, Reader, VarU64};

use crate::{AuthorityPolicy, Outcome, PostVerdict, SignedTx};

pub const RECEIPT_VERSION: u16 = 2;
pub const PROOF_VERSION: u16 = 4;

/// The verdict of a completed 59.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SafetyOutcome {
    Negative,
    FirstWin,
    Additional,
    Duplicate,
}

impl SafetyOutcome {
    pub fn code(self) -> u8 {
        match self {
            Self::Negative => 0,
            Self::FirstWin => 1,
            Self::Additional => 2,
            Self::Duplicate => 3,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, Error> {
        Ok(match code {
            0 => Self::Negative,
            1 => Self::FirstWin,
            2 => Self::Additional,
            3 => Self::Duplicate,
            _ => return Err(Error::InvalidValue("safety outcome")),
        })
    }

    /// Every outcome except a negative returns the reporter principal.
    pub fn positive(self) -> bool {
        self != Self::Negative
    }
}

/// Receipt 2. The version 1 fields keep their rules. `safety` is present
/// exactly on a completed 59, which carries empty events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyReceipt {
    pub tx_id: Hash,
    pub outcome: Outcome,
    pub units: u64,
    pub fee_burned: u128,
    pub tip: u128,
    pub safety: Option<SafetyOutcome>,
}

impl SafetyReceipt {
    /// Receipt 2 for an ordinary Tx, ending in an absent safety field.
    pub fn ordinary(receipt: crate::Receipt) -> Self {
        Self {
            tx_id: receipt.tx_id,
            outcome: receipt.outcome,
            units: receipt.units,
            fee_burned: receipt.fee_burned,
            tip: receipt.tip,
            safety: None,
        }
    }

    fn check(&self) -> Result<(), Error> {
        match (self.outcome, self.safety) {
            (Outcome::Success, _) | (_, None) => Ok(()),
            _ => Err(Error::InvalidValue("safety outcome on a failed Tx")),
        }
    }
}

impl Encode for SafetyReceipt {
    fn encode(&self, out: &mut Vec<u8>) {
        RECEIPT_VERSION.encode(out);
        self.tx_id.encode(out);
        let (status, index) = match self.outcome {
            Outcome::Success | Outcome::Opened(_) => (0u8, None),
            Outcome::Reverted(index) => (1, Some(index)),
            Outcome::Exhausted(index) => (2, Some(index)),
        };
        status.encode(out);
        index.encode(out);
        self.units.encode(out);
        self.fee_burned.encode(out);
        self.tip.encode(out);
        if let Outcome::Opened(verdict) = self.outcome {
            1u8.encode(out);
            self.tx_id.encode(out);
            3u8.encode(out);
            1u16.encode(out);
            u8::from(verdict == PostVerdict::Mismatch).encode(out);
        } else {
            0u8.encode(out);
        }
        self.safety.map(SafetyOutcome::code).encode(out);
    }
}

impl Decode for SafetyReceipt {
    const MIN_ENCODED_LEN: usize = 78;

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let version = u16::decode(r)?;
        if version != RECEIPT_VERSION {
            return Err(Error::UnsupportedVersion {
                expected: RECEIPT_VERSION,
                actual: version,
            });
        }
        let tx_id = Hash::decode(r)?;
        let status = u8::decode(r)?;
        let failed = Option::<u16>::decode(r)?;
        let units = u64::decode(r)?;
        let fee_burned = u128::decode(r)?;
        let tip = u128::decode(r)?;
        let outcome = match (status, failed, VarU64::decode(r)?.0) {
            (0, None, 0) => Outcome::Success,
            (1, Some(i), 0) if i < 64 => Outcome::Reverted(i),
            (2, Some(i), 0) if i < 64 => Outcome::Exhausted(i),
            (0, None, 1) if Hash::decode(r)? == tx_id && VarU64::decode(r)?.0 == 3 => {
                Outcome::Opened(match r.take(3)? {
                    [1, 0, 0] => PostVerdict::Agreement,
                    [1, 0, 1] => PostVerdict::Mismatch,
                    _ => return Err(Error::InvalidValue("opening verdict")),
                })
            }
            _ => return Err(Error::InvalidValue("receipt status, index or events")),
        };
        let safety = Option::<u8>::decode(r)?
            .map(SafetyOutcome::from_code)
            .transpose()?;
        let receipt = Self {
            tx_id,
            outcome,
            units,
            fee_burned,
            tip,
            safety,
        };
        receipt.check()?;
        Ok(receipt)
    }
}

/// The three direct roots, in execution order, over raw Tx IDs, raw
/// witness IDs and full Receipt 2 bytes. Failed transactions are included.
pub fn safety_roots(receipts: &[SafetyReceipt], witnesses: &[Hash]) -> crate::TransactionRoots {
    let ids: Vec<_> = receipts.iter().map(|r| r.tx_id).collect();
    let bytes: Vec<_> = receipts.iter().map(Encode::encode_to_vec).collect();
    crate::TransactionRoots::derive(&ids, &bytes, witnesses)
}

/// The settled block lists a proof is checked against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettledLists {
    pub block_id: Hash,
    /// The settling Net of the block.
    pub net: (u32, u32),
    pub roots: crate::TransactionRoots,
    /// The BlockTx limit bounding the list count.
    pub block_tx: u64,
}

/// A checked TxProof 4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProvenTx {
    pub id: Hash,
    pub index: u64,
}

fn version(r: &mut Reader<'_>, expected: u16) -> Result<(), Error> {
    let actual = u16::decode(r)?;
    if actual != expected {
        return Err(Error::UnsupportedVersion { expected, actual });
    }
    Ok(())
}

fn path(
    r: &mut Reader<'_>,
    item: &[u8],
    root: &Hash,
    lists: &SettledLists,
    index: Option<u64>,
) -> Result<u64, Error> {
    let proof = ListProof::decode(r)?;
    let index = index.unwrap_or(proof.index());
    if !proof.verify(
        item,
        root,
        index,
        u64::from(lists.roots.count),
        lists.block_tx,
    ) {
        return Err(Error::InvalidValue("settlement list path"));
    }
    Ok(index)
}

/// `TxProof = 4:u16, block_id, tx:SignedTx, tx_path, witness_path`. Both
/// paths use the same index and count. The signed Net must equal the
/// settling Net, so a correct signature on another fork fails here.
pub fn read_tx_proof<'a>(
    r: &mut Reader<'a>,
    lists: &SettledLists,
    policy: AuthorityPolicy,
) -> Result<(ProvenTx, SignedTx<'a>), Error> {
    version(r, PROOF_VERSION)?;
    if Hash::decode(r)? != lists.block_id {
        return Err(Error::InvalidValue("settlement block"));
    }
    let signed = SignedTx::read(r, policy)?;
    if signed.framed_domain()? != lists.net {
        return Err(Error::InvalidValue("transaction network"));
    }
    let (id, _) = signed.identity();
    let index = path(r, &id, &lists.roots.transactions, lists, None)?;
    path(
        r,
        &signed.witness_id(),
        &lists.roots.witnesses,
        lists,
        Some(index),
    )?;
    Ok((ProvenTx { id, index }, signed))
}

/// `ReceiptProof = 4:u16, inclusion:TxProof, receipt:Receipt, receipt_path`
/// with the same index and count as the inclusion and the same Tx ID.
pub fn read_receipt_proof<'a>(
    r: &mut Reader<'a>,
    lists: &SettledLists,
    policy: AuthorityPolicy,
) -> Result<(ProvenTx, SignedTx<'a>, SafetyReceipt), Error> {
    version(r, PROOF_VERSION)?;
    let (tx, signed) = read_tx_proof(r, lists, policy)?;
    let raw = r.remaining_bytes();
    let receipt = SafetyReceipt::decode(r)?;
    let bytes = &raw[..raw.len() - r.remaining()];
    if receipt.tx_id != tx.id {
        return Err(Error::InvalidValue("receipt transaction"));
    }
    let actions = signed.tags();
    let valid_outcome = match receipt.outcome {
        Outcome::Success => actions != [57],
        Outcome::Opened(_) => actions == [57],
        Outcome::Reverted(index) | Outcome::Exhausted(index) => usize::from(index) < actions.len(),
    };
    if !valid_outcome
        || receipt.safety.is_some() != (receipt.outcome == Outcome::Success && actions == [59])
    {
        return Err(Error::InvalidValue(
            "receipt outcome for transaction actions",
        ));
    }
    path(r, bytes, &lists.roots.receipts, lists, Some(tx.index))?;
    Ok((tx, signed, receipt))
}
