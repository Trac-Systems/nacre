//! Standalone 12 §4.1 transaction and receipt paths.
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Hasher, ListProof, Reader, h};
use nacre_ledger::{
    AuthorityCaps, AuthorityPolicy, Outcome, Receipt, SignedTx, TxParticipant, TxSender,
    evidence::{PROOF_VERSION, SafetyReceipt},
};
use nacre_rules::{PARAMETER_DEFINITIONS, ParameterTable};

use crate::{BlockHeader, BlockVersion, HeaderEnvelope, require_version};
use nacre_rules::trials::TrainingVersion;

pub(crate) const PATH_BYTES: usize = ListProof::MIN_ENCODED_LEN + 64 * 32;
// Receipt 2 adds the safety option to the largest Receipt 1.
const RECEIPT_BYTES: usize = SafetyReceipt::MIN_ENCODED_LEN + 37;

pub(crate) const ANCESTRY_HEADERS: u64 = 128;

/// Verify inclusion against a header authenticated by the caller.
/// Resolving an action-55 verdict requires its own historical inputs.
pub struct Settlement<'a> {
    header: &'a BlockHeader,
    block_id: Hash,
    version: u16,
    policy: AuthorityPolicy,
    block_tx: u64,
}

impl<'a> Settlement<'a> {
    /// Use the wire bounds when the client has only the checked header.
    pub fn new(header: &'a BlockHeader) -> Result<Self, Error> {
        Self::for_version(header, BlockVersion::Prepared)
    }

    /// Use the original block version from a checked header envelope.
    pub fn from_envelope(header: &'a HeaderEnvelope) -> Result<Self, Error> {
        Self::for_version(header.fields(), header.version())
    }

    fn for_version(header: &'a BlockHeader, version: BlockVersion) -> Result<Self, Error> {
        let maximum = |owner, name| {
            PARAMETER_DEFINITIONS
                .iter()
                .find(|row| row.file == owner && row.name == name)
                .expect("defined settlement parameter")
                .high
        };
        let policy = AuthorityPolicy {
            caps: AuthorityCaps {
                authority_bytes: maximum(6, "AuthorityBytes") as usize,
                key_bytes: maximum(6, "KeyBytes") as usize,
                sig_bytes: maximum(6, "SigBytes") as usize,
            },
            training_version: match version {
                BlockVersion::Prepared => TrainingVersion::Prepared,
                BlockVersion::Active | BlockVersion::Founding => TrainingVersion::Active,
            },
            // BlockHeader 8 exists only under the founding safety profile.
            safety: version == BlockVersion::Founding,
            signed_tx_bytes: maximum(8, "SignedTxBytes") as usize,
            large_tx_bytes: maximum(8, "LargeTxBytes") as usize,
            ..AuthorityPolicy::default()
        };
        Self::with_policy(header, version, policy, maximum(6, "BlockTx") as u64)
    }

    /// Apply the historical table's bounds when it is available.
    pub fn with_parameters(header: &'a BlockHeader, table: &ParameterTable) -> Result<Self, Error> {
        Self::with_versioned_parameters(header, BlockVersion::Prepared, table)
    }

    /// Bind the active wire column and historical caps to the same header.
    pub fn with_envelope_parameters(
        header: &'a HeaderEnvelope,
        table: &ParameterTable,
    ) -> Result<Self, Error> {
        Self::with_versioned_parameters(header.fields(), header.version(), table)
    }

    fn with_versioned_parameters(
        header: &'a BlockHeader,
        version: BlockVersion,
        table: &ParameterTable,
    ) -> Result<Self, Error> {
        require(header.parameters == table.hash(), "settlement parameters")?;
        let block_tx = u64::try_from(table.value(6, "BlockTx").expect("validated table"))
            .map_err(|_| Error::LengthOverflow)?;
        Self::with_policy(
            header,
            version,
            AuthorityPolicy::from_table(table)?,
            block_tx,
        )
    }

    fn with_policy(
        header: &'a BlockHeader,
        version: BlockVersion,
        policy: AuthorityPolicy,
        block_tx: u64,
    ) -> Result<Self, Error> {
        // The founding safety profile frames BlockHeader 8 and uses TxProof 4
        // and ReceiptProof 4 around Receipt 2. No other block version
        // carries its Tx 3 and Receipt 2 leaves.
        let proof_version = match (version, policy.training_version, policy.safety) {
            (BlockVersion::Prepared, TrainingVersion::Prepared, false) => 2,
            (BlockVersion::Active, TrainingVersion::Active, false) => 3,
            (BlockVersion::Founding, TrainingVersion::Active, true) => PROOF_VERSION,
            _ => return Err(Error::InvalidValue("settlement version")),
        };
        require(u64::from(header.tx_count) <= block_tx, "transaction count")?;
        Ok(Self {
            header,
            block_id: header.id_for(version),
            version: proof_version,
            policy,
            block_tx,
        })
    }

    /// Decode exactly one TxProof, returning the committed SignedTx.
    pub fn verify_tx<'p>(
        &self,
        raw: &'p [u8],
        tx_id: Hash,
        index: u64,
    ) -> Result<SignedTx<'p>, Error> {
        let mut reader = bounded(raw, self.tx_limit())?;
        let inclusion = self.inclusion(&mut reader, tx_id, index)?;
        finish(&reader)?;
        Ok(inclusion.signed)
    }

    /// Decode exactly one ReceiptProof and verify the full receipt, including
    /// the action-57 event when an opening succeeds.
    pub fn verify_receipt(&self, raw: &[u8], tx_id: Hash, index: u64) -> Result<Receipt, Error> {
        let mut reader = bounded(raw, 2 + self.tx_limit() + RECEIPT_BYTES + PATH_BYTES)?;
        require_version(&mut reader, self.version)?;
        let tx = self.inclusion(&mut reader, tx_id, index)?;
        let tail = reader.remaining_bytes();
        let receipt = if self.policy.safety {
            let full = SafetyReceipt::decode(&mut reader)?;
            Receipt {
                tx_id: full.tx_id,
                outcome: full.outcome,
                units: full.units,
                fee_burned: full.fee_burned,
                tip: full.tip,
            }
        } else {
            Receipt::decode(&mut reader)?
        };
        tx.check_receipt(&receipt, tx_id)?;
        let wire = &tail[..tail.len() - reader.remaining()];
        self.path(&mut reader, wire, &self.header.receipt_root, index)?;
        finish(&reader)?;
        Ok(receipt)
    }

    /// Build a TxProof from the signed bytes and the ordered committed IDs.
    pub fn build_tx(
        &self,
        signed: &[u8],
        ids: &[Hash],
        witnesses: &[Hash],
        index: u64,
    ) -> Result<Vec<u8>, Error> {
        let i = self.list_position(ids, index)?;
        self.list_position(witnesses, index)?;
        require(
            signed.len() <= self.policy.large_tx_bytes,
            "signed transaction length",
        )?;
        let mut proof = Vec::new();
        self.version.encode(&mut proof);
        self.block_id.encode(&mut proof);
        proof.extend_from_slice(signed);
        ListProof::build(ids, index)?.encode(&mut proof);
        ListProof::build(witnesses, index)?.encode(&mut proof);
        let checked = self.verify_tx(&proof, ids[i], index)?;
        require(checked.wire == signed, "signed transaction framing")?;
        Ok(proof)
    }

    /// Build both proof envelopes from the same signed bytes and ordered
    /// lists of a Receipt 1 profile. The safety profile commits Receipt 2
    /// with each safety outcome; build those proofs from the settled leaves.
    pub fn build(
        &self,
        signed: &[u8],
        ids: &[Hash],
        witnesses: &[Hash],
        receipts: &[Receipt],
        index: u64,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if self.policy.safety {
            return Err(Error::InvalidValue("settled receipt leaves"));
        }
        let receipts: Vec<_> = receipts.iter().map(Encode::encode_to_vec).collect();
        self.build_settled(signed, ids, witnesses, &receipts, index)
    }

    /// Build both proof envelopes around the exact settled receipt bytes,
    /// the receipt root leaves of the settling profile.
    pub fn build_settled(
        &self,
        signed: &[u8],
        ids: &[Hash],
        witnesses: &[Hash],
        receipts: &[impl AsRef<[u8]>],
        index: u64,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let i = self.list_position(receipts, index)?;
        let tx = self.build_tx(signed, ids, witnesses, index)?;
        let receipts: Vec<&[u8]> = receipts.iter().map(AsRef::as_ref).collect();
        let mut proof = Vec::new();
        self.version.encode(&mut proof);
        proof.extend_from_slice(&tx);
        proof.extend_from_slice(receipts[i]);
        ListProof::build(&receipts, index)?.encode(&mut proof);
        self.verify_receipt(&proof, ids[i], index)?;
        Ok((tx, proof))
    }

    fn tx_limit(&self) -> usize {
        34 + self.policy.large_tx_bytes + 2 * PATH_BYTES
    }

    fn list_position<T>(&self, items: &[T], index: u64) -> Result<usize, Error> {
        require(
            items.len() == self.header.tx_count as usize && index < u64::from(self.header.tx_count),
            "settlement list position",
        )?;
        Ok(index as usize)
    }

    fn path(
        &self,
        reader: &mut Reader<'_>,
        item: &[u8],
        root: &Hash,
        index: u64,
    ) -> Result<(), Error> {
        let path = ListProof::decode(reader)?;
        require(
            path.verify(
                item,
                root,
                index,
                u64::from(self.header.tx_count),
                self.block_tx,
            ),
            "settlement list path",
        )
    }

    fn inclusion<'p>(
        &self,
        reader: &mut Reader<'p>,
        tx_id: Hash,
        index: u64,
    ) -> Result<Inclusion<'p>, Error> {
        require_version(reader, self.version)?;
        require(Hash::decode(reader)? == self.block_id, "settlement block")?;
        require(
            index < u64::from(self.header.tx_count),
            "settlement list position",
        )?;
        let signed = SignedTx::read(reader, self.policy)?;
        let mut core = Reader::new(signed.core);
        require_version(&mut core, self.policy.transaction_version())?;
        require(
            self.header.network != 0
                && u32::decode(&mut core)? == self.header.network
                && u32::decode(&mut core)? == self.header.fork,
            "transaction network",
        )?;
        TxSender::decode_with_caps(&mut core, self.policy.caps)?;
        let max_base = u128::decode(&mut core)?;
        core.take(std::mem::size_of::<u128>())?;
        let limit = u64::decode(&mut core)?;
        u64::decode(&mut core)?;
        let sponsored = Option::<TxParticipant>::decode(&mut core)?.is_some();
        let net = nacre_crypto::Net::new(self.header.network, self.header.fork)
            .map_err(|_| Error::InvalidValue("transaction network"))?;
        require(
            signed.request(net, 0).payer_proof.is_some() == sponsored,
            "payer proof",
        )?;
        require(h(HashContext::Tx, signed.core) == tx_id, "transaction ID")?;
        self.path(reader, &tx_id, &self.header.tx_root, index)?;
        self.path(
            reader,
            &witness_id(&signed),
            &self.header.witness_root,
            index,
        )?;
        Ok(Inclusion {
            signed,
            max_base,
            limit,
        })
    }
}

pub(crate) fn witness_id(signed: &SignedTx<'_>) -> Hash {
    let mut witness = Hasher::new(HashContext::TxWitness);
    witness.update(&[1, 0]);
    witness.update(&signed.wire[2 + signed.core.len()..]);
    witness.finalize()
}

struct Inclusion<'a> {
    signed: SignedTx<'a>,
    max_base: u128,
    limit: u64,
}

impl Inclusion<'_> {
    fn check_receipt(&self, receipt: &Receipt, tx_id: Hash) -> Result<(), Error> {
        let tags = self.signed.tags();
        require(receipt.tx_id == tx_id, "receipt transaction")?;
        let units = u128::from(receipt.units);
        require(
            receipt.units <= self.limit
                && units != 0
                && receipt.fee_burned >= units
                && receipt.fee_burned.is_multiple_of(units)
                && receipt.fee_burned / units <= self.max_base
                && receipt.tip == self.signed.tip,
            "receipt fee",
        )?;
        let valid = match receipt.outcome {
            Outcome::Success => tags != [57],
            Outcome::Opened(_) => tags == [57],
            Outcome::Reverted(index) => usize::from(index) < tags.len(),
            Outcome::Exhausted(index) => {
                usize::from(index) < tags.len() && receipt.units == self.limit
            }
        };
        require(valid, "receipt outcome")
    }
}

fn require(condition: bool, field: &'static str) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::InvalidValue(field))
    }
}

fn bounded(raw: &[u8], max: usize) -> Result<Reader<'_>, Error> {
    if raw.len() > max {
        return Err(Error::LengthLimit {
            length: raw.len() as u64,
            max,
        });
    }
    Ok(Reader::new(raw))
}

fn finish(reader: &Reader<'_>) -> Result<(), Error> {
    match reader.remaining() {
        0 => Ok(()),
        extra => Err(Error::TrailingBytes(extra)),
    }
}
