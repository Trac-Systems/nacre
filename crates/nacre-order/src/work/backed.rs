//! Positive-bond checked work for one isolated local signer.
//!
//! The scored producer builds one private height journal. From it this
//! module exports the replay-checked keyless template and, when the
//! configured grant can carry the bond in both checked snapshots, the exact
//! backed prefix together with the post-transaction, pre-lock ledger, the
//! common parent ledger, the active authority policy and the actual gross
//! reward and tips. Nothing here holds or derives a key. A score attestation
//! is checked against these exact commitments before work can search it.

use std::sync::Arc;

use nacre_codec::{Decode, Encode, Hash};
use nacre_crypto::{Net, SigningMessage};
use nacre_exam::CatalogSource;
use nacre_ledger::{
    AuthorityPolicy, Ledger, ScoreTemplate, score_signing_message, verify_mining_score_rows,
};
use nacre_rules::grants::{GrantAuthorization, GrantError, GrantParameters, GrantSnapshot};

use super::{
    CheckedTemplate, CheckedWorkRequest, CheckedWorkTemplate, HeaderKind, Scored, checked_version,
    search_header,
};
use crate::node::{
    self, BlockInput, BranchSnapshot, Coordinator, Failure, Select, TransactionOutcome,
};
use crate::{BlockHeader, HEADER_PREFIX_BYTES, HeaderEnvelope, ScoreAuthority, WorkDatasetKey};

/// Why one checked scored template cannot use the configured grant. The
/// keyless template from the same journal remains available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackingRefusal {
    /// No grant for this payout in the parent or after transactions.
    MissingGrant,
    /// The payout holds a different grant, or its limit or epoch changed
    /// within the candidate.
    WrongGrant,
    /// The owner's authority epoch no longer matches the grant.
    StaleEpoch,
    Revoked,
    /// Free principal is below the required bond in either snapshot.
    ShortGrant,
    /// The exported arithmetic or ledger reads disagree.
    Unverified,
}

/// Exact commitments the signer checks. Only the producer constructs them.
#[derive(Clone)]
pub struct BackedCommitments {
    pub(crate) template: ScoreTemplate,
    pub(crate) parent: Ledger,
    pub(crate) post_tx: Ledger,
    pub(crate) terms: GrantParameters,
    pub(crate) exposure: (u128, u128),
    pub(crate) policy: AuthorityPolicy,
    pub(crate) grant: Hash,
    pub(crate) rows: nacre_rules::grants::ScoreRows,
}

impl BackedCommitments {
    /// Both free checks of 06 before any lock: the same grant, epoch and
    /// limit in the common parent and after transactions, unrevoked, with
    /// at least `bond` free in each.
    pub(crate) fn check_grant(
        parent: &Ledger,
        post_tx: &Ledger,
        producer: Hash,
        grant: Hash,
        bond: u128,
    ) -> Result<(), BackingRefusal> {
        let unverified = |_| BackingRefusal::Unverified;
        let read = |ledger: &Ledger| -> Result<_, BackingRefusal> {
            let entry = ledger
                .mining_grant(producer)
                .map_err(unverified)?
                .ok_or(BackingRefusal::MissingGrant)?;
            let owner = ledger
                .account(producer)
                .map_err(unverified)?
                .ok_or(BackingRefusal::MissingGrant)?;
            Ok((entry, owner.auth_epoch))
        };
        let (parent, parent_epoch) = read(parent)?;
        let (current, current_epoch) = read(post_tx)?;
        if bond == 0 {
            return Err(BackingRefusal::Unverified);
        }
        if parent.id != grant
            || current.id != grant
            || parent.limit != current.limit
            || parent.epoch != current.epoch
            || parent.key != current.key
        {
            return Err(BackingRefusal::WrongGrant);
        }
        let authorization = GrantAuthorization {
            producer,
            grant_id: grant,
            verified_key: &parent.key,
        };
        for (entry, owner_epoch) in [(&parent, parent_epoch), (&current, current_epoch)] {
            if entry.epoch != owner_epoch {
                return Err(BackingRefusal::StaleEpoch);
            }
            if entry.revoked {
                return Err(BackingRefusal::Revoked);
            }
            GrantSnapshot {
                grant: entry.view(producer),
                owner_epoch,
            }
            .check_authorization(authorization, bond)
            .map_err(|error| match error {
                GrantError::Funding => BackingRefusal::ShortGrant,
                _ => BackingRefusal::Unverified,
            })?;
        }
        Ok(())
    }
}

/// The producer's export for one checked scored child.
pub(crate) struct BackedScoredTemplate {
    pub keyless: node::ScoredTransactionTemplate,
    pub backed: BackedExport,
}

pub(crate) struct BackedExport {
    /// The unsigned backed header bytes and their commitments.
    pub candidate: Result<(Vec<u8>, BackedCommitments), BackingRefusal>,
    /// Free principal after transactions, including when it cannot cover the bond.
    pub post_tx_free: Option<u128>,
}

/// Checked keyless work and, when usable, its backed variant. Both share
/// the body, payloads, transactions, parent and work key.
#[derive(Clone)]
pub struct BackedWork {
    pub keyless: CheckedWorkTemplate,
    pub backed: Result<BackedWorkTemplate, BackingRefusal>,
    pub post_tx_free: Option<u128>,
}

/// An unsigned positive-bond template with the evidence its signer needs.
/// It cannot be searched until [`BackedWorkTemplate::attest`] installs a
/// proof that verifies against these exact commitments.
#[derive(Clone)]
pub struct BackedWorkTemplate(Arc<Backed>);

struct Backed {
    checked: CheckedTemplate,
    commitments: BackedCommitments,
    /// The replayed landing the attested rows keep.
    scored: Scored,
}

impl BackedWorkTemplate {
    /// Replay one scored request on the expected published head for the
    /// configured grant. The keyless template is always the checked one.
    pub fn prepare<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        parent: BranchSnapshot,
        payout: Hash,
        time_ms: u64,
        grant: Hash,
        request: CheckedWorkRequest<'_>,
    ) -> node::Result<Option<BackedWork>> {
        let CheckedWorkRequest::Scored {
            trial,
            signed,
            payloads,
            transactions,
            budget,
        } = request
        else {
            return Err(Failure::Invalid("backed work needs score rows"));
        };
        let pin = node.read(Select::Head)?;
        if pin.snapshot() != parent {
            return Err(Failure::WrongBranch);
        }
        let key = WorkDatasetKey::for_parent(&pin)?;
        let Some(export) = node.prepare_backed_scored_transaction_block(
            parent,
            payout,
            time_ms,
            grant,
            (trial, signed, payloads, transactions),
            budget,
        )?
        else {
            return Ok(None);
        };
        let terms = nacre_ledger::SettlementParameters::from_checked_table(
            &pin.parameters().encode_to_vec(),
        )?;
        let gross = pin.ledger().next_improvement_subsidy()?;
        Self::from_export((parent, key), payout, time_ms, export, terms.mining, gross).map(Some)
    }

    /// `subsidy` is the parent's next improvement subsidy. A standalone
    /// repair's bond covers no subsidy.
    pub(crate) fn from_export(
        (parent, key): (BranchSnapshot, WorkDatasetKey),
        payout: Hash,
        time_ms: u64,
        export: BackedScoredTemplate,
        terms: GrantParameters,
        subsidy: u128,
    ) -> node::Result<BackedWork> {
        let height = parent.head.height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        let keyless = export.keyless;
        let scored = Scored::from_repair(keyless.repair);
        let kind = HeaderKind::Checked(Some(scored));
        let (_, header) = search_header(key, &keyless.input.header, kind)?;
        // Both reconstructions keep the version of the checked keyless bytes.
        let version = checked_version(&keyless.input.header);
        if keyless.parent != parent || keyless.work_key != key.ancestor_id() {
            return Err(Failure::WrongBranch);
        }
        if header.height != height
            || header.parent != parent.head.block_id
            || header.producer != payout
            || header.time_ms != time_ms
        {
            return Err(Failure::Invalid("checked work binding"));
        }
        let required_bond = terms
            .required(scored.reward(subsidy), keyless.transactions.tips)
            .map_err(|_| Failure::Invalid("score mode or liability"))?;
        let input = keyless.input;
        let shared = |header_bytes: Vec<u8>, header: BlockHeader, required_bond| CheckedTemplate {
            parent,
            key,
            header,
            input: BlockInput {
                header: header_bytes,
                body: input.body.clone(),
                payloads: input.payloads.clone(),
            },
            transactions: keyless.transactions.clone(),
            required_bond,
            kind,
        };
        let backed = match export.backed.candidate {
            Ok((bytes, commitments)) => {
                // An unsigned positive bond is not wire-valid on its own, so
                // derive it from the checked keyless header. Equal encodings
                // leave every other field shared.
                let mut backed = header.clone();
                backed.bond = commitments.template.bond;
                backed.state = commitments.template.state;
                let (reward, tips) = commitments.exposure;
                if commitments.terms.required(reward, tips) != Ok(backed.bond)
                    || backed.bond != required_bond
                    || commitments
                        .rows
                        .check_item_count(commitments.policy.training_version, backed.item_count)
                        .is_err()
                    || HeaderEnvelope::new(version, backed.clone()).encode_to_vec() != bytes
                    || commitments.template.encode_to_vec() != bytes[..HEADER_PREFIX_BYTES]
                {
                    Err(BackingRefusal::Unverified)
                } else {
                    Ok(Self(Arc::new(Backed {
                        checked: shared(bytes, backed, required_bond),
                        commitments,
                        scored,
                    })))
                }
            }
            Err(refusal) => Err(refusal),
        };
        let keyless_bytes = input.header.clone();
        Ok(BackedWork {
            keyless: CheckedWorkTemplate(Arc::new(shared(keyless_bytes, header, required_bond))),
            backed,
            post_tx_free: export.backed.post_tx_free,
        })
    }

    /// The unsigned backed header with zero nonce and no proof.
    pub fn header(&self) -> &BlockHeader {
        &self.0.checked.header
    }

    /// The exact 574 signed prefix bytes, including bond and state.
    pub fn prefix(&self) -> &[u8] {
        &self.0.checked.input.header[..HEADER_PREFIX_BYTES]
    }

    pub fn template(&self) -> &ScoreTemplate {
        &self.0.commitments.template
    }

    /// The checked common parent ledger.
    pub fn parent_ledger(&self) -> &Ledger {
        &self.0.commitments.parent
    }

    /// The child ledger after height-start events and transactions, before
    /// the score lock.
    pub fn post_tx_ledger(&self) -> &Ledger {
        &self.0.commitments.post_tx
    }

    pub fn terms(&self) -> GrantParameters {
        self.0.commitments.terms
    }

    /// Actual gross improvement reward and tips, in that order.
    pub fn exposure(&self) -> (u128, u128) {
        self.0.commitments.exposure
    }

    pub fn policy(&self) -> AuthorityPolicy {
        self.0.commitments.policy
    }

    pub fn grant(&self) -> Hash {
        self.0.commitments.grant
    }

    /// The frozen row context authenticated by producer replay.
    pub fn score_rows(&self) -> nacre_rules::grants::ScoreRows {
        self.0.commitments.rows
    }

    /// The mining grant's versioned signing message for this exact template.
    pub fn signing_message(&self) -> node::Result<SigningMessage> {
        let header = self.header();
        let net = Net::new(header.network, header.fork)
            .map_err(|_| Failure::Invalid("mining score domain"))?;
        Ok(score_signing_message(
            net,
            self.prefix(),
            &self.grant(),
            self.policy(),
            self.score_rows(),
        )?)
    }

    pub fn required_bond(&self) -> u128 {
        self.0.checked.required_bond
    }

    pub fn binding(&self) -> (BranchSnapshot, WorkDatasetKey) {
        (self.0.checked.parent, self.0.checked.key)
    }

    pub fn transactions(&self) -> &TransactionOutcome {
        &self.0.checked.transactions
    }

    /// Install one score attestation, raw grant ID then witness, after
    /// checking it against the exported prefix and both ledgers. The
    /// result is searchable checked work in backed mode.
    pub fn attest(&self, proof: &[u8]) -> node::Result<CheckedWorkTemplate> {
        let backed = &self.0;
        let commitments = &backed.commitments;
        let unsigned = &backed.checked.header;
        let net = Net::new(unsigned.network, unsigned.fork)
            .map_err(|_| Failure::Invalid("mining score domain"))?;
        let attested = verify_mining_score_rows(
            &commitments.parent,
            &commitments.post_tx,
            net,
            self.prefix(),
            proof,
            commitments.policy,
            commitments.rows,
        )?;
        if proof.get(..32) != Some(commitments.grant.as_slice())
            || attested.template() != &commitments.template
        {
            return Err(Failure::Invalid("mining score grant"));
        }
        let mut header = unsigned.clone();
        header.score_auth = Some(ScoreAuthority::new(proof.to_vec())?);
        let version = checked_version(&backed.checked.input.header);
        let envelope = HeaderEnvelope::new(version, header);
        let bytes = envelope.encode_to_vec();
        if bytes.len() != BlockHeader::MAX_ENCODED_LEN || attested.block_id(0) != envelope.id() {
            return Err(Failure::Invalid("attested block ID"));
        }
        let kind = HeaderKind::Backed(backed.scored);
        let (_, header) = search_header(backed.checked.key, &bytes, kind)?;
        Ok(CheckedWorkTemplate(Arc::new(CheckedTemplate {
            parent: backed.checked.parent,
            key: backed.checked.key,
            header,
            input: BlockInput {
                header: bytes,
                body: backed.checked.input.body.clone(),
                payloads: backed.checked.input.payloads.clone(),
            },
            transactions: backed.checked.transactions.clone(),
            required_bond: backed.checked.required_bond,
            kind,
        })))
    }
}
