//! The signed prefix of the 06 header. Option framing and nonce are outside it.
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, h, impl_nbe_struct};
use nacre_crypto::{Net, PublicKey, SigningMessage, SigningPurpose, Witness};
use nacre_rules::{
    grants::{GrantAuthorization, GrantSnapshot, STORED_ROWS, ScoreRows},
    trials::TrainingVersion,
};

use super::AuthorityPolicy;
#[cfg(test)]
use super::{AccountSigningContext, AuthorityContent};
use crate::Ledger;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScoreTemplate {
    pub version: u16,
    pub network: u32,
    pub fork: u32,
    pub genesis: Hash,
    pub height: u64,
    pub parent: Hash,
    pub time_ms: u64,
    pub work: u64,
    pub producer: Hash,
    pub rules: Hash,
    pub parameters: Hash,
    pub pool: Hash,
    pub guards: Hash,
    pub model: Hash,
    pub state: Hash,
    pub tx_count: u32,
    pub tx_root: Hash,
    pub witness_root: Hash,
    pub receipt_root: Hash,
    pub item_count: u64,
    pub item_root: Hash,
    pub gain: u64,
    pub last_target: u64,
    pub improvements: u64,
    pub body_id: Hash,
    pub package_bytes: u64,
    pub part_root: Hash,
    pub bond: u128,
}

impl_nbe_struct!(ScoreTemplate {
    version: u16,
    network: u32,
    fork: u32,
    genesis: Hash,
    height: u64,
    parent: Hash,
    time_ms: u64,
    work: u64,
    producer: Hash,
    rules: Hash,
    parameters: Hash,
    pool: Hash,
    guards: Hash,
    model: Hash,
    state: Hash,
    tx_count: u32,
    tx_root: Hash,
    witness_root: Hash,
    receipt_root: Hash,
    item_count: u64,
    item_root: Hash,
    gain: u64,
    last_target: u64,
    improvements: u64,
    body_id: Hash,
    package_bytes: u64,
    part_root: Hash,
    bond: u128,
});

/// A producer proof verified on the exact template, under the active caps.
/// Only the work nonce can change without invalidating the proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScoreAttestation {
    pub(crate) template: ScoreTemplate,
    pub(crate) common_root: Hash,
    pub(crate) post_root: Hash,
    pub(crate) policy: AuthorityPolicy,
    pub(crate) grant: Option<Hash>,
    /// R under which the signed item count was bound to m + n.
    pub(crate) rows_per_comparison: u64,
    signed: Vec<u8>,
}

impl ScoreAttestation {
    pub fn template(&self) -> &ScoreTemplate {
        &self.template
    }

    /// R of the trusted context the signed row count was checked under.
    pub fn rows_per_comparison(&self) -> u64 {
        self.rows_per_comparison
    }

    pub fn block_id(&self, nonce: u128) -> Hash {
        let mut header = self.signed.clone();
        nonce.encode(&mut header);
        h(HashContext::BlockHeader, &header)
    }
}

/// Construct a signing message for archived Master attestations.
#[cfg(test)]
pub fn verify_score(
    common_parent: &Ledger,
    post_tx: &Ledger,
    net: Net,
    core: &[u8],
    authority: &AuthorityContent,
    policy: AuthorityPolicy,
) -> Result<ScoreAttestation, Error> {
    let template = ScoreTemplate::decode_exact(core)?;
    if template.version != 2
        || template.height == 0
        || template.item_count == 0
        || template.item_count > 24704
        || !template.item_count.is_multiple_of(1544)
    {
        return Err(Error::InvalidValue("score template"));
    }
    let mut signed = core.to_vec();
    1u8.encode(&mut signed);
    signed.extend(authority.to_nbe(policy.caps)?);
    let length = signed.len() + 16;
    if length > policy.header_bytes {
        return Err(Error::LengthLimit {
            length: length as u64,
            max: policy.header_bytes,
        });
    }
    if let Some(rule) = authority.initial.as_ref() {
        policy.validate_rule(rule)?;
    }
    let purpose = SigningPurpose::ScoreAttest;
    let producer = template.producer;
    let context =
        AccountSigningContext::from_core(net, purpose, purpose.signer_role(), producer, core)?;
    context.verify_master_authority(post_tx, authority, policy.caps)?;
    if template.bond > 0 {
        context.verify_master_authority(common_parent, authority, policy.caps)?;
        if common_parent
            .spendable(producer)?
            .min(post_tx.spendable(producer)?)
            < template.bond
        {
            return Err(Error::InvalidValue("score lock funding"));
        }
    }
    Ok(ScoreAttestation {
        template,
        common_root: common_parent.root(),
        post_root: post_tx.root(),
        policy,
        grant: None,
        rows_per_comparison: STORED_ROWS,
        signed,
    })
}

/// The 06 header prefix through bond, in both block columns.
pub const SCORE_PREFIX_BYTES: usize = 574;
/// The 09 `score-attest` core: that prefix followed by the raw grant ID.
pub const SCORE_CORE_BYTES: usize = SCORE_PREFIX_BYTES + 32;
/// Grant ID followed by one tag 0 Hybrid Witness.
pub const MINING_PROOF_BYTES: usize = 3406;
/// A backed header including option tag, proof and nonce.
pub const BACKED_HEADER_BYTES: usize = 3997;

/// Decode a positive-bond prefix and check every field fixed by the trusted
/// context: the selected block version, Net, a positive height and bond, and
/// `item_count = R x (m + n)` with at least one pair.
fn backed_template(
    net: Net,
    prefix: &[u8],
    policy: AuthorityPolicy,
    rows: ScoreRows,
) -> Result<ScoreTemplate, Error> {
    let template = ScoreTemplate::decode_exact(prefix)?;
    let pairs = rows
        .check_item_count(policy.training_version, template.item_count)
        .map_err(|_| Error::InvalidValue("mining score rows"))?;
    if prefix.len() != SCORE_PREFIX_BYTES
        || template.version != policy.training_wire_version()
        || template.height == 0
        || template.network != net.network_id()
        || template.fork != net.fork_id()
        || pairs == 0
        || template.bond == 0
        || BACKED_HEADER_BYTES > policy.header_bytes
    {
        return Err(Error::InvalidValue("mining score template"));
    }
    Ok(template)
}

/// The exact `score-attest` message a mining key signs for a positive-bond
/// template under the selected block column. A changed template, including
/// its version or row count, needs a new signature. Only the nonce is free.
pub fn score_signing_message(
    net: Net,
    prefix: &[u8],
    grant: &Hash,
    policy: AuthorityPolicy,
    rows: ScoreRows,
) -> Result<SigningMessage, Error> {
    backed_template(net, prefix, policy, rows)?;
    let mut core = Vec::with_capacity(SCORE_CORE_BYTES);
    core.extend_from_slice(prefix);
    core.extend_from_slice(grant);
    SigningMessage::from_core_version(
        net,
        SigningPurpose::ScoreAttest,
        policy.training_wire_version(),
        &core,
    )
    .map_err(|_| Error::InvalidValue("mining score domain"))
}

/// Historical v6 entry point. Policy 0 always had R=1544, so the pair count
/// is the item count divided by 1544 and settlement binds it to m + n. An
/// active column needs the trusted R of the landing.
pub fn verify_mining_score(
    common_parent: &Ledger,
    post_tx: &Ledger,
    net: Net,
    prefix: &[u8],
    proof: &[u8],
    policy: AuthorityPolicy,
) -> Result<ScoreAttestation, Error> {
    if policy.training_version != TrainingVersion::Prepared {
        return Err(Error::InvalidValue("active score rows need trusted R"));
    }
    let template = ScoreTemplate::decode_exact(prefix)?;
    if !template.item_count.is_multiple_of(STORED_ROWS) {
        return Err(Error::InvalidValue("mining score template"));
    }
    let rows = ScoreRows::regular(STORED_ROWS, template.item_count / STORED_ROWS);
    verify_mining_score_rows(common_parent, post_tx, net, prefix, proof, policy, rows)
}

/// Check the exact positive-bond input against the grant present in both
/// checked snapshots. The block version comes from the block's rules and
/// R and m + n from its checked context. Work uses the complete header
/// including its nonce.
pub fn verify_mining_score_rows(
    common_parent: &Ledger,
    post_tx: &Ledger,
    net: Net,
    prefix: &[u8],
    proof: &[u8],
    policy: AuthorityPolicy,
    rows: ScoreRows,
) -> Result<ScoreAttestation, Error> {
    let template = backed_template(net, prefix, policy, rows)?;
    if proof.len() != MINING_PROOF_BYTES || proof[32] != 0 {
        return Err(Error::InvalidValue("mining score template"));
    }
    let grant_id = Hash::decode_exact(&proof[..32])?;
    let producer = template.producer;
    let parent_grant = common_parent
        .mining_grant(producer)?
        .ok_or(Error::InvalidValue("missing parent grant"))?;
    let current_grant = post_tx
        .mining_grant(producer)?
        .ok_or(Error::InvalidValue("missing post-Tx grant"))?;
    let auth = GrantAuthorization {
        producer,
        grant_id,
        verified_key: &parent_grant.key,
    };
    if parent_grant.epoch != current_grant.epoch || parent_grant.limit != current_grant.limit {
        return Err(Error::InvalidValue("changed mining grant"));
    }
    for (ledger, grant) in [(common_parent, &parent_grant), (post_tx, &current_grant)] {
        let owner_epoch = ledger
            .account(producer)?
            .ok_or(Error::InvalidValue("missing grant owner"))?
            .auth_epoch;
        GrantSnapshot {
            grant: grant.view(producer),
            owner_epoch,
        }
        .check_authorization(auth, template.bond)
        .map_err(|_| Error::InvalidValue("unusable mining grant"))?;
    }
    let message = score_signing_message(net, prefix, &grant_id, policy, rows)?;
    let public =
        PublicKey::from_nbe(&parent_grant.key).map_err(|_| Error::InvalidValue("mining key"))?;
    let signature =
        Witness::from_nbe(&proof[32..]).map_err(|_| Error::InvalidValue("mining witness"))?;
    public
        .verify(&message, &signature)
        .map_err(|_| Error::InvalidValue("mining signature"))?;
    let mut signed = Vec::with_capacity(BACKED_HEADER_BYTES - 16);
    signed.extend_from_slice(prefix);
    signed.push(1);
    signed.extend_from_slice(proof);
    Ok(ScoreAttestation {
        template,
        common_root: common_parent.root(),
        post_root: post_tx.root(),
        policy,
        grant: Some(grant_id),
        rows_per_comparison: rows.rows_per_comparison,
        signed,
    })
}
