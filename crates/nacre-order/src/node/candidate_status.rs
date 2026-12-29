//! Read-only mining observations supplied by the local host.
use crate::{BlockHeader, BlockVersion, CheckedWorkTemplate, HeaderEnvelope};
use nacre_codec::Hash;
use nacre_ledger::Ledger;
use nacre_rules::grants::{
    GrantAuthorization, GrantError, GrantParameters, GrantSnapshot, usable_bond,
};
use nacre_store::Release;

use super::{BranchSnapshot, Failure, ReadPin, Result};

/// A snapshot from the host that owns miner configuration and lifecycle.
/// Absence of this snapshot leaves the host activity and configuration unknown.
pub struct MiningObservation<'a> {
    pub payout: Hash,
    pub configured: Option<Hash>,
    pub activity: MiningActivity<'a>,
}

pub enum MiningActivity<'a> {
    Stopped,
    /// Running between candidates.
    Idle,
    /// Checked keyless work with no verified signing authority.
    Checked(&'a CheckedWorkTemplate),
    Candidate {
        header: &'a BlockHeader,
        replay: &'a CandidateObservation<'a>,
    },
}

/// Trusted host evidence from local replay of the exact candidate. The host
/// supplies the ledger after height-start events and transactions, before the
/// score lock. Inputs to this type come from the local builder and signer.
pub struct CandidateObservation<'a> {
    parent: Release,
    configured: Option<Hash>,
    template: Hash,
    version: BlockVersion,
    publication: BranchSnapshot,
    post_tx: &'a Ledger,
    parameters: GrantParameters,
    score_exposure: (u128, u128),
    verified_key: Option<&'a [u8]>,
}

impl<'a> CandidateObservation<'a> {
    /// Capture replayed gross issuance and actual tips (in that order), and
    /// the canonical public key the isolated signer can use for this template.
    /// The caller provides checked local replay of the candidate with its
    /// authenticated header grammar, and signer capability. The evidence is
    /// bound to the publication it was replayed on, so a detach and return
    /// of the same parent makes it stale.
    pub fn from_versioned_replay<D>(
        parent: &ReadPin<'_, D>,
        configured: Option<Hash>,
        header: &HeaderEnvelope,
        post_tx: &'a Ledger,
        parameters: GrantParameters,
        score_exposure: (u128, u128),
        verified_key: Option<&'a [u8]>,
    ) -> Self {
        let version = header.version();
        Self {
            parent: parent.release(),
            configured,
            template: template_digest(header.fields(), version),
            version,
            publication: parent.snapshot(),
            post_tx,
            parameters,
            score_exposure,
            verified_key,
        }
    }
}

fn template_digest(header: &BlockHeader, version: BlockVersion) -> Hash {
    let mut template = header.clone();
    template.nonce = 0;
    template.id_for(version)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MiningMode {
    Idle,
    Rowless,
    Full,
    Backed,
}

impl MiningMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Rowless => "rowless",
            Self::Full => "full",
            Self::Backed => "backed",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiningCandidateStatus {
    pub active: Option<bool>,
    pub mode: Option<MiningMode>,
    pub template: Option<Hash>,
    pub version: Option<BlockVersion>,
    pub required: Option<u128>,
    pub bond: Option<u128>,
    pub return_height: Option<u64>,
    pub post_tx_free: Option<u128>,
}

pub(super) fn observe(
    parent: Release,
    publication: BranchSnapshot,
    child_fork: impl FnOnce() -> u32,
    payout: Hash,
    grant: Option<GrantSnapshot<'_>>,
    observation: Option<&MiningObservation<'_>>,
) -> Result<(MiningCandidateStatus, u128, Option<&'static str>)> {
    let Some(observation) = observation.filter(|observation| observation.payout == payout) else {
        return Ok((MiningCandidateStatus::default(), 0, Some("unavailable")));
    };
    let configured = observation.configured;
    let parent_warning = configured.and_then(|id| grant_warning(grant, id));
    let idle = |active, warning| {
        (
            MiningCandidateStatus {
                active: Some(active),
                mode: Some(MiningMode::Idle),
                required: Some(0),
                bond: Some(0),
                ..Default::default()
            },
            0,
            warning,
        )
    };
    let (header, replay, version) = match observation.activity {
        MiningActivity::Checked(template) => (template.header(), None, template.version()),
        MiningActivity::Candidate { header, replay } => (header, Some(replay), replay.version),
        MiningActivity::Idle | MiningActivity::Stopped => {
            return Ok(idle(
                matches!(observation.activity, MiningActivity::Idle),
                parent_warning,
            ));
        }
    };
    if parent.block_id != publication.head.block_id || header.parent != publication.head.block_id {
        return Ok(idle(true, Some("stale-template")));
    }
    let template = template_digest(header, version);
    let stale = || {
        (
            MiningCandidateStatus {
                active: Some(true),
                ..Default::default()
            },
            0,
            Some("stale-template"),
        )
    };
    if parent.point.height.checked_add(1) != Some(header.height)
        || header.network != parent.network.id()
        || header.producer != payout
        || header.fork != child_fork()
    {
        return Ok(stale());
    }
    let Some(replay) = replay else {
        let MiningActivity::Checked(checked) = observation.activity else {
            unreachable!("keyless checked activity");
        };
        if checked.binding().0 != publication {
            return Ok(stale());
        }
        let required = checked.required_bond();
        return Ok((
            MiningCandidateStatus {
                active: Some(true),
                mode: Some(checked.mode()),
                template: Some(template),
                version: Some(version),
                required: Some(required),
                bond: Some(0),
                ..Default::default()
            },
            0,
            parent_warning
                .or_else(|| (required != 0 && configured.is_some()).then_some("unavailable")),
        ));
    };
    if replay.parent != parent
        || replay.configured != configured
        || replay.template != template
        || replay.publication != publication
    {
        return Ok(stale());
    }

    let (mode, required, return_height) = if header.item_count == 0 {
        if header.bond != 0 || header.score_auth.is_some() {
            return Err(Failure::Unverified);
        }
        (MiningMode::Rowless, 0, None)
    } else {
        let (reward, tips) = replay.score_exposure;
        let required = replay
            .parameters
            .required(reward, tips)
            .map_err(|_| Failure::Unverified)?;
        if header.bond == 0 && header.score_auth.is_none() {
            (MiningMode::Full, required, None)
        } else {
            let proof_grant = header
                .score_auth
                .as_ref()
                .and_then(|proof| proof.as_slice().get(..32));
            if header.bond == 0 || header.bond != required || proof_grant.is_none() {
                return Err(Failure::Unverified);
            }
            if proof_grant != configured.as_ref().map(|id| id.as_slice()) {
                return Ok(stale());
            }
            let due = replay
                .parameters
                .grant_return(header.height)
                .map_err(|_| Failure::Unverified)?;
            (MiningMode::Backed, required, Some(due))
        }
    };
    let post = replay
        .post_tx
        .mining_grant(payout)
        .map_err(|_| Failure::Unverified)?;
    let post = post
        .as_ref()
        .map(|entry| -> Result<_> {
            let owner = replay
                .post_tx
                .account(payout)
                .map_err(|_| Failure::Unverified)?
                .ok_or(Failure::Unverified)?;
            Ok(GrantSnapshot {
                grant: entry.view(payout),
                owner_epoch: owner.auth_epoch,
            })
        })
        .transpose()?;
    let (usable, warning) = if let Some(id) = configured {
        authority(required, payout, id, replay.verified_key, grant, post)
    } else {
        (0, None)
    };
    Ok((
        MiningCandidateStatus {
            active: Some(true),
            mode: Some(mode),
            template: Some(template),
            version: Some(version),
            required: Some(required),
            bond: Some(header.bond),
            return_height,
            post_tx_free: post.map(|s| s.grant.free),
        },
        usable,
        warning,
    ))
}

fn grant_warning(grant: Option<GrantSnapshot<'_>>, configured: Hash) -> Option<&'static str> {
    match grant {
        None => Some("missing-grant"),
        Some(s) if s.grant.id != configured => Some("wrong-grant"),
        Some(s) if s.grant.epoch != s.owner_epoch => Some("stale-epoch"),
        Some(s) if s.grant.revoked => Some("revoked"),
        _ => None,
    }
}

fn authority(
    required: u128,
    payout: Hash,
    id: Hash,
    key: Option<&[u8]>,
    parent: Option<GrantSnapshot<'_>>,
    post: Option<GrantSnapshot<'_>>,
) -> (u128, Option<&'static str>) {
    let warning = grant_warning(parent, id).or_else(|| grant_warning(post, id));
    if required == 0 || warning.is_some() {
        return (0, warning);
    }
    let Some(verified_key) = key else {
        return (0, Some("unavailable"));
    };
    let authorization = GrantAuthorization {
        producer: payout,
        grant_id: id,
        verified_key,
    };
    match usable_bond(required, parent, post, authorization) {
        Ok(amount) => (amount, None),
        Err(GrantError::Funding) => (0, Some("short-grant")),
        Err(_) => (0, Some("unavailable")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_rules::grants::MiningGrant;

    #[test]
    fn c06_authority_checks_both_free_balances_and_both_grants() {
        let payout = [1; 32];
        let id = [2; 32];
        let key = [0; 1985];
        let funded = GrantSnapshot {
            grant: MiningGrant {
                owner: payout,
                id,
                epoch: 5,
                key: &key,
                limit: 1_000_000,
                free: 1_000_000,
                locked: 0,
                revoked: false,
            },
            owner_epoch: 5,
        };
        let mut short = funded;
        short.grant.free = 999_999;
        short.grant.locked = 1;
        let mut stale = funded;
        stale.owner_epoch += 1;
        let mut revoked = funded;
        revoked.grant.revoked = true;
        let mut replaced = funded;
        replaced.grant.id = [3; 32];
        for (changed, warning) in [
            (Some(short), "short-grant"),
            (Some(stale), "stale-epoch"),
            (Some(revoked), "revoked"),
            (Some(replaced), "wrong-grant"),
            (None, "missing-grant"),
        ] {
            for (parent, post) in [(changed, Some(funded)), (Some(funded), changed)] {
                assert_eq!(
                    authority(1_000_000, payout, id, Some(&key), parent, post),
                    (0, Some(warning))
                );
            }
        }
        let assess = |key| authority(1_000_000, payout, id, key, Some(funded), Some(funded));
        assert_eq!(assess(Some(&key)), (1_000_000, None));
        assert_eq!(assess(None), (0, Some("unavailable")));
        let mut wrong_key = key;
        wrong_key[1] = 1;
        assert_eq!(assess(Some(&wrong_key)), (0, Some("unavailable")));
    }
}
