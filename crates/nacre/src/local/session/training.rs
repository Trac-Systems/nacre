//! The node's own signer for training filings: the installed automation
//! session (spec 08 §4 permissions 48 and 49, spec 16 "Session pledge
//! permission" 47).
//!
//! The person grants the session once with the main key and installs its
//! seed in the node's private `sessions` directory, the same path the node
//! signs session payments with. From then on the node signs a prepared
//! commitment, its pledge and the opening itself. The key never leaves the
//! node, and the producer's replay checks every signature it makes like any
//! other authority.

use nacre_codec::{Encode, Hash};
use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
use nacre_ledger::{
    AuthorityCaps, AuthorityContent, Proof, Signer, SigningContext, TRAINING_PLEDGE,
};
use nacre_order::node::ReadPin;

use crate::{
    failure::{Failure, RefusalReason},
    local::{daemon::Node, manifest::schema::Code},
};

/// Session permission 48: sign the commitment core.
pub(in crate::local) const COMMIT: u8 = 48;
/// Session permission 49: sign the opening.
pub(in crate::local) const OPEN: u8 = 49;
/// Session permission 47: sign the author pledge of a version 8 record.
pub(in crate::local) const PLEDGE: u8 = TRAINING_PLEDGE;

/// Session key IDs looked at per account, newest first. An account adds a
/// key at most once per transaction, so its live automation key is among
/// its newest.
const SCAN: u32 = 256;

/// The installed session the node signs with.
pub(in crate::local) struct Installed {
    key_id: u32,
    secret: HybridSecretKey,
    net: Net,
}

/// The newest session key of `account` on the checked head that holds
/// every permission in `permissions`, has no co-key, is current for the
/// account's rule epoch, is not expired at the next height, and whose seed
/// the node holds. Without one the filing needs a person: grant such a key
/// once with the main key and install its seed.
pub(in crate::local) fn installed(
    node: &Node,
    pin: &ReadPin<'_>,
    net: Net,
    account: Hash,
    permissions: &[u8],
) -> Result<Installed, Code> {
    installed_through(node, pin, net, account, permissions, (0, 0))
}

/// Find one installed key that covers the entire filing and its gross debit.
pub(in crate::local) fn installed_through(
    node: &Node,
    pin: &ReadPin<'_>,
    net: Net,
    account: Hash,
    permissions: &[u8],
    (through, gross): (u64, u128),
) -> Result<Installed, Code> {
    let next = pin.at().height.checked_add(1).ok_or(Code::Expired)?;
    let ledger = pin.ledger().ledger();
    let Some(body) = ledger.account(account).map_err(|_| Code::Unverified)? else {
        return Err(missing());
    };
    if body.auth.is_none() {
        return Err(missing());
    }
    let newest = body.session_key_next_id;
    for key_id in (newest.saturating_sub(SCAN)..newest).rev() {
        let Some(entry) = ledger
            .session(account, key_id)
            .map_err(|_| Code::Unverified)?
        else {
            continue;
        };
        let grant = &entry.grant;
        if entry.epoch != body.auth_epoch
            || grant.co_key.is_some()
            || next.max(through) >= grant.expiry_height
            || !permissions.iter().all(|&bit| grant.permits(bit))
        {
            continue;
        }
        if gross != 0
            && entry
                .remaining(next, [0; 32])
                .map_err(|_| Code::Unverified)?
                < gross
        {
            continue;
        }
        let secret = match node.20.signer(account, key_id) {
            Ok(secret) => secret,
            Err(Code::HumanActionRequired) => continue,
            Err(code) => return Err(code),
        };
        if secret.public_key().map_err(|_| Code::Unverified)? != *grant.key {
            continue;
        }
        return Ok(Installed {
            key_id,
            secret,
            net,
        });
    }
    Err(missing())
}

/// The refusal when no installed session holds the needed permissions.
pub(in crate::local) fn missing() -> Code {
    Failure::Refused(RefusalReason::NoTrainingSession).request_code()
}

impl Installed {
    pub(in crate::local) fn key_id(&self) -> u32 {
        self.key_id
    }

    /// The encoded session authority over `wire` for `purpose`. A version 8
    /// core or opening signs under its own record version.
    pub(in crate::local) fn sign(
        &self,
        purpose: SigningPurpose,
        wire: &[u8],
        caps: AuthorityCaps,
    ) -> Result<Vec<u8>, Code> {
        let message = if wire.starts_with(&nacre_rules::PLEDGED_VERSION.to_le_bytes()) {
            SigningMessage::from_core_version(self.net, purpose, nacre_rules::PLEDGED_VERSION, wire)
                .map_err(|_| Code::Unverified)?
        } else {
            SigningContext::from_core(self.net, purpose, purpose.signer_role(), wire)
                .map_err(|_| Code::Unverified)?
                .message()
                .clone()
        };
        let witness = self.secret.sign(&message).map_err(|_| Code::Unverified)?;
        AuthorityContent {
            signer: Signer::Session {
                key_id: self.key_id,
            },
            initial: None,
            proof: Proof::new(vec![witness]).map_err(|_| Code::Unverified)?,
        }
        .to_nbe(caps)
        .map_err(|_| Code::TooLarge)
    }

    /// Everything a commitment carries after its core: the commitment
    /// authority, no sponsor, and for a version 8 core the author pledge.
    pub(in crate::local) fn commitment_tail(
        &self,
        core: &[u8],
        pledged: bool,
        caps: AuthorityCaps,
    ) -> Result<Vec<u8>, Code> {
        let mut tail = self.sign(SigningPurpose::CommitSign, core, caps)?;
        false.encode(&mut tail);
        if pledged {
            tail.extend(self.sign(SigningPurpose::SafetyPledge, core, caps)?);
        }
        Ok(tail)
    }
}

/// The permissions a commitment needs: 48, and 47 for its pledge.
pub(in crate::local) fn commitment_permissions(pledged: bool) -> &'static [u8] {
    if pledged {
        &[COMMIT, PLEDGE]
    } else {
        &[COMMIT]
    }
}
