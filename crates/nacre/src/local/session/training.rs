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
    principal: &str,
    account: Hash,
    permissions: &[u8],
) -> Result<Installed, Code> {
    installed_through(node, pin, net, principal, account, permissions, (0, 0))
}

/// Find one installed key that covers the entire filing and its gross debit.
pub(in crate::local) fn installed_through(
    node: &Node,
    pin: &ReadPin<'_>,
    net: Net,
    principal: &str,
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
    let selected = crate::local::training_keys::install::training_id(&node.2, account)?;
    let candidates = selected.map_or(newest.saturating_sub(SCAN)..newest, |id| {
        id..id.saturating_add(1)
    });
    for key_id in candidates.rev() {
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
        if selected.is_none()
            && crate::local::training_keys::install::is_managed(&node.2, account, key_id)?
        {
            continue;
        }
        let managed = crate::local::training_keys::install::managed(
            node, pin, principal, account, key_id, false,
        )?;
        if let Some(row) = &managed {
            if selected != Some(key_id) || row.expiry <= next.max(through) {
                return Err(Code::PermissionDenied);
            }
            let (opening, _) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
            let current = opening
                .account(account)
                .map_err(|_| Code::Unverified)?
                .ok_or(Code::Unverified)?;
            if current.auth_epoch != entry.epoch
                || current.auth.is_none()
                || opening
                    .session(account, key_id)
                    .map_err(|_| Code::Unverified)?
                    .as_ref()
                    != Some(&entry)
            {
                return Err(Code::PermissionDenied);
            }
            if gross > opening.spendable(account).map_err(|_| Code::Unverified)? {
                return Err(Code::InsufficientFunds);
            }
        } else if selected.is_some() {
            return Err(Code::PermissionDenied);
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

/// Managed commitments and their pledges must both use the locally
/// approved key. Consensus proof verification remains the producer's job.
pub(in crate::local) fn check_tail(
    tail: &[u8],
    expected: u32,
    policy: nacre_ledger::AuthorityPolicy,
) -> Result<(), Code> {
    use nacre_codec::{Decode, Reader};
    let mut reader = Reader::new(tail);
    let check = |reader: &mut Reader<'_>| {
        let content = AuthorityContent::read(reader, policy.caps).map_err(|_| Code::Unverified)?;
        if content.signer != (Signer::Session { key_id: expected }) || content.initial.is_some() {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    };
    check(&mut reader)?;
    if bool::decode(&mut reader).map_err(|_| Code::Unverified)? {
        return Err(Code::PermissionDenied);
    }
    if policy.safety {
        check(&mut reader)?;
    }
    if reader.remaining() != 0 {
        return Err(Code::Unverified);
    }
    Ok(())
}

/// The permissions a commitment needs: 48, and 47 for its pledge.
pub(in crate::local) fn commitment_permissions(pledged: bool) -> &'static [u8] {
    if pledged {
        &[COMMIT, PLEDGE]
    } else {
        &[COMMIT]
    }
}

/// The grant for session signatures is independent of work and filing
/// accounting. Reserve a commitment once before releasing any signature.
/// An opening consumes its own request and never charges the pledge again.
pub(in crate::local) fn charge(
    node: &Node,
    pin: &ReadPin<'_>,
    principal: &str,
    account: Hash,
    journal: &mut crate::local::journal::Journal,
    effect: Hash,
    cost: Option<(u128, u128)>,
) -> Result<(), Code> {
    use crate::local::{
        journal::{AttemptId, Debit, EffectId, Reservation},
        training_keys::install,
        units::BaseAmount,
    };
    let Some(id) = install::training_id(&node.2, account)? else {
        return Ok(());
    };
    let row = install::managed(node, pin, principal, account, id, false)?
        .ok_or(Code::PermissionDenied)?;
    let limits = row.check(&node.20, id)?;
    let mut debit = Debit::default();
    if let Some((fee, pledge)) = cost {
        let used = journal.usage(limits.grant)?;
        if limits.caps.requests.saturating_sub(used.requests) < 2 {
            return Err(Code::LimitExceeded);
        }
        debit.fees = BaseAmount::new(fee);
        debit.spend = BaseAmount::new(pledge);
    }
    let attempt = AttemptId(blake3::derive_key("nacre/local/session-filing/v1", &effect));
    let reservation = Reservation {
        effect: EffectId(effect),
        debit,
    };
    journal.reserve_checked::<Code>(
        limits.grant,
        attempt,
        reservation,
        &limits.caps,
        None,
        || {
            if node.0.is_published(pin.snapshot()) {
                Ok(())
            } else {
                Err(Code::StaleReference)
            }
        },
    )?;
    Ok(())
}
