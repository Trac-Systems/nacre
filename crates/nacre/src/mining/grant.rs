//! One non-refilling mining grant for the isolated host key (13 §3, 09).
//!
//! Only the human wallet funds (tag 42), revokes or closes (tag 43). Each
//! review is built from the checked head ledger, shown on the private
//! terminal and confirmed once. The confirmed bytes are the exact
//! transaction core the Master signs, and a setup's Tx ID is the grant ID
//! the host binds in its configuration. The mining signer has no path here.

use std::fmt::Write as _;

use nacre_codec::{Encode, Hash, HashContext, VarU64, h};
use nacre_crypto::{Net, PublicKey, SigningMessage, SigningPurpose, Witness};
use nacre_ledger::{
    AuthRule, AuthorityPolicy, Ledger, Proof, SettlementParameters, Signer, TxParticipant, TxSender,
};
use nacre_rules::grants::grant_setup_quote;

pub(crate) const KEY_BYTES: usize = 1985;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantRefusal {
    /// The key is not this host's isolated mining identity.
    NotFresh,
    /// The key is one of the owner's account keys or was enrolled before.
    KeyReuse,
    /// The payout already holds a grant. Grants never refill.
    Refill,
    /// No live grant with this ID for the owner.
    NoGrant,
    /// Revoked with principal still locked. Close after the last return.
    Pending,
    /// Spendable balance is below the limit, storage deposit and fee reserve.
    Funds,
    /// The nonce, lane, expiry or domain does not match the checked head.
    Stale,
    Invalid,
}

/// Human-supplied transaction terms, checked against the head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Terms {
    pub(crate) net: Net,
    /// The child height the transaction targets.
    pub(crate) height: u64,
    pub(crate) owner: Hash,
    pub(crate) lane: u16,
    pub(crate) nonce: u64,
    pub(crate) max_base_fee: u128,
    pub(crate) tip: u128,
    pub(crate) unit_limit: u64,
    pub(crate) valid_until: u64,
}

impl Terms {
    fn fee_reserve(self) -> Option<u128> {
        nacre_ledger::base_fee(self.max_base_fee, self.unit_limit)
            .ok()
            .and_then(|fee| fee.checked_add(self.tip))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    /// Tag 42 with the non-replenishing limit and the storage deposit.
    Setup { limit: u128, deposit: u128 },
    /// Tag 43 while principal is locked. Returns follow at h+25.
    Revoke {
        grant: Hash,
        free: u128,
        locked: u128,
    },
    /// Tag 43 after the last return: free principal and deposit come back.
    Close { grant: Hash, returned: u128 },
}

/// One reviewed tag 42 or 43 action. It can be confirmed only once.
#[derive(Debug)]
pub(crate) struct Review {
    terms: Terms,
    policy: AuthorityPolicy,
    action: Vec<u8>,
    kind: Kind,
    text: String,
}

/// The exact confirmed core. Its ID is the grant ID for a setup.
#[derive(Debug)]
pub(crate) struct Confirmed {
    net: Net,
    core: Vec<u8>,
    id: Hash,
}

/// Short public fingerprint of a canonical key.
pub(crate) fn fingerprint(key: &[u8]) -> Hash {
    h(HashContext::Account, key)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn contains_key(rule: &AuthRule, key: &PublicKey) -> bool {
    match rule {
        AuthRule::Single(current) => current.as_ref() == key,
        AuthRule::Threshold { keys, .. } => {
            keys.as_slice().iter().any(|slot| slot.key.as_ref() == key)
        }
        AuthRule::Recovery {
            primary, recovery, ..
        } => contains_key(primary, key) || contains_key(recovery, key),
    }
}

impl Review {
    /// Tag 42 for the host's fresh identity only. `enrolled` lists the
    /// fingerprints of keys this host enrolled before, open or closed.
    pub(crate) fn setup(
        ledger: &Ledger,
        settlement: &SettlementParameters,
        terms: Terms,
        host_key: &[u8; KEY_BYTES],
        key: &[u8],
        limit: u128,
        enrolled: &[Hash],
    ) -> Result<Self, GrantRefusal> {
        if key != host_key.as_slice() {
            return Err(GrantRefusal::NotFresh);
        }
        let public = PublicKey::from_nbe(key).map_err(|_| GrantRefusal::Invalid)?;
        if !matches!(public, PublicKey::Hybrid { .. }) || public.validate().is_err() {
            return Err(GrantRefusal::Invalid);
        }
        if enrolled.contains(&fingerprint(key)) {
            return Err(GrantRefusal::KeyReuse);
        }
        let account = Self::owner(ledger, terms)?;
        let auth = account.auth.as_ref().ok_or(GrantRefusal::Invalid)?;
        if contains_key(auth, &public) {
            return Err(GrantRefusal::KeyReuse);
        }
        if ledger
            .mining_grant(terms.owner)
            .map_err(|_| GrantRefusal::Invalid)?
            .is_some()
        {
            return Err(GrantRefusal::Refill);
        }
        if limit == 0 {
            return Err(GrantRefusal::Invalid);
        }
        // Quote storage at the first-use rate of the signed rate cap, the
        // largest rate the inclusion can face (08 §2.2).
        let rate = nacre_ledger::first_use_deposit_rate(terms.max_base_fee)
            .map_err(|_| GrantRefusal::Invalid)?;
        let deposit = grant_setup_quote(true, rate)
            .map_err(|_| GrantRefusal::Invalid)?
            .deposit;
        let needed = limit
            .checked_add(deposit)
            .and_then(|sum| sum.checked_add(terms.fee_reserve()?))
            .ok_or(GrantRefusal::Funds)?;
        if account.balance < needed {
            return Err(GrantRefusal::Funds);
        }
        let mut action = vec![42];
        action.extend_from_slice(key);
        limit.encode(&mut action);
        let kind = Kind::Setup { limit, deposit };
        let mut text = Self::header(terms, "Fund one mining grant (tag 42)");
        let _ = writeln!(text, "Mining key fingerprint: {}", hex(&fingerprint(key)));
        let _ = writeln!(text, "Non-replenishing limit: {limit}");
        let _ = writeln!(
            text,
            "Storage deposit: {deposit}, returned on the final close"
        );
        let _ = writeln!(
            text,
            "A stolen mining key can lose the whole remaining grant on this branch. \
             It cannot send funds, refill the grant or redirect a backed payout. \
             Only this wallet can revoke or close it."
        );
        Ok(Self {
            terms,
            policy: settlement.authority_policy(),
            action,
            kind,
            text,
        })
    }

    /// Tag 43 for the owner's live grant: revoke while principal is
    /// locked, or close once every lock has returned.
    pub(crate) fn close(
        ledger: &Ledger,
        settlement: &SettlementParameters,
        terms: Terms,
        grant: Hash,
    ) -> Result<Self, GrantRefusal> {
        let account = Self::owner(ledger, terms)?;
        let entry = ledger
            .mining_grant(terms.owner)
            .map_err(|_| GrantRefusal::Invalid)?
            .filter(|entry| entry.id == grant)
            .ok_or(GrantRefusal::NoGrant)?;
        if account.balance < terms.fee_reserve().ok_or(GrantRefusal::Funds)? {
            return Err(GrantRefusal::Funds);
        }
        let kind = match (entry.locked, entry.revoked) {
            (0, _) => Kind::Close {
                grant,
                returned: entry
                    .free
                    .checked_add(entry.deposit)
                    .ok_or(GrantRefusal::Invalid)?,
            },
            (_, true) => return Err(GrantRefusal::Pending),
            (locked, false) => Kind::Revoke {
                grant,
                free: entry.free,
                locked,
            },
        };
        let mut action = vec![43];
        grant.encode(&mut action);
        let mut text = match kind {
            Kind::Revoke { free, locked, .. } => {
                let mut text = Self::header(terms, "Revoke the mining grant (tag 43)");
                let _ = writeln!(
                    text,
                    "Free {free} stops backing now. Locked {locked} returns at each lock's \
                     height plus 25. Close again after the last return to recover it."
                );
                text
            }
            Kind::Close { returned, .. } => {
                let mut text = Self::header(terms, "Close the mining grant (tag 43)");
                let _ = writeln!(text, "Returns principal and deposit: {returned}");
                text
            }
            Kind::Setup { .. } => return Err(GrantRefusal::Invalid),
        };
        let _ = writeln!(text, "Grant: {}", hex(&grant));
        Ok(Self {
            terms,
            policy: settlement.authority_policy(),
            action,
            kind,
            text,
        })
    }

    fn owner(ledger: &Ledger, terms: Terms) -> Result<nacre_ledger::Account, GrantRefusal> {
        let account = ledger
            .account(terms.owner)
            .map_err(|_| GrantRefusal::Invalid)?
            .ok_or(GrantRefusal::Invalid)?;
        let next = account
            .lanes
            .get(usize::from(terms.lane))
            .copied()
            .ok_or(GrantRefusal::Stale)?;
        if next != terms.nonce
            || terms.valid_until < terms.height
            || terms.height == 0
            || terms.unit_limit == 0
        {
            return Err(GrantRefusal::Stale);
        }
        Ok(account)
    }

    fn header(terms: Terms, title: &str) -> String {
        let mut text = format!("{title}\n");
        let _ = writeln!(
            text,
            "Domain: network {} fork {}",
            terms.net.network_id(),
            terms.net.fork_id()
        );
        let _ = writeln!(text, "Owner and payout: {}", hex(&terms.owner));
        let _ = writeln!(
            text,
            "Fee reserve: up to {} (base fee {} per unit, {} units, tip {})",
            terms.fee_reserve().unwrap_or(u128::MAX),
            terms.max_base_fee,
            terms.unit_limit,
            terms.tip
        );
        let _ = writeln!(text, "Valid through height {}", terms.valid_until);
        text
    }

    #[cfg(test)]
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    /// Confirm the shown text once. The review is consumed either way.
    pub(crate) fn confirm<E: From<GrantRefusal>>(
        self,
        approve: impl FnOnce(&str) -> Result<(), E>,
    ) -> Result<Confirmed, E> {
        approve(&self.text)?;
        let terms = self.terms;
        let mut core = vec![1, 0];
        terms.net.network_id().encode(&mut core);
        terms.net.fork_id().encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: terms.owner,
                lane: terms.lane,
                nonce: terms.nonce,
                initial: None,
            },
            signer: Signer::Master,
        }
        .encode_with_caps(self.policy.caps, &mut core)
        .map_err(|_| GrantRefusal::Invalid)?;
        terms.max_base_fee.encode(&mut core);
        terms.tip.encode(&mut core);
        terms.unit_limit.encode(&mut core);
        terms.valid_until.encode(&mut core);
        core.push(0); // No sponsor.
        VarU64(1).encode(&mut core);
        core.extend_from_slice(&self.action);
        core.push(0); // No memo.
        Ok(Confirmed {
            net: terms.net,
            id: h(HashContext::Tx, &core),
            core,
        })
    }
}

impl Confirmed {
    /// The Tx ID. For a setup this is the grant ID to configure.
    pub(crate) fn id(&self) -> Hash {
        self.id
    }

    #[cfg(test)]
    pub(crate) fn core(&self) -> &[u8] {
        &self.core
    }

    /// The Master transaction signing message for these exact bytes.
    pub(crate) fn message(&self) -> Result<SigningMessage, GrantRefusal> {
        SigningMessage::from_core(self.net, SigningPurpose::Tx, &self.core)
            .map_err(|_| GrantRefusal::Invalid)
    }

    /// The signed transaction with the Master's witness and no payer proof.
    pub(crate) fn finish(self, witness: Witness) -> Result<Vec<u8>, GrantRefusal> {
        let mut wire = vec![1, 0];
        wire.extend_from_slice(&self.core);
        Proof::new(vec![witness])
            .map_err(|_| GrantRefusal::Invalid)?
            .encode(&mut wire);
        wire.push(0);
        Ok(wire)
    }
}
