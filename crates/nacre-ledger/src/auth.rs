//! Account authority, training and producer score authentication.

use nacre_codec::{Decode, Encode, Error, List, Reader, impl_nbe_struct};
use nacre_crypto::PublicKey;

mod actions;
pub(crate) use actions::{BountyAction, NativeAction};
pub use actions::{read_item_dispute, read_provider_dispute};
mod filing_wire;
pub use filing_wire::{CompactFiling, safety as evidence_records};
mod policy;
mod proof;
mod score;
mod session;
mod training;
mod transaction;
mod transition;
mod verify;

pub use policy::AuthorityPolicy;
pub use proof::{AuthorityCaps, AuthorityContent, Proof, Signer};
#[cfg(test)]
pub use score::verify_score;
pub use score::{
    BACKED_HEADER_BYTES, MINING_PROOF_BYTES, SCORE_CORE_BYTES, SCORE_PREFIX_BYTES,
    ScoreAttestation, ScoreTemplate, score_signing_message, verify_mining_score,
    verify_mining_score_rows,
};
pub use session::{
    ANNOUNCE_RENEWAL, AssetLimit, CallRule, ESCROW_REFUND, FOUNDING_SESSION_ACTIONS, NAME_RENEW,
    Ring, RingSlot, SAFETY_SESSION_ACTIONS, SCORE_CLAIM, SESSION_ACTIONS, STAKE_WITHDRAW,
    SessionEntry, SessionGrant, TAB_REDEEM, TRAINING_PLEDGE,
};
pub use training::{
    TrainingAttempt, VerifiedCommitment, verify_commitment, verify_pledged_commitment,
    verify_reveal,
};
pub use transaction::{
    SAFETY_SIGNED_TX_BYTES, SignedTx, SignedTxFrame, TransactionAuthority, TransactionRequest,
    TxParticipant, TxSender, UnsignedTx, decode_tx,
};
pub(crate) use transaction::{fee_reserve, next_nonce};
pub use transition::{AuthorityAction, apply_authority_action};
pub(crate) use transition::{apply_action, install_initial, validate_account_funding};
pub use verify::{
    AccountSigningContext, ResolvedSigningKey, SessionKeys, SigningContext,
    TrainingDelegationScope, training_delegation_core,
};

// 08 §3 PublicKey has fixed payload lengths. All enabled hybrid variants
// fit even the minimum supported 06 KeyBytes parameter (2048).
const HYBRID_LEN: usize = 1985;
const SLH_LEN: usize = 65;
const PASSKEY_LEN: usize = 34;

fn public_key_len(key: &PublicKey) -> usize {
    match key {
        PublicKey::Hybrid { .. } => HYBRID_LEN,
        PublicKey::HybridSlh { .. } => SLH_LEN,
        PublicKey::Passkey { .. } => PASSKEY_LEN,
    }
}

fn decode_public_key(reader: &mut Reader<'_>) -> Result<PublicKey, Error> {
    reader.require(1)?;
    let len = match reader.remaining_bytes()[0] {
        0 => HYBRID_LEN,
        1 => SLH_LEN,
        2 => PASSKEY_LEN,
        tag => return Err(Error::UnknownEnumTag(tag)),
    };
    PublicKey::from_nbe(reader.take(len)?).map_err(|_| Error::InvalidValue("public key encoding"))
}

fn is_hybrid(key: &PublicKey) -> bool {
    !matches!(key, PublicKey::Passkey { .. })
}

fn validate_key(key: &PublicKey) -> Result<(), Error> {
    key.validate()
        .map_err(|_| Error::InvalidValue("authority public key"))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WeightedKey {
    pub key: Box<PublicKey>,
    pub weight: u16,
}

impl Encode for WeightedKey {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.key.to_nbe());
        self.weight.encode(out);
    }
}

impl Decode for WeightedKey {
    const MIN_ENCODED_LEN: usize = PASSKEY_LEN + 2;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            key: Box::new(decode_public_key(reader)?),
            weight: u16::decode(reader)?,
        })
    }
}

/// An external account authority, with at most one Recovery wrapper. Tag 3
/// (Contract) is disabled in this format. Cryptographic validation and
/// active authority/witness capacity checks belong to rule admission (08 §3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthRule {
    Single(Box<PublicKey>),
    Threshold {
        threshold: u16,
        keys: List<WeightedKey, 3>,
    },
    Recovery {
        primary: Box<AuthRule>,
        recovery: Box<AuthRule>,
        delay: u32,
    },
}

impl AuthRule {
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Single(key) => 1 + public_key_len(key),
            Self::Threshold { keys, .. } => {
                1 + 2
                    + 1
                    + keys
                        .as_slice()
                        .iter()
                        .map(|entry| public_key_len(&entry.key) + 2)
                        .sum::<usize>()
            }
            Self::Recovery {
                primary, recovery, ..
            } => 1 + primary.encoded_len() + recovery.encoded_len() + 4,
        }
    }

    /// Canonical ordering for proposed rules before semantic dispatch checks.
    fn validate_order(&self) -> Result<(), Error> {
        match self {
            Self::Single(_) => Ok(()),
            Self::Threshold { keys, .. } => {
                if keys
                    .as_slice()
                    .windows(2)
                    .any(|p| p[0].key.to_nbe() >= p[1].key.to_nbe())
                {
                    return Err(Error::NonIncreasingSet);
                }
                Ok(())
            }
            Self::Recovery {
                primary, recovery, ..
            } => {
                primary.validate_order()?;
                recovery.validate_order()
            }
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Single(key) => {
                if !is_hybrid(key) {
                    return Err(Error::InvalidValue("Single key type"));
                }
            }
            Self::Threshold { threshold, keys } => {
                let mut previous = None;
                let mut total = 0u32;
                let mut passkey_weight = 0u32;
                for entry in keys.as_slice() {
                    let encoded = entry.key.to_nbe();
                    if previous.as_ref().is_some_and(|prev| prev >= &encoded) {
                        return Err(Error::NonIncreasingSet);
                    }
                    previous = Some(encoded);
                    if entry.weight == 0 {
                        return Err(Error::InvalidValue("threshold key weight"));
                    }
                    total += u32::from(entry.weight);
                    if !is_hybrid(&entry.key) {
                        passkey_weight += u32::from(entry.weight);
                    }
                }
                if u32::from(*threshold) > total || u32::from(*threshold) <= passkey_weight {
                    return Err(Error::InvalidValue("authority threshold"));
                }
            }
            Self::Recovery {
                primary,
                recovery,
                delay,
            } => {
                if !(1..=52560).contains(delay)
                    || matches!(**primary, Self::Recovery { .. })
                    || matches!(**recovery, Self::Recovery { .. })
                {
                    return Err(Error::InvalidValue("recovery authority"));
                }
                primary.validate()?;
                recovery.validate()?;
            }
        }
        Ok(())
    }

    /// Check every key at authority admission and use, including inactive
    /// Threshold slots and both children of a Recovery rule.
    pub fn validate_keys(&self) -> Result<(), Error> {
        self.validate()?;
        self.check_keys()
    }

    /// Maximum first-use Master AuthorityContent size, filling every
    /// primary slot including maximal legal WebAuthn assertion fields.
    /// This is a structural size calculation usable before key admission.
    pub fn maximum_master_authority_len(&self) -> Result<usize, Error> {
        self.validate()?;
        let primary = match self {
            Self::Recovery { primary, .. } => primary.as_ref(),
            rule => rule,
        };
        let proof = match primary {
            Self::Single(key) => 1 + maximum_witness_len(key),
            Self::Threshold { keys, .. } => {
                1 + keys
                    .as_slice()
                    .iter()
                    .map(|entry| maximum_witness_len(&entry.key))
                    .sum::<usize>()
            }
            Self::Recovery { .. } => return Err(Error::InvalidValue("nested recovery authority")),
        };
        // v, Master, Some initial, whole rule, and proof count and slots.
        Ok(4 + self.encoded_len() + proof)
    }

    /// Maximum proof count and slots for the selected role: the primary for
    /// Master and the recovery child for Recovery, filling every slot.
    pub(crate) fn maximum_proof_len(&self, signer: &Signer) -> Result<usize, Error> {
        self.validate()?;
        let selected = match (self, signer) {
            (Self::Recovery { primary, .. }, Signer::Master) => primary.as_ref(),
            (Self::Recovery { recovery, .. }, Signer::Recovery) => recovery.as_ref(),
            (rule, Signer::Master) => rule,
            _ => return Err(Error::InvalidValue("recovery signer")),
        };
        Ok(1 + match selected {
            Self::Single(key) => maximum_witness_len(key),
            Self::Threshold { keys, .. } => keys
                .as_slice()
                .iter()
                .map(|entry| maximum_witness_len(&entry.key))
                .sum(),
            Self::Recovery { .. } => return Err(Error::InvalidValue("nested recovery authority")),
        })
    }

    /// Check the first-use Master score attestation under the active 06 caps.
    /// The full Tx admission layer also checks rotation and recovery actions
    /// and the corresponding deposits and transaction size limits (08 §3).
    pub fn validate_master_capacity(
        &self,
        caps: AuthorityCaps,
        header_bytes: usize,
    ) -> Result<(), Error> {
        self.validate_keys()?;
        let content = self.maximum_master_authority_len()?;
        if content > caps.authority_bytes {
            return Err(Error::LengthLimit {
                length: content as u64,
                max: caps.authority_bytes,
            });
        }
        let length = 547 + proof::counted_len(content);
        if length > header_bytes {
            return Err(Error::LengthLimit {
                length: length as u64,
                max: header_bytes,
            });
        }
        Ok(())
    }

    fn check_keys(&self) -> Result<(), Error> {
        match self {
            Self::Single(key) => validate_key(key)?,
            Self::Threshold { keys, .. } => {
                for entry in keys.as_slice() {
                    validate_key(&entry.key)?;
                }
            }
            Self::Recovery {
                primary, recovery, ..
            } => {
                primary.check_keys()?;
                recovery.check_keys()?;
            }
        }
        Ok(())
    }

    fn decode_rule(reader: &mut Reader<'_>, allow_recovery: bool) -> Result<Self, Error> {
        match u8::decode(reader)? {
            0 => Ok(Self::Single(Box::new(decode_public_key(reader)?))),
            1 => Ok(Self::Threshold {
                threshold: u16::decode(reader)?,
                keys: List::decode(reader)?,
            }),
            2 if allow_recovery => Ok(Self::Recovery {
                primary: Box::new(Self::decode_rule(reader, false)?),
                recovery: Box::new(Self::decode_rule(reader, false)?),
                delay: u32::decode(reader)?,
            }),
            2 => Err(Error::InvalidValue("nested recovery authority")),
            3 => Err(Error::InvalidValue("disabled contract authority")),
            tag => Err(Error::UnknownEnumTag(tag)),
        }
    }
}

pub(crate) fn maximum_witness_len(key: &PublicKey) -> usize {
    match key {
        PublicKey::Hybrid { .. } => 3374,
        PublicKey::HybridSlh { .. } => 7921,
        PublicKey::Passkey { .. } => 1 + proof::counted_len(512) + proof::counted_len(1024) + 64,
    }
}

impl Encode for AuthRule {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Single(key) => {
                0u8.encode(out);
                out.extend_from_slice(&key.to_nbe());
            }
            Self::Threshold { threshold, keys } => {
                1u8.encode(out);
                threshold.encode(out);
                keys.encode(out);
            }
            Self::Recovery {
                primary,
                recovery,
                delay,
            } => {
                2u8.encode(out);
                primary.encode(out);
                recovery.encode(out);
                delay.encode(out);
            }
        }
    }
}

impl Decode for AuthRule {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let rule = Self::decode_rule(reader, true)?;
        rule.validate()?;
        Ok(rule)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRecovery {
    pub new_auth: AuthRule,
    pub finish: u64,
}

impl_nbe_struct!(PendingRecovery {
    new_auth: AuthRule,
    finish: u64
});

impl PendingRecovery {
    pub fn encoded_len(&self) -> usize {
        self.new_auth.encoded_len() + 8
    }
}
