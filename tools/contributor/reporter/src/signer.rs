//! The reporter's own Master signer.
//!
//! It signs only a canonical, sole, self-paid Tx 3 action 58 or 59 of its
//! own account and lane, under the exact deadline rules of the pair. Every
//! other use is refused: transfers, batches, other tags, delegation,
//! sponsorship, recovery, sessions, generic messages, relay requests and
//! key export. No method returns key material. This restriction is local.

use std::fmt;

use nacre_codec::{Encode, HashContext, VarU64, h};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_host::custody::{Store, Zeroizing};
use nacre_ledger::{
    AccountSigningContext, AuthRule, AuthorityPolicy, Proof, Signer, UnsignedTx,
    evidence::SafetyAction,
};

use crate::{Error, Hash, Result};

/// Blocks after c within which 59 may be included.
pub const OPEN_WINDOW: u64 = 32;
/// Seed bytes of one hybrid Master key: ML-DSA then Ed25519.
pub const SEED_BYTES: usize = 64;

/// What the next signature must be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Expect {
    /// Action 58 included exactly at `c`.
    Commit { c: u64, nonce: u64 },
    /// Action 59 opening `reservation`, the 58 Tx ID included at `c`.
    Open {
        c: u64,
        nonce: u64,
        reservation: Hash,
    },
}

/// The account binding the signer checks before every signature.
#[derive(Clone, Copy, Debug)]
pub struct Binding {
    pub net: Net,
    pub lane: u16,
    pub expiry: u64,
    pub policy: AuthorityPolicy,
    pub max_base_fee: u128,
    pub tip: u128,
    pub commit_units: u64,
    pub open_units: u64,
}

pub struct MasterSigner {
    key: HybridSecretKey,
    rule: AuthRule,
    account: Hash,
    binding: Binding,
}

impl fmt::Debug for MasterSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterSigner")
            .field("account", &crate::hex(&self.account))
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// The account ID of a single-key Master rule.
pub fn account_of(rule: &AuthRule) -> Hash {
    h(HashContext::Account, &rule.encode_to_vec())
}

impl MasterSigner {
    /// Import seeds. Callers keep them only inside the custody store.
    pub fn from_seeds(seeds: &[u8; SEED_BYTES], binding: Binding) -> Result<Self> {
        let (ml_dsa, ed25519) = seeds.split_at(32);
        let key = HybridSecretKey::from_seeds(
            ml_dsa.try_into().map_err(|_| Error::Invalid("key seed"))?,
            ed25519.try_into().map_err(|_| Error::Invalid("key seed"))?,
        )
        .map_err(|_| Error::Invalid("key seed"))?;
        let rule = AuthRule::Single(Box::new(
            key.public_key().map_err(|_| Error::Invalid("key"))?,
        ));
        Ok(Self {
            account: account_of(&rule),
            key,
            rule,
            binding,
        })
    }

    /// Open the installed key from the OS custody store and require that it
    /// controls `account`.
    pub fn open(
        store: &dyn Store,
        name: &Hash,
        sealed: &[u8],
        account: Hash,
        binding: Binding,
    ) -> Result<Self> {
        let secret = store.open(name, sealed)?;
        let seeds: Zeroizing<[u8; SEED_BYTES]> = Zeroizing::new(
            secret
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("installed key"))?,
        );
        let signer = Self::from_seeds(&seeds, binding)?;
        if signer.account != account {
            return Err(Error::Unauthorized(
                "installed key controls another account",
            ));
        }
        Ok(signer)
    }

    /// Generate a fresh key inside the custody store. Only the sealed
    /// handle and the public account leave this function.
    pub fn install(store: &dyn Store, name: &Hash, binding: Binding) -> Result<(Vec<u8>, Hash)> {
        let mut seeds = Zeroizing::new([0u8; SEED_BYTES]);
        getrandom::fill(seeds.as_mut()).map_err(|_| Error::Invalid("randomness"))?;
        let signer = Self::from_seeds(&seeds, binding)?;
        let sealed = store.seal(name, seeds.as_slice())?;
        Ok((sealed, signer.account))
    }

    pub fn account(&self) -> Hash {
        self.account
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The canonical sole, self-paid Tx core for one safety action. The
    /// first transaction of the account reveals its rule.
    pub fn core(
        &self,
        nonce: u64,
        valid_until: u64,
        reveal: bool,
        units: u64,
        action: &[u8],
    ) -> Vec<u8> {
        let binding = &self.binding;
        let mut core = binding.policy.transaction_version().encode_to_vec();
        binding.net.network_id().encode(&mut core);
        binding.net.fork_id().encode(&mut core);
        self.account.encode(&mut core);
        binding.lane.encode(&mut core);
        nonce.encode(&mut core);
        core.push(0);
        if reveal {
            core.push(1);
            self.rule.encode(&mut core);
        } else {
            core.push(0);
        }
        binding.max_base_fee.encode(&mut core);
        binding.tip.encode(&mut core);
        units.encode(&mut core);
        valid_until.encode(&mut core);
        core.push(0);
        VarU64(1).encode(&mut core);
        core.extend(action);
        core.push(0);
        core
    }

    /// Check `core` against the pair rules, then sign it. The returned bytes
    /// are the complete SignedTx.
    pub fn sign_safety(&self, core: &[u8], expect: Expect) -> Result<Vec<u8>> {
        self.check(core, expect)?;
        let binding = &self.binding;
        let context = AccountSigningContext::from_transaction_core(
            binding.net,
            SigningPurpose::Tx,
            SigningPurpose::Tx.signer_role(),
            self.account,
            core,
            binding.policy,
        )
        .map_err(|_| Error::Refused("transaction signing context"))?;
        let witness = self
            .key
            .sign(context.message())
            .map_err(|_| Error::Uncertain("signature"))?;
        let proof = Proof::new(vec![witness]).map_err(|_| Error::Uncertain("signature"))?;
        let mut signed = binding.policy.transaction_version().encode_to_vec();
        signed.extend(core);
        proof.encode(&mut signed);
        signed.push(0);
        Ok(signed)
    }

    /// Every refusal happens here, before any key use.
    pub fn check(&self, core: &[u8], expect: Expect) -> Result<()> {
        let binding = &self.binding;
        let tx = UnsignedTx::read(core, binding.policy)
            .map_err(|_| Error::Refused("not a canonical transaction"))?;
        if tx.net() != (binding.net.network_id(), binding.net.fork_id()) {
            return Err(Error::Refused("network or fork"));
        }
        let sender = tx.sender();
        if sender.participant.account != self.account {
            return Err(Error::Refused("another sender"));
        }
        if sender.signer != Signer::Master {
            return Err(Error::Refused("signer role"));
        }
        if sender.participant.lane != binding.lane {
            return Err(Error::Refused("lane"));
        }
        if sender
            .participant
            .initial
            .as_ref()
            .is_some_and(|rule| *rule != self.rule)
        {
            return Err(Error::Refused("foreign rule"));
        }
        if tx.sponsor().is_some() {
            return Err(Error::Refused("sponsorship"));
        }
        if tx.transfers().next().is_some() || tx.authority_action().is_some() {
            return Err(Error::Refused("transfer or authority action"));
        }
        if !tx.memo().is_empty() {
            return Err(Error::Refused("memo"));
        }
        let units = match expect {
            Expect::Commit { .. } => binding.commit_units,
            Expect::Open { .. } => binding.open_units,
        };
        if tx.max_base_fee() != binding.max_base_fee
            || tx.tip() != binding.tip
            || tx.unit_limit() != units
        {
            return Err(Error::Refused("fee terms"));
        }
        let valid_until = tx.valid_until();
        match (expect, tx.tags(), tx.safety_action()) {
            (Expect::Commit { c, nonce }, [58], Some(SafetyAction::Commit(_))) => {
                if sender.participant.nonce != nonce {
                    return Err(Error::Refused("nonce"));
                }
                if valid_until != c || c > binding.expiry {
                    return Err(Error::Refused("commit deadline"));
                }
            }
            (
                Expect::Open {
                    c,
                    nonce,
                    reservation,
                },
                [59],
                Some(SafetyAction::Open(open)),
            ) => {
                if sender.participant.nonce != nonce {
                    return Err(Error::Refused("nonce"));
                }
                if open.reservation != reservation {
                    return Err(Error::Refused("another reservation"));
                }
                let last = c
                    .checked_add(OPEN_WINDOW)
                    .ok_or(Error::Refused("deadline"))?;
                if valid_until <= c || valid_until > last || valid_until > binding.expiry {
                    return Err(Error::Refused("open deadline"));
                }
            }
            _ => return Err(Error::Refused("only a sole action 58 or 59")),
        }
        Ok(())
    }
}

/// The Tx ID of a canonical core.
pub fn tx_id(core: &[u8]) -> Hash {
    h(HashContext::Tx, core)
}
