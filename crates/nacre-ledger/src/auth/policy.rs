//! Joint authority, transaction and training admission sizes (08 §3).
use nacre_codec::Error;
use nacre_rules::{ParameterTable, trials::TrainingVersion};

use super::{AuthRule, AuthorityCaps, maximum_witness_len};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityPolicy {
    pub caps: AuthorityCaps,
    pub training_version: TrainingVersion,
    pub header_bytes: usize,
    pub signed_tx_bytes: usize,
    pub large_tx_bytes: usize,
    pub commit_bytes: usize,
    pub reveal_bytes: usize,
    pub deposit_rate: u128,
    /// The founding safety profile: Tx 3, Commitment and Reveal 8, the
    /// author pledge and the sole actions 58 and 59. Implies the active
    /// training rules.
    pub safety: bool,
}

impl Default for AuthorityPolicy {
    fn default() -> Self {
        Self {
            caps: AuthorityCaps::default(),
            training_version: TrainingVersion::Prepared,
            header_bytes: 65536,
            signed_tx_bytes: 65536,
            large_tx_bytes: 196608,
            commit_bytes: 9 << 20,
            reveal_bytes: 65536,
            deposit_rate: 1,
            safety: false,
        }
    }
}

impl AuthorityPolicy {
    /// Tx and SignedTx use the same version under the selected block rules.
    pub fn transaction_version(self) -> u16 {
        match self.training_version {
            _ if self.safety => nacre_crypto::SAFETY_TX_VERSION,
            TrainingVersion::Prepared => 1,
            TrainingVersion::Active => 2,
        }
    }

    /// Commitment and Reveal records use the same version.
    pub fn training_wire_version(self) -> u16 {
        if self.safety {
            nacre_crypto::SAFETY_TRAINING_VERSION
        } else {
            self.training_version.wire_version()
        }
    }

    pub fn from_table(table: &ParameterTable) -> Result<Self, Error> {
        Self::from_values(|owner, name| {
            table
                .value(owner, name)
                .or_else(|| {
                    // The validated 160-row v6 schema predates OutcomeEnabled.
                    (owner == 5 && name == "OutcomeEnabled" && table.value(6, "Version") == Some(6))
                        .then_some(0)
                })
                .ok_or(Error::InvalidValue("authority parameter"))
        })
    }

    pub(crate) fn from_values(
        value: impl Fn(u8, &str) -> Result<u128, Error>,
    ) -> Result<Self, Error> {
        let size =
            |owner, name| usize::try_from(value(owner, name)?).map_err(|_| Error::LengthOverflow);
        let (training_version, safety) = match (value(6, "Version")?, value(5, "OutcomeEnabled")?) {
            (6, 0) => (TrainingVersion::Prepared, false),
            (7, 1) => (TrainingVersion::Active, false),
            // The founding table (16) keeps answers disabled.
            (8, 0) => (TrainingVersion::Active, true),
            _ => return Err(Error::InvalidValue("training authority policy")),
        };
        Ok(Self {
            training_version,
            safety,
            caps: AuthorityCaps {
                authority_bytes: size(6, "AuthorityBytes")?,
                key_bytes: size(6, "KeyBytes")?,
                sig_bytes: size(6, "SigBytes")?,
            },
            header_bytes: size(6, "HeaderBytes")?,
            signed_tx_bytes: size(8, "SignedTxBytes")?,
            large_tx_bytes: size(8, "LargeTxBytes")?,
            commit_bytes: size(6, "CommitBytes")?,
            reveal_bytes: size(6, "RevealBytes")?,
            deposit_rate: {
                // 08 §10 fixes one write's work per stored byte.
                if value(8, "state_deposit_per_byte")? != nacre_rewards::DEPOSIT_WORK {
                    return Err(Error::InvalidValue("deposit work per byte"));
                }
                nacre_rewards::deposit_rate(value(7, "BaseInitial")?)
                    .map_err(|_| Error::InvalidValue("deposit rate"))?
            },
        })
    }

    /// The first-use deposit rate max(1, ceil(64 x B / 1000000)) at the
    /// parent rate `base`.
    pub fn at_base_rate(self, base: u128) -> Result<Self, nacre_rewards::Error> {
        Ok(Self {
            deposit_rate: nacre_rewards::deposit_rate(base)?,
            ..self
        })
    }

    /// Check first-use, rotation, recovery start and training before any
    /// rule is funded. Each Tx path fills every witness slot, uses a sole
    /// action, no sponsor, and an empty memo. The replacement is Single(ML).
    pub fn validate_rule(self, rule: &AuthRule) -> Result<(), Error> {
        // Commitment core with no bounty or prediction, one rank-one write
        // in a v2 declaration, and the absent sponsor tag.
        self.validate_rule_with_commitment(rule, 244 + 40 + 1)
    }

    pub(super) fn validate_rule_with_commitment(
        self,
        rule: &AuthRule,
        commit_overhead: usize,
    ) -> Result<(), Error> {
        rule.validate_keys()?;
        let check_path = |child: &AuthRule| {
            let proof = match child {
                AuthRule::Single(key) => 1 + maximum_witness_len(key),
                AuthRule::Threshold { keys, .. } => {
                    1 + keys
                        .as_slice()
                        .iter()
                        .map(|slot| maximum_witness_len(&slot.key))
                        .sum::<usize>()
                }
                AuthRule::Recovery { .. } => {
                    return Err(Error::InvalidValue("nested recovery rule"));
                }
            };
            let content = 4 + rule.encoded_len() + proof;
            let authority = super::proof::counted_len(content);
            let reveal = nacre_rules::trials::RevealCore::BYTES + authority;
            let commitment = commit_overhead
                .checked_add(authority)
                .ok_or(Error::LengthOverflow)?;
            for (length, max) in [
                (content, self.caps.authority_bytes),
                (reveal, self.reveal_bytes),
                (commitment, self.commit_bytes),
            ] {
                if length > max {
                    return Err(Error::LengthLimit {
                        length: length as u64,
                        max,
                    });
                }
            }
            // Fixed Tx core framing is 105 bytes (the 186-byte transfer
            // vector minus its 81-byte action). SetAuth and StartRecovery
            // each add one tag and a 1986-byte Single rule. Include initial
            // rule, SignedTx version, the full proof, and absent payer option.
            let length = 105 + 1 + 1986 + rule.encoded_len() + 2 + proof + 1;
            if length > self.signed_tx_bytes {
                return Err(Error::LengthLimit {
                    length: length as u64,
                    max: self.signed_tx_bytes,
                });
            }
            Ok(())
        };
        match rule {
            AuthRule::Recovery {
                primary, recovery, ..
            } => {
                check_path(primary)?;
                check_path(recovery)
            }
            _ => check_path(rule),
        }
    }
}
