//! Bind checked keys to the authority slots selected by the owning protocol.

use nacre_codec::{Encode, Error, Hash, HashContext, h};
use nacre_crypto::{Key, Net, PublicKey, Sig, SignerRole, SigningMessage, SigningPurpose, Witness};
use nacre_rules::trials::TrainingVersion;

use crate::{Ledger, LedgerKey, LedgerLeaf};

use super::{
    AuthRule, AuthorityCaps, AuthorityContent, AuthorityPolicy, Proof, Signer, TrainingAttempt,
    is_hybrid, validate_key,
};

/// The message for one protocol role, computed from the actual unsigned
/// core and the independently resolved Net. The owning protocol supplies
/// the canonical core and resolves the role and signer from its fields and
/// the required state snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningContext {
    message: SigningMessage,
    /// The record version of the trial's training cores. A delegation
    /// grant checked with this message uses the same version.
    training_wire: u16,
}

/// A direct signing key resolved independently of the supplied proof.
#[derive(Clone, Copy, Debug)]
pub struct ResolvedSigningKey<'a> {
    pub role: SignerRole,
    pub key: &'a Key,
}

impl SigningContext {
    pub fn from_core(
        net: Net,
        purpose: SigningPurpose,
        role: SignerRole,
        core: &[u8],
    ) -> Result<Self, Error> {
        if purpose.signer_role() != role {
            return Err(Error::InvalidValue("signing role"));
        }
        let message = SigningMessage::from_core(net, purpose, core)
            .map_err(|_| Error::InvalidValue("signing core domain"))?;
        Ok(Self {
            message,
            training_wire: TrainingVersion::Prepared.wire_version(),
        })
    }

    pub fn from_training_core(
        net: Net,
        purpose: SigningPurpose,
        role: SignerRole,
        core: &[u8],
        version: TrainingVersion,
    ) -> Result<Self, Error> {
        if purpose.signer_role() != role
            || !matches!(
                purpose,
                SigningPurpose::CommitSign
                    | SigningPurpose::CommitPay
                    | SigningPurpose::RevealSign
                    | SigningPurpose::TrainingDelegate
            )
        {
            return Err(Error::InvalidValue("training signing role"));
        }
        let message = SigningMessage::from_core_version(net, purpose, version.wire_version(), core)
            .map_err(|_| Error::InvalidValue("signing core domain"))?;
        Ok(Self {
            message,
            training_wire: version.wire_version(),
        })
    }

    pub fn message(&self) -> &SigningMessage {
        &self.message
    }

    /// Check a counted signature against the key resolved for a direct key
    /// role (provider epoch or tab total).
    /// A proof-supplied key cannot replace the resolved key.
    pub fn verify_key(
        &self,
        resolved: ResolvedSigningKey<'_>,
        sig: &Sig,
        caps: AuthorityCaps,
    ) -> Result<(), Error> {
        if self.message.purpose().signer_role() != resolved.role
            || !matches!(
                resolved.role,
                SignerRole::ProviderEpochKey | SignerRole::TabTotalKey
            )
        {
            return Err(Error::InvalidValue("direct signing key role"));
        }
        resolved
            .key
            .to_nbe(caps.key_bytes)
            .map_err(|_| Error::InvalidValue("signing key cap"))?;
        sig.to_nbe(caps.sig_bytes)
            .map_err(|_| Error::InvalidValue("signature cap"))?;
        resolved
            .key
            .verify(&self.message, sig)
            .map_err(|_| Error::InvalidValue("authority signature"))
    }
}

/// An account role and the named account resolved from the signed object.
/// Use the Ledger at the protocol-required snapshot. Training uses the start
/// and current snapshots, and KEM announcements use the checked work tip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSigningContext {
    signing: SigningContext,
    account: Hash,
}

impl AccountSigningContext {
    pub fn from_core(
        net: Net,
        purpose: SigningPurpose,
        role: SignerRole,
        account: Hash,
        core: &[u8],
    ) -> Result<Self, Error> {
        let signing = SigningContext::from_core(net, purpose, role, core)?;
        Self::new(signing, account)
    }

    pub fn from_training_core(
        net: Net,
        purpose: SigningPurpose,
        role: SignerRole,
        account: Hash,
        core: &[u8],
        version: TrainingVersion,
    ) -> Result<Self, Error> {
        let signing = SigningContext::from_training_core(net, purpose, role, core, version)?;
        Self::new(signing, account)
    }

    /// Bind a Commitment 8 or Reveal 8 core under the safety profile,
    /// including the author pledge over the commitment core digest.
    pub fn from_pledged_core(
        net: Net,
        purpose: SigningPurpose,
        account: Hash,
        core: &[u8],
    ) -> Result<Self, Error> {
        if !matches!(
            purpose,
            SigningPurpose::CommitSign
                | SigningPurpose::CommitPay
                | SigningPurpose::RevealSign
                | SigningPurpose::SafetyPledge
        ) {
            return Err(Error::InvalidValue("training signing role"));
        }
        let message = SigningMessage::from_core_version(
            net,
            purpose,
            nacre_crypto::SAFETY_TRAINING_VERSION,
            core,
        )
        .map_err(|_| Error::InvalidValue("signing core domain"))?;
        Self::new(
            SigningContext {
                message,
                training_wire: nacre_crypto::SAFETY_TRAINING_VERSION,
            },
            account,
        )
    }

    /// Bind one of the two transaction purposes under the selected block rules.
    pub fn from_transaction_core(
        net: Net,
        purpose: SigningPurpose,
        role: SignerRole,
        account: Hash,
        core: &[u8],
        policy: AuthorityPolicy,
    ) -> Result<Self, Error> {
        if purpose.signer_role() != role
            || !matches!(purpose, SigningPurpose::Tx | SigningPurpose::TxSponsor)
        {
            return Err(Error::InvalidValue("transaction signing role"));
        }
        let message =
            SigningMessage::from_core_version(net, purpose, policy.transaction_version(), core)
                .map_err(|_| Error::InvalidValue("signing core domain"))?;
        Self::new(
            SigningContext {
                message,
                training_wire: policy.training_wire_version(),
            },
            account,
        )
    }

    /// The initial primary's `training-delegate` grant of one work-only
    /// trial for `author` and `delegate`, under the trial's checked rules.
    /// The core carries the trial's record version: 6 or 7 on earlier
    /// networks and 8 under the founding profile, so a grant signed under
    /// any other version does not verify.
    pub fn from_training_delegation(
        attempt: TrainingAttempt,
        author: Hash,
        delegate: &Key,
        policy: AuthorityPolicy,
    ) -> Result<Self, Error> {
        Self::delegation(
            attempt,
            author,
            delegate,
            policy.training_wire_version(),
            policy.caps,
        )
    }

    fn delegation(
        attempt: TrainingAttempt,
        author: Hash,
        delegate: &Key,
        version: u16,
        caps: AuthorityCaps,
    ) -> Result<Self, Error> {
        let core = training_delegation_core(version, attempt, author, delegate, caps)?;
        let message = SigningMessage::from_core_version(
            attempt.net,
            SigningPurpose::TrainingDelegate,
            version,
            &core,
        )
        .map_err(|_| Error::InvalidValue("signing core domain"))?;
        Self::new(
            SigningContext {
                message,
                training_wire: version,
            },
            author,
        )
    }

    fn new(signing: SigningContext, account: Hash) -> Result<Self, Error> {
        if matches!(
            signing.message().purpose().signer_role(),
            SignerRole::ProviderEpochKey | SignerRole::TabTotalKey | SignerRole::MiningGrantKey
        ) {
            return Err(Error::InvalidValue("account signing role"));
        }
        Ok(Self { signing, account })
    }

    pub fn message(&self) -> &SigningMessage {
        self.signing.message()
    }

    fn installed(&self, ledger: &Ledger) -> Result<Option<AuthRule>, Error> {
        match ledger.get(&LedgerKey::Account(self.account))? {
            Some(LedgerLeaf::Account(account)) => Ok(account.auth),
            None if matches!(
                self.message().purpose(),
                SigningPurpose::Tx | SigningPurpose::TxSponsor
            ) =>
            {
                Err(Error::InvalidValue("missing transaction participant"))
            }
            None => Ok(None),
            _ => Err(Error::InvalidValue("account authority leaf")),
        }
    }

    /// Verify the Master or Recovery rule slots. The signer selector must
    /// come from the signed Tx or AuthorityContent. The owning Tx checker
    /// additionally enforces Recovery's sole StartRecovery action, and
    /// checks funding, nonces and admission sizes. This check is read-only.
    pub fn verify_rule_slots(
        &self,
        ledger: &Ledger,
        signer: &Signer,
        initial: Option<&AuthRule>,
        proof: &Proof,
    ) -> Result<(), Error> {
        let role = self.message().purpose().signer_role();
        if !matches!(signer, Signer::Master)
            && !(matches!(signer, Signer::Recovery) && role == SignerRole::TxSender)
        {
            return Err(Error::InvalidValue("account signer role"));
        }
        let installed = self.installed(ledger)?;
        if role == SignerRole::KemAccountPrimary && installed.is_none() {
            return Err(Error::InvalidValue("installed KEM authority"));
        }
        let rule = match (installed.as_ref(), initial) {
            (Some(rule), None) => rule,
            (None, Some(rule)) => rule,
            _ => return Err(Error::InvalidValue("initial account authority")),
        };
        rule.validate_keys()?;
        if installed.is_none() && h(HashContext::Account, &rule.encode_to_vec()) != self.account {
            return Err(Error::InvalidValue("initial account ID"));
        }
        if role == SignerRole::InitialTrainingPrimary
            && (installed.is_some()
                || !matches!(rule, AuthRule::Single(key) if matches!(**key, PublicKey::Hybrid { .. })))
        {
            return Err(Error::InvalidValue("initial training primary"));
        }
        let selected = match (rule, signer) {
            (AuthRule::Recovery { primary, .. }, Signer::Master) => primary.as_ref(),
            (AuthRule::Recovery { recovery, .. }, Signer::Recovery) => recovery.as_ref(),
            (_, Signer::Master) => rule,
            _ => return Err(Error::InvalidValue("recovery signer")),
        };
        verify_rule(selected, self.message(), proof.as_slice())
    }

    /// Check a non-Tx counted authority using the actual active cap and
    /// Master rule slots. Session and delegated authorities have separate
    /// key paths so a caller cannot accidentally treat one as Master.
    pub fn verify_master_authority(
        &self,
        ledger: &Ledger,
        authority: &AuthorityContent,
        caps: AuthorityCaps,
    ) -> Result<(), Error> {
        if !matches!(authority.signer, Signer::Master)
            || matches!(
                self.message().purpose(),
                SigningPurpose::Tx | SigningPurpose::TxSponsor | SigningPurpose::TrainingDelegate
            )
        {
            return Err(Error::InvalidValue("Master authority role"));
        }
        authority.to_content(caps)?;
        self.verify_rule_slots(
            ledger,
            &authority.signer,
            authority.initial.as_ref(),
            &authority.proof,
        )
    }

    /// Check the slots of an already resolved, eligible session grant. The
    /// owning protocol resolves it at the account's current epoch, checks
    /// exclusive expiry, permissions, lane and scope (08 §4). The named
    /// account and signed session ID must match that resolved grant.
    pub fn verify_session_slots(
        &self,
        ledger: &Ledger,
        signer: &Signer,
        initial: Option<&AuthRule>,
        session: &SessionKeys<'_>,
        proof: &Proof,
    ) -> Result<(), Error> {
        if !matches!(
            self.message().purpose().signer_role(),
            SignerRole::TxSender
                | SignerRole::CommitmentAuthor
                | SignerRole::RevealAuthor
                | SignerRole::PledgeAuthor
                | SignerRole::KemAccountPrimary
        ) || !matches!(signer, Signer::Session { key_id } if *key_id == session.key_id)
            || self.account != session.account
            || initial.is_some()
            || self.installed(ledger)?.is_none()
        {
            return Err(Error::InvalidValue("session signer role or grant"));
        }
        session.validate()?;
        match session.co_key {
            Some(co_key) => {
                let [hybrid, passkey] = proof.as_slice() else {
                    return Err(Error::InvalidValue("passkey session proof slots"));
                };
                verify_slot(co_key, self.message(), hybrid)?;
                verify_slot(session.key, self.message(), passkey)
            }
            None => verify_single(session.key, self.message(), proof.as_slice()),
        }
    }

    /// The counted 06 session-authority boundary for a commitment, a reveal
    /// or a founding-profile pledge. Grant eligibility and the permission
    /// bit are resolved by the owning protocol as for Tx.
    pub fn verify_session_authority(
        &self,
        ledger: &Ledger,
        authority: &AuthorityContent,
        session: &SessionKeys<'_>,
        caps: AuthorityCaps,
    ) -> Result<(), Error> {
        if !matches!(
            self.message().purpose(),
            SigningPurpose::CommitSign
                | SigningPurpose::RevealSign
                | SigningPurpose::SafetyPledge
                | SigningPurpose::KemAnnounce
        ) {
            return Err(Error::InvalidValue("session authority role"));
        }
        authority.to_content(caps)?;
        self.verify_session_slots(
            ledger,
            &authority.signer,
            authority.initial.as_ref(),
            session,
            &authority.proof,
        )
    }

    /// Check a founding-profile session renewal of the account's KEM
    /// announcement at `height`: an eligible session of the same account
    /// at its current authority epoch holding the announcement renewal
    /// permission. The caller requires identical key bytes to an announcement
    /// already verified under Master in the same epoch; a new binding stays
    /// Master (16 Session claim permissions).
    pub fn verify_session_renewal(
        &self,
        ledger: &Ledger,
        authority: &AuthorityContent,
        height: u64,
        policy: AuthorityPolicy,
    ) -> Result<(), Error> {
        let Signer::Session { key_id } = authority.signer else {
            return Err(Error::InvalidValue("session signer role or grant"));
        };
        if self.message().purpose() != SigningPurpose::KemAnnounce || !policy.safety {
            return Err(Error::InvalidValue("session renewal role"));
        }
        let session = super::transition::eligible_session(ledger, self.account, key_id, height)?;
        if !session.grant.permits(super::ANNOUNCE_RENEWAL) {
            return Err(Error::InvalidValue("session renewal permission"));
        }
        self.verify_session_authority(
            ledger,
            authority,
            &session.grant.keys(self.account, key_id),
            policy.caps,
        )
    }

    /// Verify the two distinct signing roles in a work-only delegation.
    /// The caller resolves the scope from the canonical commitment or its
    /// opening and checks that both records carry the same grant and rule.
    pub fn verify_training_delegate_slots(
        &self,
        ledger: &Ledger,
        authority: &AuthorityContent,
        scope: TrainingDelegationScope,
        caps: AuthorityCaps,
    ) -> Result<(), Error> {
        if !matches!(
            self.message().purpose(),
            SigningPurpose::CommitSign | SigningPurpose::RevealSign
        ) || scope.payer != self.account
            || scope.fee != 0
            || scope.sponsored
        {
            return Err(Error::InvalidValue("training delegation role"));
        }
        let Signer::TrainingDelegate { delegate, grant } = &authority.signer else {
            return Err(Error::InvalidValue("training delegate signer"));
        };
        authority.to_content(caps)?;

        // The grant is a signature by the initial primary, over a different
        // exact core from the ordinary delegate author signature, under the
        // record version of the commitment or opening it authorizes.
        let primary = Self::delegation(
            TrainingAttempt {
                net: self.message().net(),
                anchor: scope.anchor,
                start: scope.start,
                trial: scope.trial,
            },
            self.account,
            delegate,
            self.signing.training_wire,
            caps,
        )?;
        primary.verify_rule_slots(
            ledger,
            &Signer::Master,
            authority.initial.as_ref(),
            &Proof::new(vec![grant.as_witness().clone()])?,
        )?;
        verify_single(
            delegate.as_public_key(),
            self.message(),
            authority.proof.as_slice(),
        )
    }
}

/// The unsigned 09 `training-delegate` core
/// `(v, Net, anchor, start, trial, author, delegate:Key)` with the counted
/// delegate Key under the active KeyBytes. The caller supplies the trial's
/// record version; [`AccountSigningContext::from_training_delegation`]
/// selects it from the checked rules.
pub fn training_delegation_core(
    version: u16,
    attempt: TrainingAttempt,
    author: Hash,
    delegate: &Key,
    caps: AuthorityCaps,
) -> Result<Vec<u8>, Error> {
    let delegate = delegate
        .to_nbe(caps.key_bytes)
        .map_err(|_| Error::InvalidValue("delegate key cap"))?;
    let mut core = Vec::with_capacity(90 + delegate.len());
    version.encode(&mut core);
    attempt.net.network_id().encode(&mut core);
    attempt.net.fork_id().encode(&mut core);
    attempt.anchor.encode(&mut core);
    attempt.start.encode(&mut core);
    attempt.trial.encode(&mut core);
    author.encode(&mut core);
    core.extend_from_slice(&delegate);
    Ok(core)
}

/// Fields resolved from the work-only attempt and its fee authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrainingDelegationScope {
    pub anchor: Hash,
    pub start: u64,
    pub trial: u64,
    pub payer: Hash,
    pub fee: u128,
    pub sponsored: bool,
}

/// The key slots from a session grant resolved by account and key ID in the
/// required ledger snapshot. Validation is also usable at grant admission.
#[derive(Clone, Copy, Debug)]
pub struct SessionKeys<'a> {
    pub account: Hash,
    pub key_id: u32,
    pub key: &'a PublicKey,
    pub co_key: Option<&'a PublicKey>,
}

impl SessionKeys<'_> {
    pub fn validate(&self) -> Result<(), Error> {
        validate_key(self.key)?;
        match (self.key, self.co_key) {
            (PublicKey::Passkey { .. }, Some(co_key)) if is_hybrid(co_key) => validate_key(co_key),
            (PublicKey::Hybrid { .. } | PublicKey::HybridSlh { .. }, None) => Ok(()),
            _ => Err(Error::InvalidValue("session co-key")),
        }
    }
}

fn verify_slot(key: &PublicKey, message: &SigningMessage, witness: &Witness) -> Result<(), Error> {
    key.verify(message, witness)
        .map_err(|_| Error::InvalidValue("authority witness slot"))
}

fn verify_single(
    key: &PublicKey,
    message: &SigningMessage,
    proof: &[Witness],
) -> Result<(), Error> {
    let [witness] = proof else {
        return Err(Error::InvalidValue("single proof slot"));
    };
    verify_slot(key, message, witness)
}

fn verify_rule(rule: &AuthRule, message: &SigningMessage, proof: &[Witness]) -> Result<(), Error> {
    match rule {
        AuthRule::Single(key) => verify_single(key, message, proof),
        AuthRule::Threshold { threshold, keys } => {
            if keys.as_slice().len() != proof.len() {
                return Err(Error::InvalidValue("threshold proof slots"));
            }
            let mut weight = 0u32;
            for (entry, witness) in keys.as_slice().iter().zip(proof) {
                if !matches!(witness, Witness::Absent) {
                    verify_slot(&entry.key, message, witness)?;
                    weight += u32::from(entry.weight);
                }
            }
            // validate_keys has already required the threshold to exceed
            // total passkey weight, so this also requires a hybrid witness.
            if weight < u32::from(*threshold) {
                return Err(Error::InvalidValue("insufficient threshold weight"));
            }
            Ok(())
        }
        AuthRule::Recovery { .. } => Err(Error::InvalidValue("unresolved recovery rule")),
    }
}
