//! Local WebAuthn credential policy and hybrid co-signing (09 §§1–2).
//!
//! Consensus verifies the original signed assertion bytes. Wallets additionally
//! pin the credential's RP ID hash and origin and ask for approval of the
//! operation before generating a hybrid signature.

use crate::{
    Error, HybridSecretKey, HybridSlhSecretKey, Net, PublicKey, Result, SignerRole, SigningMessage,
    SigningPurpose, Witness, client_data::ClientData,
};

/// The public policy pinned at local credential enrollment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeyCredential {
    key: PublicKey,
    rp_id_hash: [u8; 32],
    origin: String,
}

impl PasskeyCredential {
    pub fn new(key: PublicKey, rp_id_hash: [u8; 32], origin: String) -> Result<Self> {
        if !matches!(key, PublicKey::Passkey { .. }) || origin.is_empty() || origin.len() > 512 {
            return Err(Error::InvalidKey);
        }
        key.validate()?;
        Ok(Self {
            key,
            rp_id_hash,
            origin,
        })
    }

    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// Check the full cryptographic assertion, its pinned RP and its decoded
    /// top-level origin. The local pins never participate in consensus.
    pub fn verify_assertion(&self, message: &SigningMessage, assertion: &Witness) -> Result<()> {
        let Witness::Passkey {
            authenticator_data,
            client_data_json,
            ..
        } = assertion
        else {
            return Err(Error::InvalidSignature);
        };
        self.key.verify(message, assertion)?;
        if authenticator_data.get(..32) != Some(self.rp_id_hash.as_slice())
            || ClientData::parse(client_data_json)?.origin.as_deref() != Some(self.origin.as_str())
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }

    /// Produce the pair of witnesses in session/rule order, after checking
    /// the enrolled slots, the actual core and the assertion. The callback
    /// must display this operation and obtain explicit local user consent.
    /// A rejected or malformed request never reaches the hybrid signer.
    pub fn co_sign(
        &self,
        request: &CoSigningRequest<'_>,
        assertion: &Witness,
        co_signer: HybridCoSigner<'_>,
        approve: impl FnOnce(&CoSigningRequest<'_>, &SigningMessage) -> bool,
    ) -> Result<[Witness; 2]> {
        if request.passkey != self.key() || request.co_key != &co_signer.public_key()? {
            return Err(Error::InvalidKey);
        }
        if request.role != request.purpose.signer_role()
            || !matches!(
                request.role,
                SignerRole::TxSender
                    | SignerRole::TxPayerPrimary
                    | SignerRole::CommitmentAuthor
                    | SignerRole::CommitmentPayerPrimary
                    | SignerRole::RevealAuthor
                    | SignerRole::KemAccountPrimary
                    | SignerRole::PledgeAuthorMaster
            )
        {
            return Err(Error::InvalidPurpose);
        }
        let message = SigningMessage::from_core(request.net, request.purpose, request.core)?;
        self.verify_assertion(&message, assertion)?;
        if !approve(request, &message) {
            return Err(Error::Authentication);
        }
        Ok([co_signer.sign(&message)?, assertion.clone()])
    }
}

/// The canonical operation and the two enrolled keys resolved by the wallet
/// from the account rule or session. UI adapters render the actual core and
/// key role in the approval callback; a standalone digest is insufficient.
pub struct CoSigningRequest<'a> {
    pub net: Net,
    pub purpose: SigningPurpose,
    pub role: SignerRole,
    pub core: &'a [u8],
    pub passkey: &'a PublicKey,
    pub co_key: &'a PublicKey,
}

/// Only hybrid secret keys can co-sign a passkey assertion.
pub enum HybridCoSigner<'a> {
    Hybrid(&'a HybridSecretKey),
    HybridSlh(&'a HybridSlhSecretKey),
}

impl HybridCoSigner<'_> {
    fn public_key(&self) -> Result<PublicKey> {
        match self {
            Self::Hybrid(key) => key.public_key(),
            Self::HybridSlh(key) => Ok(key.public_key()),
        }
    }

    fn sign(&self, message: &SigningMessage) -> Result<Witness> {
        match self {
            Self::Hybrid(key) => key.sign(message),
            Self::HybridSlh(key) => key.sign(message),
        }
    }
}
