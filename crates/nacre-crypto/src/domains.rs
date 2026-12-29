//! Signing domains from the exhaustive registry in spec 09 §2.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{Error, Result, nbe_min};

const CONTEXT_PREFIX: &str = "nacre/v1/";

/// Commitment and Reveal core version under the safety profile.
pub const SAFETY_TRAINING_VERSION: u16 = 8;
/// Tx and SignedTx version under the safety profile.
pub const SAFETY_TX_VERSION: u16 = 3;

/// The network and fork resolved by the consuming protocol (spec 00 Net).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Net {
    network_id: u32,
    fork_id: u32,
}

impl Net {
    pub fn new(network_id: u32, fork_id: u32) -> Result<Self> {
        if network_id == 0 {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self {
            network_id,
            fork_id,
        })
    }

    pub fn network_id(self) -> u32 {
        self.network_id
    }

    pub fn fork_id(self) -> u32 {
        self.fork_id
    }
}

/// The authority slot that the consumer must resolve for a signing purpose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignerRole {
    TxSender,
    TxPayerPrimary,
    CommitmentAuthor,
    /// The distinct payer primary of the commitment.
    CommitmentPayerPrimary,
    RevealAuthor,
    /// The initial `Single(Hybrid)` primary granting the delegation.
    InitialTrainingPrimary,
    /// The Hybrid key of the producer's resolved mining grant.
    MiningGrantKey,
    ProviderEpochKey,
    TabTotalKey,
    /// The account primary at the resolved anchor.
    KemAccountPrimary,
    /// The author pledge under the safety profile: the author's own Master
    /// rule or an author session holding the training pledge permission.
    /// No training delegate, fee sponsor or mining key can fill this slot.
    PledgeAuthor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningPurpose {
    Tx,
    TxSponsor,
    CommitSign,
    CommitPay,
    RevealSign,
    TrainingDelegate,
    ScoreAttest,
    ProviderAnnounce,
    ProviderResponse,
    TabTotal,
    KemAnnounce,
    /// The author pledge over the commitment core of the safety profile.
    SafetyPledge,
}

impl SigningPurpose {
    pub const ALL: [Self; 11] = [
        Self::Tx,
        Self::TxSponsor,
        Self::CommitSign,
        Self::CommitPay,
        Self::RevealSign,
        Self::TrainingDelegate,
        Self::ScoreAttest,
        Self::ProviderAnnounce,
        Self::ProviderResponse,
        Self::TabTotal,
        Self::KemAnnounce,
    ];

    /// The registry of the safety profile: every purpose above plus the
    /// author pledge, which signs the same commitment core digest.
    pub const SAFETY: [Self; 12] = [
        Self::Tx,
        Self::TxSponsor,
        Self::CommitSign,
        Self::CommitPay,
        Self::RevealSign,
        Self::TrainingDelegate,
        Self::ScoreAttest,
        Self::ProviderAnnounce,
        Self::ProviderResponse,
        Self::TabTotal,
        Self::KemAnnounce,
        Self::SafetyPledge,
    ];

    /// The exact purpose, unsigned-core hash tag and authority slot in 09 §2.
    fn specification(self) -> (&'static str, &'static str, SignerRole) {
        use SignerRole::*;
        match self {
            Self::Tx => ("tx", "tx", TxSender),
            Self::TxSponsor => ("tx-sponsor", "tx", TxPayerPrimary),
            Self::CommitSign => ("commit-sign", "commit-core", CommitmentAuthor),
            Self::CommitPay => ("commit-pay", "commit-core", CommitmentPayerPrimary),
            Self::RevealSign => ("reveal-sign", "reveal-core", RevealAuthor),
            Self::TrainingDelegate => (
                "training-delegate",
                "training-delegation",
                InitialTrainingPrimary,
            ),
            Self::ScoreAttest => ("score-attest", "score-core", MiningGrantKey),
            Self::ProviderAnnounce => ("provider-announce", "provider-quote", ProviderEpochKey),
            Self::ProviderResponse => ("provider-response", "provider-response", ProviderEpochKey),
            Self::TabTotal => ("tab-total", "tab-total", TabTotalKey),
            Self::KemAnnounce => ("kem-announce", "kem-announce", KemAccountPrimary),
            Self::SafetyPledge => ("safety-pledge", "commit-core", PledgeAuthor),
        }
    }

    // The core version is independent of the v1 message and PQ context.
    fn core_version(self) -> u16 {
        match self {
            Self::CommitSign
            | Self::CommitPay
            | Self::RevealSign
            | Self::TrainingDelegate
            | Self::ScoreAttest => 6,
            Self::Tx
            | Self::TxSponsor
            | Self::ProviderAnnounce
            | Self::ProviderResponse
            | Self::TabTotal
            | Self::KemAnnounce => 1,
            Self::SafetyPledge => SAFETY_TRAINING_VERSION,
        }
    }

    /// The core version of this purpose under the safety profile, if it
    /// changes there. Commitment, reveal and training delegation cores
    /// advance to 8, Tx cores to 3, and the score core, the first 574 bytes
    /// of BlockHeader 8, to 8. The other purposes keep version 1.
    pub fn safety_core_version(self) -> Option<u16> {
        match self {
            Self::Tx | Self::TxSponsor => Some(SAFETY_TX_VERSION),
            Self::CommitSign
            | Self::CommitPay
            | Self::RevealSign
            | Self::TrainingDelegate
            | Self::SafetyPledge
            | Self::ScoreAttest => Some(SAFETY_TRAINING_VERSION),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.specification().0
    }

    pub fn core_hash_tag(self) -> &'static str {
        self.specification().1
    }

    pub fn signer_role(self) -> SignerRole {
        self.specification().2
    }

    /// Low-level hash of the supplied bytes using the registered unsigned-core tag.
    /// Callers must supply the canonical unsigned core for this specific purpose.
    pub fn hash_unsigned_core(self, core: &[u8]) -> [u8; 32] {
        blake3::derive_key(&format!("{CONTEXT_PREFIX}{}", self.core_hash_tag()), core)
    }
}

impl TryFrom<&str> for SigningPurpose {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::SAFETY
            .into_iter()
            .find(|purpose| purpose.as_str() == value)
            .ok_or(Error::InvalidPurpose)
    }
}

/// A v1 signing message and its corresponding post-quantum context (spec 09 §2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningMessage {
    net: Net,
    purpose: SigningPurpose,
    bytes: Vec<u8>,
    context: String,
}

impl SigningMessage {
    /// Construct a protocol signing message from its resolved Net and unsigned core.
    /// Every core starts with its version and its own Net, which must agree
    /// with the resolved domain. The owning protocol validates the remaining
    /// canonical fields and resolves the authority slot indicated by the purpose.
    pub fn from_core(net: Net, purpose: SigningPurpose, core: &[u8]) -> Result<Self> {
        Self::from_core_version(net, purpose, purpose.core_version(), core)
    }

    /// Use the core version selected by the owning protocol's checked rules.
    /// Policy 1 advances Tx cores to 2 and block and training cores to 7.
    /// The safety profile advances Tx cores to 3 and commitment, reveal,
    /// training delegation and score cores to 8. The pledge purpose exists
    /// only there. Accepting a version here selects nothing: the caller
    /// supplies the one version its checked rules give the signed object.
    pub fn from_core_version(
        net: Net,
        purpose: SigningPurpose,
        version: u16,
        core: &[u8],
    ) -> Result<Self> {
        let legacy = purpose.core_version();
        let active = match purpose {
            SigningPurpose::Tx | SigningPurpose::TxSponsor => 2,
            _ if legacy == 6 => 7,
            _ => legacy,
        };
        let safety = purpose.safety_core_version();
        let mut reader = nbe_min::Reader::new(core);
        if (version != legacy && version != active && Some(version) != safety)
            || reader.u16()? != version
            || reader.u32()? != net.network_id
            || reader.u32()? != net.fork_id
        {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self::from_digest(
            net,
            purpose,
            &purpose.hash_unsigned_core(core),
        ))
    }

    /// Low-level constructor for already-computed digests and conformance fixtures.
    /// Protocol callers should use `from_core` to bind the digest to the actual core.
    pub fn from_digest(net: Net, purpose: SigningPurpose, object_hash: &[u8; 32]) -> Self {
        let context = format!("{CONTEXT_PREFIX}{}", purpose.as_str());
        let mut bytes = Vec::new();
        nbe_min::put_fixed(&mut bytes, b"NACRE");
        nbe_min::put_u8(&mut bytes, 1);
        nbe_min::put_u32(&mut bytes, net.network_id);
        nbe_min::put_u32(&mut bytes, net.fork_id);
        nbe_min::put_string(&mut bytes, purpose.as_str());
        nbe_min::put_fixed(&mut bytes, object_hash);
        Self {
            net,
            purpose,
            bytes,
            context,
        }
    }

    pub fn net(&self) -> Net {
        self.net
    }

    pub fn purpose(&self) -> SigningPurpose {
        self.purpose
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn context(&self) -> &[u8] {
        self.context.as_bytes()
    }

    /// Canonical unpadded base64url challenge for a WebAuthn assertion.
    pub fn webauthn_challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(blake3::derive_key(
            "nacre/v1/webauthn-challenge",
            self.as_bytes(),
        ))
    }
}

/// Hash domains added by the safety profile to the 00 registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SafetyDomain {
    /// The base seed of a seeded behavior probe, over NBE(1:u16,Target).
    Sample,
    /// The reporter's sealed opening, over NBE(1:u16,reporter,salt,Proof).
    Claim,
    /// The identity of a permanent behavior test.
    Test,
}

impl SafetyDomain {
    pub const ALL: [Self; 3] = [Self::Sample, Self::Claim, Self::Test];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sample => "safety-sample",
            Self::Claim => "safety-claim",
            Self::Test => "safety-test",
        }
    }

    pub fn hash(self, data: &[u8]) -> [u8; 32] {
        blake3::derive_key(&format!("{CONTEXT_PREFIX}{}", self.as_str()), data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core(version: u16, net: Net) -> Vec<u8> {
        let mut core = Vec::new();
        nbe_min::put_u16(&mut core, version);
        nbe_min::put_u32(&mut core, net.network_id());
        nbe_min::put_u32(&mut core, net.fork_id());
        core.extend_from_slice(&[0x5a; 32]);
        core
    }

    #[test]
    fn pledge_signs_the_commitment_core_digest_under_its_own_purpose() {
        let net = Net::new(3, 0).unwrap();
        let purpose = SigningPurpose::try_from("safety-pledge").unwrap();
        assert_eq!(purpose, SigningPurpose::SafetyPledge);
        assert_eq!(purpose.core_hash_tag(), "commit-core");
        assert_eq!(purpose.signer_role(), SignerRole::PledgeAuthor);
        assert!(!SigningPurpose::ALL.contains(&purpose));
        assert_eq!(&SigningPurpose::SAFETY[..11], &SigningPurpose::ALL[..]);

        let core = core(8, net);
        let pledge = SigningMessage::from_core_version(net, purpose, 8, &core).unwrap();
        let sign =
            SigningMessage::from_core_version(net, SigningPurpose::CommitSign, 8, &core).unwrap();
        // Same digest, distinct purpose string and context.
        assert_eq!(pledge.as_bytes()[..9], sign.as_bytes()[..9]);
        assert_eq!(
            pledge.as_bytes()[pledge.as_bytes().len() - 32..],
            sign.as_bytes()[sign.as_bytes().len() - 32..]
        );
        assert_ne!(pledge.as_bytes(), sign.as_bytes());
        assert_eq!(pledge.context(), b"nacre/v1/safety-pledge");
        for version in [6, 7] {
            let mut old = core.clone();
            old[..2].copy_from_slice(&u16::to_le_bytes(version));
            assert!(SigningMessage::from_core_version(net, purpose, version, &old).is_err());
            assert!(
                SigningMessage::from_core_version(net, SigningPurpose::CommitSign, version, &old)
                    .is_ok()
            );
        }
        // The Net inside the core must equal the resolved domain.
        let other = Net::new(3, 1).unwrap();
        assert!(SigningMessage::from_core_version(other, purpose, 8, &core).is_err());
    }

    #[test]
    fn safety_profile_versions() {
        let net = Net::new(1, 0).unwrap();
        for purpose in [SigningPurpose::Tx, SigningPurpose::TxSponsor] {
            for version in [1, 2, 3] {
                assert!(
                    SigningMessage::from_core_version(net, purpose, version, &core(version, net))
                        .is_ok()
                );
            }
            assert!(SigningMessage::from_core_version(net, purpose, 4, &core(4, net)).is_err());
        }
        for purpose in [
            SigningPurpose::Tx,
            SigningPurpose::ProviderAnnounce,
            SigningPurpose::KemAnnounce,
        ] {
            assert_ne!(purpose.safety_core_version(), Some(8));
        }
        for purpose in [
            SigningPurpose::RevealSign,
            SigningPurpose::CommitPay,
            SigningPurpose::TrainingDelegate,
            SigningPurpose::ScoreAttest,
        ] {
            assert_eq!(purpose.safety_core_version(), Some(8));
            assert!(SigningMessage::from_core_version(net, purpose, 8, &core(8, net)).is_ok());
            assert!(SigningMessage::from_core_version(net, purpose, 9, &core(9, net)).is_err());
        }
    }

    #[test]
    fn safety_hash_domains() {
        assert_eq!(
            SafetyDomain::ALL.map(SafetyDomain::as_str),
            ["safety-sample", "safety-claim", "safety-test"]
        );
        let data = [1, 0];
        assert_eq!(
            SafetyDomain::Sample.hash(&data),
            blake3::derive_key("nacre/v1/safety-sample", &data)
        );
        assert_ne!(
            SafetyDomain::Sample.hash(&data),
            SafetyDomain::Claim.hash(&data)
        );
    }
}
