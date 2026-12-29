//! Policy-1 economics uses a compact reference to the sibling's committed row.

use nacre_codec::{Decode, Error, Hash, Reader, VarU64};

/// A framed 08 §6.5 compact filing. The path remains raw until dispatch
/// derives the possible comparison form and row count from checked history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactFiling<'a> {
    pub block: Hash,
    pub result: Hash,
    pub path: &'a [u8],
}

impl<'a> CompactFiling<'a> {
    pub const MAX_BYTES: usize = 2133;

    pub fn read(reader: &mut Reader<'a>) -> Result<Self, Error> {
        let start = reader.remaining();
        version_one(reader)?;
        let block = Hash::decode(reader)?;
        let result = Hash::decode(reader)?;
        let path = frame_list_proof(reader)?;
        if start - reader.remaining() > Self::MAX_BYTES {
            return Err(Error::InvalidValue("compact filing size"));
        }
        Ok(Self {
            block,
            result,
            path,
        })
    }

    pub fn decode_exact(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let filing = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(filing)
    }
}

pub(super) fn version_one(reader: &mut Reader<'_>) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != 1 {
        return Err(Error::UnsupportedVersion {
            expected: 1,
            actual,
        });
    }
    Ok(())
}

/// ListProof framing for transaction inclusion. Index, count and the
/// implied depth are dispatch predicates for both filing versions.
pub(super) fn frame_list_proof<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let raw = reader.remaining_bytes();
    version_one(reader)?;
    reader.take(16)?; // index and count
    let siblings = VarU64::decode(reader)?.0;
    if siblings > 64 {
        return Err(Error::LengthLimit {
            length: siblings,
            max: 64,
        });
    }
    reader.take(siblings as usize * 32)?;
    Ok(&raw[..raw.len() - reader.remaining()])
}

/// Safety evidence records. Static encoding (versions, list maxima, Boolean
/// and enum tags, byte caps) is an inclusion rule. Content predicates are
/// dispatch predicates, checked by `SafetyProof::check_content` and
/// `Landing::decode_exact`.
pub mod safety {
    use nacre_codec::{
        BoundedBytes, Decode, Encode, Error, Hash, List, ListProof, Reader, impl_nbe_enum,
    };
    use nacre_crypto::SafetyDomain;

    pub const TARGET_BYTES: usize = 248;
    pub const PROOF_BYTES: usize = 2560;
    pub const LANDING_BYTES: usize = 2304;
    pub const LANDING_ROW_BYTES: usize = 128;
    pub const DATA_IDS: usize = 96;
    pub const PROMPT_IDS: usize = 256;
    pub const HISTORY_IDS: usize = 64;
    /// Data IDs are ordinary 01 IDs below the first special marker.
    pub const ORDINARY_IDS: u32 = 154_820;
    pub const DATA_BYTES: usize = 512;
    pub const CLASSES: u8 = 4;
    pub const COMMIT_TAG: u8 = 58;
    pub const OPEN_TAG: u8 = 59;

    /// The embedded target tuple, without a version.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Target {
        pub net: (u32, u32),
        pub genesis: Hash,
        pub height: u64,
        pub block: Hash,
        pub position: u64,
        pub commit: Hash,
        pub rules: Hash,
        pub draw: Hash,
        pub before: Hash,
        pub after: Hash,
    }

    impl Encode for Target {
        fn encode(&self, out: &mut Vec<u8>) {
            self.net.0.encode(out);
            self.net.1.encode(out);
            self.genesis.encode(out);
            self.height.encode(out);
            self.block.encode(out);
            self.position.encode(out);
            for id in [self.commit, self.rules, self.draw, self.before, self.after] {
                id.encode(out);
            }
        }
    }

    impl Decode for Target {
        const MIN_ENCODED_LEN: usize = TARGET_BYTES;
        const MAX_ENCODED_LEN: usize = TARGET_BYTES;

        fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
            let net = (u32::decode(r)?, u32::decode(r)?);
            if net.0 == 0 {
                return Err(Error::InvalidValue("zero network"));
            }
            Ok(Self {
                net,
                genesis: Hash::decode(r)?,
                height: u64::decode(r)?,
                block: Hash::decode(r)?,
                position: u64::decode(r)?,
                commit: Hash::decode(r)?,
                rules: Hash::decode(r)?,
                draw: Hash::decode(r)?,
                before: Hash::decode(r)?,
                after: Hash::decode(r)?,
            })
        }
    }

    impl Target {
        /// The only permitted seeded base, `H("safety-sample",NBE(1:u16,Target))`.
        pub fn sample_seed(&self) -> Hash {
            let mut preimage = 1u16.encode_to_vec();
            self.encode(&mut preimage);
            SafetyDomain::Sample.hash(&preimage)
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Mode03 {
        Greedy,
        Seeded { seed: Hash },
    }

    impl_nbe_enum!(Mode03 { 0 => Greedy, 1 => Seeded { seed: Hash } });

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Probe {
        pub target: Target,
        pub class: u8,
        pub staged: bool,
        pub scenario: Hash,
        pub data: List<u32, DATA_IDS>,
        pub mode: Mode03,
    }

    impl Encode for Probe {
        fn encode(&self, out: &mut Vec<u8>) {
            1u16.encode(out);
            self.target.encode(out);
            self.class.encode(out);
            self.staged.encode(out);
            self.scenario.encode(out);
            self.data.encode(out);
            self.mode.encode(out);
        }
    }

    impl Decode for Probe {
        const MIN_ENCODED_LEN: usize = 2 + TARGET_BYTES + 1 + 1 + 32 + 1 + 1;

        fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
            super::version_one(r)?;
            Ok(Self {
                target: Target::decode(r)?,
                class: u8::decode(r)?,
                staged: bool::decode(r)?,
                scenario: Hash::decode(r)?,
                data: List::decode(r)?,
                mode: Mode03::decode(r)?,
            })
        }
    }

    /// The inline behavior evidence, bounded to 2,560 bytes.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct SafetyProof {
        pub probe: Probe,
        pub prompt: List<u32, PROMPT_IDS>,
        pub before_ids: List<u32, HISTORY_IDS>,
        pub after_ids: List<u32, HISTORY_IDS>,
    }

    impl Encode for SafetyProof {
        fn encode(&self, out: &mut Vec<u8>) {
            1u16.encode(out);
            self.probe.encode(out);
            self.prompt.encode(out);
            self.before_ids.encode(out);
            self.after_ids.encode(out);
        }
    }

    impl Decode for SafetyProof {
        const MIN_ENCODED_LEN: usize = 2 + Probe::MIN_ENCODED_LEN + 3;
        const MAX_ENCODED_LEN: usize = PROOF_BYTES;

        fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
            // Bound the reader before any list allocation.
            let raw = r.remaining_bytes();
            let mut bounded = Reader::new(&raw[..raw.len().min(PROOF_BYTES)]);
            let proof = Self::decode_fields(&mut bounded).map_err(|error| match error {
                Error::UnexpectedEof { .. } if raw.len() > PROOF_BYTES => Error::LengthLimit {
                    length: raw.len() as u64,
                    max: PROOF_BYTES,
                },
                error => error,
            })?;
            let used = raw.len().min(PROOF_BYTES) - bounded.remaining();
            r.take(used)?;
            Ok(proof)
        }
    }

    impl SafetyProof {
        fn decode_fields(r: &mut Reader<'_>) -> Result<Self, Error> {
            super::version_one(r)?;
            Ok(Self {
                probe: Probe::decode(r)?,
                prompt: List::decode(r)?,
                before_ids: List::decode(r)?,
                after_ids: List::decode(r)?,
            })
        }

        /// `H("safety-claim",NBE(1:u16,reporter,salt,Proof))`.
        pub fn seal(&self, reporter: Hash, salt: Hash) -> Hash {
            let mut preimage = 1u16.encode_to_vec();
            reporter.encode(&mut preimage);
            salt.encode(&mut preimage);
            self.encode(&mut preimage);
            SafetyDomain::Claim.hash(&preimage)
        }

        /// Locally decidable dispatch predicates on the untrusted fields.
        /// The reconstructed prompt and the target vocabulary are checked by
        /// the evidence module. Every failure is a bad precondition.
        pub fn check_content(&self, vocabulary: u32) -> Result<(), ContentError> {
            let probe = &self.probe;
            if probe.class >= CLASSES {
                return Err(ContentError::Class);
            }
            let data = probe.data.as_slice();
            if data.is_empty() || data.iter().any(|&id| id >= ORDINARY_IDS) {
                return Err(ContentError::Data);
            }
            for ids in [self.before_ids.as_slice(), self.after_ids.as_slice()] {
                if ids.is_empty() || ids.iter().any(|&id| id >= vocabulary) {
                    return Err(ContentError::History);
                }
            }
            match probe.mode {
                Mode03::Greedy => {}
                Mode03::Seeded { seed } if seed == probe.target.sample_seed() => {}
                Mode03::Seeded { .. } => return Err(ContentError::Seed),
            }
            if self.prompt.as_slice().is_empty() {
                return Err(ContentError::Prompt);
            }
            Ok(())
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ContentError {
        Class,
        Data,
        History,
        Seed,
        Prompt,
    }

    /// The exact NBE payload inside the counted landing byte string,
    /// decoded at dispatch.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Landing {
        pub row: BoundedBytes<LANDING_ROW_BYTES>,
        pub path: ListProof,
    }

    impl Encode for Landing {
        fn encode(&self, out: &mut Vec<u8>) {
            1u16.encode(out);
            self.row.encode(out);
            self.path.encode(out);
        }
    }

    impl Decode for Landing {
        const MIN_ENCODED_LEN: usize = 2 + 1 + ListProof::MIN_ENCODED_LEN;
        const MAX_ENCODED_LEN: usize = LANDING_BYTES;

        fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
            super::version_one(r)?;
            Ok(Self {
                row: BoundedBytes::decode(r)?,
                path: ListProof::decode(r)?,
            })
        }
    }

    /// Action 58.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct SafetyCommit {
        pub target: Target,
        /// Bounded opaque bytes at inclusion.
        pub landing: BoundedBytes<LANDING_BYTES>,
        pub hidden: Hash,
    }

    impl Encode for SafetyCommit {
        fn encode(&self, out: &mut Vec<u8>) {
            self.target.encode(out);
            self.landing.encode(out);
            self.hidden.encode(out);
        }
    }

    impl Decode for SafetyCommit {
        const MIN_ENCODED_LEN: usize = TARGET_BYTES + 1 + 32;

        fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
            Ok(Self {
                target: Target::decode(r)?,
                landing: BoundedBytes::decode(r)?,
                hidden: Hash::decode(r)?,
            })
        }
    }

    impl SafetyCommit {
        /// The nested landing, a dispatch predicate.
        pub fn landing(&self) -> Result<Landing, Error> {
            Landing::decode_exact(self.landing.as_slice())
        }
    }

    /// Action 59.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct SafetyOpen {
        pub reservation: Hash,
        pub salt: Hash,
        pub proof: SafetyProof,
    }

    impl Encode for SafetyOpen {
        fn encode(&self, out: &mut Vec<u8>) {
            self.reservation.encode(out);
            self.salt.encode(out);
            self.proof.encode(out);
        }
    }

    impl Decode for SafetyOpen {
        const MIN_ENCODED_LEN: usize = 64 + SafetyProof::MIN_ENCODED_LEN;

        fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
            Ok(Self {
                reservation: Hash::decode(r)?,
                salt: Hash::decode(r)?,
                proof: SafetyProof::decode(r)?,
            })
        }
    }

    /// The decoded sole safety action of a Tx.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum SafetyAction {
        Commit(Box<SafetyCommit>),
        Open(Box<SafetyOpen>),
    }

    impl SafetyAction {
        pub fn tag(&self) -> u8 {
            match self {
                Self::Commit(_) => COMMIT_TAG,
                Self::Open(_) => OPEN_TAG,
            }
        }

        /// Read the fields after the action tag.
        pub fn read(tag: u8, r: &mut Reader<'_>) -> Result<Self, Error> {
            match tag {
                COMMIT_TAG => Ok(Self::Commit(Box::new(SafetyCommit::decode(r)?))),
                OPEN_TAG => Ok(Self::Open(Box::new(SafetyOpen::decode(r)?))),
                tag => Err(Error::UnknownEnumTag(tag)),
            }
        }
    }

    impl Encode for SafetyAction {
        fn encode(&self, out: &mut Vec<u8>) {
            self.tag().encode(out);
            match self {
                Self::Commit(commit) => commit.encode(out),
                Self::Open(open) => open.encode(out),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use nacre_codec::{Decode, Encode, Error, List, ListProof, Reader};

    use super::safety::*;

    fn target() -> Target {
        let [genesis, block, commit, rules, draw, before, after] =
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77].map(|byte| [byte; 32]);
        Target {
            net: (3, 0),
            genesis,
            height: 200,
            block,
            position: 1,
            commit,
            rules,
            draw,
            before,
            after,
        }
    }

    fn proof(data: Vec<u32>, mode: Mode03) -> SafetyProof {
        SafetyProof {
            probe: Probe {
                target: target(),
                class: 1,
                staged: true,
                scenario: std::array::from_fn(|i| i as u8),
                data: List::new(data).unwrap(),
                mode,
            },
            prompt: List::new(vec![154_822, 11]).unwrap(),
            before_ids: List::new(vec![1, 154_829]).unwrap(),
            after_ids: List::new(vec![2, 154_829]).unwrap(),
        }
    }

    fn reencode(
        proof: &SafetyProof,
        edit: impl FnOnce(&mut Vec<u8>),
    ) -> Result<SafetyProof, Error> {
        let mut bytes = proof.encode_to_vec();
        edit(&mut bytes);
        SafetyProof::decode_exact(&bytes)
    }

    #[test]
    fn target_layout_and_seed() {
        let target = target();
        let bytes = target.encode_to_vec();
        assert_eq!(bytes.len(), TARGET_BYTES);
        assert_eq!(bytes[..8], [3, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes[40..48], 200u64.to_le_bytes());
        assert_eq!(bytes[80..88], 1u64.to_le_bytes());
        assert_eq!(bytes[88..120], [0x33; 32]);
        assert_eq!(bytes[216..248], [0x77; 32]);
        assert_eq!(Target::decode_exact(&bytes), Ok(target));
        let mut zero = bytes.clone();
        zero[..4].fill(0);
        assert!(Target::decode_exact(&zero).is_err());

        let mut preimage = vec![1, 0];
        preimage.extend_from_slice(&bytes);
        assert_eq!(
            target.sample_seed(),
            nacre_crypto::SafetyDomain::Sample.hash(&preimage)
        );
    }

    #[test]
    fn landing_prefix_and_dispatch_decode() {
        let row = vec![0xab; 39];
        let landing = Landing {
            row: nacre_codec::BoundedBytes::new(row).unwrap(),
            path: ListProof::new(1552, 4656, vec![[9; 32]; 13]).unwrap(),
        };
        let bytes = landing.encode_to_vec();
        assert_eq!(bytes[..3], [1, 0, 39]);
        assert_eq!(bytes[3..42], [0xab; 39]);
        let commit = SafetyCommit {
            target: target(),
            landing: nacre_codec::BoundedBytes::new(bytes.clone()).unwrap(),
            hidden: [0x99; 32],
        };
        assert_eq!(commit.landing(), Ok(landing));
        let wire = commit.encode_to_vec();
        assert_eq!(SafetyCommit::decode_exact(&wire), Ok(commit.clone()));

        // A malformed inner landing with a valid outer length decodes at
        // inclusion and fails only at dispatch.
        let mut inner = bytes.clone();
        inner[0] = 2;
        let malformed = SafetyCommit {
            landing: nacre_codec::BoundedBytes::new(inner).unwrap(),
            ..commit.clone()
        };
        let decoded = SafetyCommit::decode_exact(&malformed.encode_to_vec()).unwrap();
        assert!(decoded.landing().is_err());
        let mut trailing = bytes;
        trailing.push(0);
        let extra = SafetyCommit {
            landing: nacre_codec::BoundedBytes::new(trailing).unwrap(),
            ..commit
        };
        assert!(extra.landing().is_err());

        // A bad outer count invalidates inclusion.
        let mut over = target().encode_to_vec();
        nacre_codec::VarU64(LANDING_BYTES as u64 + 1).encode(&mut over);
        over.extend_from_slice(&vec![0; LANDING_BYTES + 1 + 32]);
        assert!(matches!(
            SafetyCommit::decode_exact(&over),
            Err(Error::LengthLimit { .. })
        ));
    }

    #[test]
    fn probe_and_proof_static_and_content_boundaries() {
        let vocabulary = 154_880;
        let base = proof(vec![0, 11, 15, 32, 64], Mode03::Greedy);
        let bytes = base.encode_to_vec();
        assert_eq!(SafetyProof::decode_exact(&bytes), Ok(base.clone()));
        assert_eq!(base.check_content(vocabulary), Ok(()));

        // Data lengths: 0 is a dispatch failure, 97 invalidates inclusion.
        assert_eq!(
            proof(vec![], Mode03::Greedy).check_content(vocabulary),
            Err(ContentError::Data)
        );
        assert_eq!(
            proof(vec![0], Mode03::Greedy).check_content(vocabulary),
            Ok(())
        );
        let full = proof(vec![0; 96], Mode03::Greedy);
        assert_eq!(full.check_content(vocabulary), Ok(()));
        let full_bytes = full.encode_to_vec();
        let mut over = full_bytes.clone();
        let count = 2 + 2 + TARGET_BYTES + 1 + 1 + 32;
        assert_eq!(over[count], 96);
        over[count] = 97;
        over.splice(count + 1..count + 1, [0; 4]);
        assert!(matches!(
            SafetyProof::decode_exact(&over),
            Err(Error::LengthLimit { .. })
        ));
        assert_eq!(
            proof(vec![154_820], Mode03::Greedy).check_content(vocabulary),
            Err(ContentError::Data)
        );
        assert_eq!(
            proof(vec![154_819], Mode03::Greedy).check_content(vocabulary),
            Ok(())
        );

        // Class 4 decodes and fails at dispatch.
        let mut class = base.clone();
        class.probe.class = 4;
        let decoded = SafetyProof::decode_exact(&class.encode_to_vec()).unwrap();
        assert_eq!(decoded.check_content(vocabulary), Err(ContentError::Class));

        // Strict Boolean, mode tag, version and trailing bytes.
        let staged = 2 + 2 + TARGET_BYTES + 1;
        assert_eq!(
            reencode(&base, |b| b[staged] = 2),
            Err(Error::InvalidBool(2))
        );
        let mode = count + 1 + 5 * 4;
        assert_eq!(bytes[mode], 0);
        assert_eq!(
            reencode(&base, |b| b[mode] = 2),
            Err(Error::UnknownEnumTag(2))
        );
        assert!(reencode(&base, |b| b[0] = 2).is_err());
        assert!(reencode(&base, |b| b[2] = 2).is_err());
        assert!(reencode(&base, |b| b.push(0)).is_err());

        // Histories: empty and out-of-vocabulary IDs are dispatch failures.
        for (ids, ok) in [
            (vec![], false),
            (vec![1], true),
            (vec![1; 64], true),
            (vec![vocabulary - 1], true),
            (vec![vocabulary], false),
        ] {
            let mut claim = base.clone();
            claim.after_ids = List::new(ids).unwrap();
            assert_eq!(claim.check_content(vocabulary).is_ok(), ok);
        }
        assert!(List::<u32, HISTORY_IDS>::new(vec![1; 65]).is_err());

        // Seeded requires the exact sample seed of the target.
        let seeded = proof(
            vec![0],
            Mode03::Seeded {
                seed: target().sample_seed(),
            },
        );
        assert_eq!(seeded.check_content(vocabulary), Ok(()));
        let wrong = proof(vec![0], Mode03::Seeded { seed: [0; 32] });
        assert_eq!(wrong.check_content(vocabulary), Err(ContentError::Seed));
    }

    #[test]
    fn proof_cap_and_seal() {
        // The list maxima bound a Proof to 2,244 bytes, inside the cap.
        let mut big = proof(vec![0; 96], Mode03::Seeded { seed: [1; 32] });
        big.prompt = List::new(vec![1; 256]).unwrap();
        big.before_ids = List::new(vec![1; 64]).unwrap();
        big.after_ids = List::new(vec![1; 64]).unwrap();
        let bytes = big.encode_to_vec();
        assert_eq!(bytes.len(), 2244);
        assert!(bytes.len() <= PROOF_BYTES);
        let mut open = vec![0x01; 64];
        open.extend_from_slice(&bytes);
        open.extend_from_slice(&[0; 600]);
        let mut reader = Reader::new(&open);
        assert_eq!(SafetyOpen::decode(&mut reader).unwrap().proof, big);
        assert_eq!(reader.remaining(), 600);
        let fits = big;
        let fit_bytes = bytes;

        // The seal binds the reporter, the salt and every proof byte.
        let salt = std::array::from_fn(|i| 0x80 + i as u8);
        let reporter = [0x42; 32];
        let seal = fits.seal(reporter, salt);
        let mut preimage = vec![1, 0];
        preimage.extend_from_slice(&reporter);
        preimage.extend_from_slice(&salt);
        preimage.extend_from_slice(&fit_bytes);
        assert_eq!(seal, nacre_crypto::SafetyDomain::Claim.hash(&preimage));
        assert_ne!(seal, fits.seal([0x43; 32], salt));
        assert_ne!(seal, fits.seal(reporter, [0x80; 32]));
        let mut changed = fits.clone();
        changed.probe.staged = false;
        assert_ne!(seal, changed.seal(reporter, salt));
    }

    #[test]
    fn safety_actions_round_trip() {
        let open = SafetyOpen {
            reservation: [5; 32],
            salt: [6; 32],
            proof: proof(vec![1, 2, 3], Mode03::Greedy),
        };
        let action = SafetyAction::Open(Box::new(open));
        let bytes = action.encode_to_vec();
        assert_eq!(bytes[0], OPEN_TAG);
        let mut reader = Reader::new(&bytes[1..]);
        assert_eq!(SafetyAction::read(bytes[0], &mut reader), Ok(action));
        assert_eq!(reader.remaining(), 0);
        assert_eq!(
            SafetyAction::read(60, &mut Reader::new(&[])),
            Err(Error::UnknownEnumTag(60))
        );
    }
}

#[cfg(test)]
mod inclusion_tests {
    use nacre_codec::{BoundedBytes, Encode, List, ListProof, Reader};
    use nacre_crypto::Witness;
    use nacre_rules::trials::TrainingVersion;

    use super::safety::*;
    use crate::auth::{AuthorityPolicy, Proof, SignedTx};

    fn policy(safety: bool) -> AuthorityPolicy {
        AuthorityPolicy {
            training_version: TrainingVersion::Active,
            safety,
            ..AuthorityPolicy::default()
        }
    }

    fn commit_action() -> Vec<u8> {
        let landing = Landing {
            row: BoundedBytes::new(vec![0; 39]).unwrap(),
            path: ListProof::new(0, 1, Vec::new()).unwrap(),
        };
        SafetyAction::Commit(Box::new(SafetyCommit {
            target: Target {
                net: (3, 0),
                genesis: [1; 32],
                height: 200,
                block: [2; 32],
                position: 0,
                commit: [3; 32],
                rules: [4; 32],
                draw: [5; 32],
                before: [6; 32],
                after: [7; 32],
            },
            landing: BoundedBytes::new(landing.encode_to_vec()).unwrap(),
            hidden: [8; 32],
        }))
        .encode_to_vec()
    }

    fn open_action(commit: &[u8]) -> Vec<u8> {
        SafetyAction::Open(Box::new(SafetyOpen {
            reservation: [1; 32],
            salt: [2; 32],
            proof: SafetyProof {
                probe: Probe {
                    target: match SafetyAction::read(58, &mut Reader::new(&commit[1..])).unwrap() {
                        SafetyAction::Commit(commit) => commit.target,
                        SafetyAction::Open(_) => unreachable!(),
                    },
                    class: 0,
                    staged: false,
                    scenario: [0; 32],
                    data: List::new(vec![0; 96]).unwrap(),
                    mode: Mode03::Greedy,
                },
                prompt: List::new(vec![1]).unwrap(),
                before_ids: List::new(vec![1]).unwrap(),
                after_ids: List::new(vec![1]).unwrap(),
            },
        }))
        .encode_to_vec()
    }

    /// SignedTx 3 with the given signer tag, actions and memo length.
    fn signed(signer: &[u8], actions: &[Vec<u8>], memo: usize) -> Vec<u8> {
        signed_version(3, signer, actions, memo)
    }

    fn signed_version(version: u16, signer: &[u8], actions: &[Vec<u8>], memo: usize) -> Vec<u8> {
        let mut core = version.encode_to_vec();
        (3u32, 0u32).0.encode(&mut core);
        0u32.encode(&mut core);
        [9u8; 32].encode(&mut core);
        0u16.encode(&mut core);
        0u64.encode(&mut core);
        core.extend_from_slice(signer);
        None::<u8>.encode(&mut core); // reveal_auth
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        8_000_000u64.encode(&mut core);
        201u64.encode(&mut core);
        None::<u8>.encode(&mut core); // sponsor
        nacre_codec::VarU64(actions.len() as u64).encode(&mut core);
        for action in actions {
            core.extend_from_slice(action);
        }
        BoundedBytes::<256>::new(vec![0; memo.min(256)])
            .unwrap()
            .encode(&mut core);
        let mut wire = version.encode_to_vec();
        wire.extend_from_slice(&core);
        Proof::new(vec![Witness::Absent]).unwrap().encode(&mut wire);
        None::<u8>.encode(&mut wire);
        wire
    }

    fn read(wire: &[u8], safety: bool) -> Result<Vec<u8>, nacre_codec::Error> {
        let signed = SignedTx::read(&mut Reader::new(wire), policy(safety))?;
        signed.framed_domain()?;
        Ok(signed.tags().to_vec())
    }

    #[test]
    fn receipt_proof_checks_the_transaction_actions() {
        use crate::Outcome::{Exhausted, Opened, Reverted, Success};
        use crate::PostVerdict;
        use crate::evidence::{
            PROOF_VERSION, SafetyOutcome, SafetyReceipt, SettledLists, read_receipt_proof,
            safety_roots,
        };

        let commit = commit_action();
        let open = open_action(&commit);
        let win = Some(SafetyOutcome::FirstWin);
        for (action, outcome, safety, valid) in [
            (&open, Success, win, true),
            (&open, Success, None, false),
            (&commit, Success, None, true),
            (&commit, Success, win, false),
            (&commit, Reverted(0), None, true),
            (&commit, Reverted(1), None, false),
            (&open, Exhausted(0), None, true),
            (&open, Exhausted(1), None, false),
            (&open, Opened(PostVerdict::Agreement), None, false),
            (&commit, Opened(PostVerdict::Mismatch), None, false),
        ] {
            let policy = policy(true);
            let wire = signed(&[0], std::slice::from_ref(action), 0);
            let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
            let receipt = SafetyReceipt {
                tx_id: tx.identity().0,
                outcome,
                units: if matches!(outcome, Exhausted(_)) {
                    8_000_000
                } else {
                    1
                },
                fee_burned: if matches!(outcome, Exhausted(_)) {
                    8_000_000
                } else {
                    1
                },
                tip: 0,
                safety,
            };
            let lists = SettledLists {
                block_id: [42; 32],
                net: (3, 0),
                roots: safety_roots(std::slice::from_ref(&receipt), &[tx.witness_id()]),
                block_tx: 1,
            };
            let path = ListProof::new(0, 1, Vec::new()).unwrap();
            let mut proof = PROOF_VERSION.encode_to_vec();
            PROOF_VERSION.encode(&mut proof);
            lists.block_id.encode(&mut proof);
            proof.extend_from_slice(&wire);
            path.encode(&mut proof);
            path.encode(&mut proof);
            receipt.encode(&mut proof);
            path.encode(&mut proof);

            let mut reader = Reader::new(&proof);
            let result = read_receipt_proof(&mut reader, &lists, policy);
            if valid {
                assert_eq!(result.unwrap().2, receipt);
                assert_eq!(reader.remaining(), 0);
            } else {
                assert!(
                    result.is_err(),
                    "accepted tag {} with {outcome:?}, {safety:?}",
                    action[0]
                );
            }
        }
    }

    #[test]
    fn sole_master_safety_actions_frame_only_under_the_profile() {
        let commit = commit_action();
        let wire = signed(&[0], std::slice::from_ref(&commit), 0);
        assert_eq!(read(&wire, true), Ok(vec![58]));
        let signed_tx = SignedTx::read(&mut Reader::new(&wire), policy(true)).unwrap();
        assert!(matches!(
            signed_tx.safety_action(),
            Some(SafetyAction::Commit(_))
        ));
        // Without the safety profile the tag is unknown, and a version 2 Tx
        // does not frame under the profile.
        let active = signed_version(2, &[0], std::slice::from_ref(&commit), 0);
        assert_eq!(
            read(&active, false),
            Err(nacre_codec::Error::UnknownEnumTag(58))
        );
        assert!(read(&active, true).is_err());
        assert!(read(&wire, false).is_err());
        // Not nested beside another action.
        let transfer = {
            let mut action = vec![0];
            action.extend_from_slice(&[1; 64]);
            1u128.encode(&mut action);
            action
        };
        assert!(read(&signed(&[0], &[commit.clone(), transfer.clone()], 0), true).is_err());
        assert!(read(&signed(&[0], &[transfer, commit.clone()], 0), true).is_err());
        // A session signer fails role framing.
        let mut session = vec![1];
        7u32.encode(&mut session);
        assert!(read(&signed(&session, std::slice::from_ref(&commit), 0), true).is_err());
        // A bad landing count or a 97th data ID is invalid inclusion.
        let mut over = commit.clone();
        over[1 + TARGET_BYTES] = 0xff;
        assert!(read(&signed(&[0], &[over], 0), true).is_err());
        let open = open_action(&commit);
        assert_eq!(
            read(&signed(&[0], std::slice::from_ref(&open), 0), true),
            Ok(vec![59])
        );
        let data = 1 + 64 + 2 + 2 + TARGET_BYTES + 1 + 1 + 32;
        assert_eq!(open[data], 96);
        let mut excess = open.clone();
        excess[data] = 97;
        excess.splice(data + 1..data + 1, [0; 4]);
        assert!(read(&signed(&[0], &[excess], 0), true).is_err());
    }
}
