//! Dedicated custody for one Hybrid mining identity.

use nacre_crypto::{HybridSecretKey, LocalSealingKey, PublicKey, Secret, keystore};

pub(crate) const IDENTITY: &str = "signer-v1.nbe";
const VERSION: u16 = 1;
const SEED_BYTES: usize = 32;
/// Both seeds of the key, as an OS-protected store holds them.
pub(crate) const SEALED_BYTES: usize = 2 * SEED_BYTES;
const HYBRID_KEY_BYTES: usize = 1985;

/// Only encrypted seed records leave the identity. It has no wallet or
/// account-key constructor.
pub(crate) struct LockedIdentity {
    key: [u8; HYBRID_KEY_BYTES],
    seeds: [Vec<u8>; 2],
}

impl LockedIdentity {
    pub(crate) fn generate(password: &str) -> nacre_crypto::Result<Self> {
        if password.is_empty() {
            return Err(nacre_crypto::Error::Authentication);
        }
        let ml = LocalSealingKey::generate()?;
        let ed = LocalSealingKey::generate()?;
        let secret = HybridSecretKey::from_seeds(ml.bytes(), ed.bytes())?;
        let key = secret
            .public_key()?
            .to_nbe()
            .try_into()
            .map_err(|_| nacre_crypto::Error::InvalidKey)?;
        let seeds = [
            keystore::encrypt(password, ml.bytes())?,
            keystore::encrypt(password, ed.bytes())?,
        ];
        Ok(Self { key, seeds })
    }

    pub(crate) fn public_key(&self) -> &[u8; HYBRID_KEY_BYTES] {
        &self.key
    }

    pub(crate) fn write_locked(&self, mut out: impl std::io::Write) -> std::io::Result<()> {
        out.write_all(&VERSION.to_le_bytes())?;
        out.write_all(&self.key)?;
        for seed in &self.seeds {
            out.write_all(seed)?;
        }
        Ok(())
    }

    fn open(&self, password: &str) -> nacre_crypto::Result<HybridSecretKey> {
        self.open_seeds(self.seeds(password)?.expose())
    }

    /// Both seeds of the key, for sealing in an OS-protected store of this
    /// host. They open only the key of this identity.
    pub(crate) fn seeds(&self, password: &str) -> nacre_crypto::Result<Secret<Vec<u8>>> {
        let ml = keystore::decrypt(password, &self.seeds[0])?;
        let ed = keystore::decrypt(password, &self.seeds[1])?;
        // Reserved up front, so no reallocation leaves a copy behind.
        let mut seeds = Vec::with_capacity(SEALED_BYTES);
        seeds.extend_from_slice(ml.expose());
        seeds.extend_from_slice(ed.expose());
        let seeds = Secret::from_owned(seeds);
        self.open_seeds(seeds.expose())?;
        Ok(seeds)
    }

    /// The key from seeds a store returned. Seeds of any other key are
    /// refused.
    pub(crate) fn open_seeds(&self, seeds: &[u8]) -> nacre_crypto::Result<HybridSecretKey> {
        use nacre_crypto::Error;
        if seeds.len() != SEALED_BYTES {
            return Err(Error::InvalidKeystore);
        }
        let (ml, ed) = seeds.split_at(SEED_BYTES);
        let secret = HybridSecretKey::from_seeds(
            ml.try_into().map_err(|_| Error::InvalidKeystore)?,
            ed.try_into().map_err(|_| Error::InvalidKeystore)?,
        )?;
        if secret.public_key()?.to_nbe() != self.key {
            return Err(Error::Authentication);
        }
        Ok(secret)
    }

    pub(crate) fn read_locked(mut input: impl std::io::Read) -> std::io::Result<Self> {
        use std::io::ErrorKind::InvalidData;
        let mut version = [0; 2];
        input.read_exact(&mut version)?;
        if u16::from_le_bytes(version) != VERSION {
            return Err(InvalidData.into());
        }
        let mut key = [0; HYBRID_KEY_BYTES];
        input.read_exact(&mut key)?;
        let public = PublicKey::from_nbe(&key).map_err(|_| InvalidData)?;
        if !matches!(public, PublicKey::Hybrid { .. }) {
            return Err(InvalidData.into());
        }
        public.validate().map_err(|_| InvalidData)?;

        let size = keystore::file_size(SEED_BYTES).map_err(|_| InvalidData)?;
        let mut seeds = [vec![0; size], vec![0; size]];
        for seed in &mut seeds {
            input.read_exact(seed)?;
            keystore::check_framing(seed).map_err(|_| InvalidData)?;
        }
        if input.read(&mut [0])? != 0 {
            return Err(InvalidData.into());
        }
        Ok(Self { key, seeds })
    }
}

/// Backed dispatch uses the checked producer's export: the exact backed
/// prefix, the common parent and post-Tx ledgers, the active policy and the
/// actual gross reward and tips of the same height journal.
#[allow(
    dead_code,
    reason = "The foreground mining runner constructs the host signer"
)]
pub(crate) mod backing {
    use std::time::Instant;

    use nacre_codec::{Decode, Encode, Hash};
    use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
    use nacre_ledger::{
        AuthorityPolicy, Ledger, MiningGrantEntry, ScoreTemplate, verify_mining_score,
    };
    use nacre_order::node::{At, Failure};
    use nacre_order::{
        BackedWorkTemplate, BackingRefusal, BlockHeader, CheckedWorkTemplate, HEADER_PREFIX_BYTES,
        ScoreAuthority,
    };
    use nacre_rules::grants::{
        GrantAuthorization, GrantError, GrantParameters, GrantSnapshot, usable_bond,
    };

    use super::super::work::WorkBinding;
    use super::super::work::lifecycle::{MiningSigner, SignerRefusal};
    use super::{HYBRID_KEY_BYTES, LockedIdentity};

    const BACKED_BYTES: usize = BlockHeader::MAX_ENCODED_LEN;
    const CORE_BYTES: usize = HEADER_PREFIX_BYTES + 32;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Refusal {
        Locked,
        Stale,
        MissingGrant,
        WrongGrant,
        StaleEpoch,
        Revoked,
        ShortGrant,
        Allowance,
        Template,
        Unverified,
    }

    impl Refusal {
        fn signer(self) -> SignerRefusal {
            match self {
                Self::Locked => SignerRefusal::Locked,
                Self::Stale => SignerRefusal::Stale,
                Self::MissingGrant => SignerRefusal::Grant(BackingRefusal::MissingGrant),
                Self::WrongGrant => SignerRefusal::Grant(BackingRefusal::WrongGrant),
                Self::StaleEpoch => SignerRefusal::Grant(BackingRefusal::StaleEpoch),
                Self::Revoked => SignerRefusal::Grant(BackingRefusal::Revoked),
                Self::ShortGrant => SignerRefusal::Grant(BackingRefusal::ShortGrant),
                Self::Allowance => SignerRefusal::Allowance,
                Self::Template => SignerRefusal::Template,
                Self::Unverified => SignerRefusal::Unverified,
            }
        }
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct GrantPin {
        net: Net,
        payout: Hash,
        id: Hash,
        epoch: u64,
        limit: u128,
        key: [u8; HYBRID_KEY_BYTES],
    }

    impl GrantPin {
        /// Select the grant explicitly from the checked parent.
        pub(crate) fn configure(
            key: &[u8; HYBRID_KEY_BYTES],
            net: Net,
            payout: Hash,
            id: Hash,
            ledger: &Ledger,
        ) -> Result<Self, Refusal> {
            let entry = ledger
                .mining_grant(payout)
                .map_err(|_| Refusal::Unverified)?
                .ok_or(Refusal::MissingGrant)?;
            let pin = Self {
                net,
                payout,
                id,
                epoch: entry.epoch,
                limit: entry.limit,
                key: *key,
            };
            pin.snapshot(ledger, &entry)?;
            Ok(pin)
        }

        fn entry(&self, ledger: &Ledger) -> Result<MiningGrantEntry, Refusal> {
            ledger
                .mining_grant(self.payout)
                .map_err(|_| Refusal::Unverified)?
                .ok_or(Refusal::MissingGrant)
        }

        fn snapshot<'a>(
            &self,
            ledger: &Ledger,
            entry: &'a MiningGrantEntry,
        ) -> Result<GrantSnapshot<'a>, Refusal> {
            if entry.id != self.id || entry.key != self.key || entry.limit != self.limit {
                return Err(Refusal::WrongGrant);
            }
            let owner_epoch = ledger
                .account(self.payout)
                .map_err(|_| Refusal::Unverified)?
                .ok_or(Refusal::MissingGrant)?
                .auth_epoch;
            if entry.epoch != self.epoch || owner_epoch != self.epoch {
                return Err(Refusal::StaleEpoch);
            }
            if entry.revoked {
                return Err(Refusal::Revoked);
            }
            Ok(GrantSnapshot {
                grant: entry.view(self.payout),
                owner_epoch,
            })
        }

        /// The pinned domain, grant, key, limit and epoch, unrevoked, in
        /// one checked parent. Free principal is checked per candidate.
        pub(super) fn check_bound(&self, parent: At, ledger: &Ledger) -> Result<(), Refusal> {
            if Net::new(parent.network, parent.fork) != Ok(self.net) {
                return Err(Refusal::WrongGrant);
            }
            self.snapshot(ledger, &self.entry(ledger)?).map(drop)
        }

        pub(super) fn check_amount(
            &self,
            parent: &Ledger,
            post_tx: &Ledger,
            amount: u128,
        ) -> Result<(), Refusal> {
            let parent_entry = self.entry(parent)?;
            let post_entry = self.entry(post_tx)?;
            let parent = self.snapshot(parent, &parent_entry)?;
            let post_tx = self.snapshot(post_tx, &post_entry)?;
            let authorization = GrantAuthorization {
                producer: self.payout,
                grant_id: self.id,
                verified_key: &self.key,
            };
            usable_bond(amount, Some(parent), Some(post_tx), authorization).map_err(|error| {
                match error {
                    GrantError::Funding => Refusal::ShortGrant,
                    _ => Refusal::Unverified,
                }
            })?;
            Ok(())
        }
    }

    /// The caller must retain the original checked parent and the child ledger
    /// after transactions and before score locking. The prefix contains the
    /// exact backed commitments, including the final settlement state root.
    /// This type has no constructor from network or CLI bytes.
    pub(super) struct Replay<'a> {
        pub(super) binding: WorkBinding,
        pub(super) template: &'a ScoreTemplate,
        pub(super) parent: &'a Ledger,
        pub(super) post_tx: &'a Ledger,
        pub(super) terms: GrantParameters,
        pub(super) exposure: (u128, u128),
        pub(super) policy: AuthorityPolicy,
    }

    pub(super) struct Signer {
        identity: LockedIdentity,
        pin: GrantPin,
        secret: Option<HybridSecretKey>,
    }

    pub(crate) struct Allowance {
        pub(crate) attempts: u64,
        pub(crate) deadline: Instant,
    }

    impl Allowance {
        pub(super) fn check_time(&self, now: Instant) -> Result<(), Refusal> {
            if now >= self.deadline {
                return Err(Refusal::Allowance);
            }
            Ok(())
        }

        fn charge(&mut self) -> Result<(), Refusal> {
            self.check_time(Instant::now())?;
            self.attempts = self.attempts.checked_sub(1).ok_or(Refusal::Allowance)?;
            Ok(())
        }
    }

    /// The caller already owns replayed work. Zero-bond work bypasses
    /// the signer, including when there is no configured identity.
    pub(super) fn authorize_candidate(
        signer: Option<&mut Signer>,
        current: WorkBinding,
        header: &BlockHeader,
        replay: &Replay<'_>,
        allowance: &mut Allowance,
    ) -> Result<Option<BlockHeader>, Refusal> {
        if header.bond == 0 && header.score_auth.is_none() {
            return Ok(None);
        }
        signer
            .ok_or(Refusal::Locked)?
            .attest(current, header, replay, allowance)
            .map(Some)
    }

    impl Signer {
        /// Reopening public configuration cannot activate the key.
        pub(super) fn locked(identity: LockedIdentity, pin: GrantPin) -> Result<Self, Refusal> {
            if identity.public_key() != &pin.key {
                return Err(Refusal::WrongGrant);
            }
            Ok(Self {
                identity,
                pin,
                secret: None,
            })
        }

        pub(super) fn enable(&mut self, password: &str, ledger: &Ledger) -> Result<(), Refusal> {
            self.enable_with(ledger, |identity| identity.open(password))
        }

        fn enable_with(
            &mut self,
            ledger: &Ledger,
            open: impl FnOnce(&LockedIdentity) -> nacre_crypto::Result<HybridSecretKey>,
        ) -> Result<(), Refusal> {
            self.lock();
            self.pin.check_amount(ledger, ledger, 1)?;
            self.secret = Some(open(&self.identity).map_err(|_| Refusal::Locked)?);
            Ok(())
        }

        /// All signing is synchronous and exclusively borrows this signer.
        /// There are no pending requests or leases to preserve on stop.
        pub(super) fn lock(&mut self) {
            self.secret = None;
        }

        /// Revoked, replaced or stale-epoch authority at a newly bound
        /// parent locks the key.
        pub(super) fn recheck(&mut self, parent: At, ledger: &Ledger) -> Result<(), Refusal> {
            let checked = self.pin.check_bound(parent, ledger);
            if checked.is_err() {
                self.lock();
            }
            checked
        }

        pub(super) fn attest(
            &mut self,
            current: WorkBinding,
            header: &BlockHeader,
            replay: &Replay<'_>,
            allowance: &mut Allowance,
        ) -> Result<BlockHeader, Refusal> {
            if replay.binding != current
                || header.parent != current.parent.head.block_id
                || current.parent.head.height.checked_add(1) != Some(header.height)
                || header.network != current.parent.head.network
            {
                return Err(Refusal::Stale);
            }
            let secret = self.secret.as_ref().ok_or(Refusal::Locked)?;
            allowance.check_time(Instant::now())?;
            if allowance.attempts == 0 {
                return Err(Refusal::Allowance);
            }
            let (reward, tips) = replay.exposure;
            let required = replay
                .terms
                .required(reward, tips)
                .map_err(|_| Refusal::Template)?;
            if required == 0
                || header.bond != required
                || header.item_count == 0
                || !header.item_count.is_multiple_of(1544)
                || header.producer != self.pin.payout
                || header.score_auth.is_some()
                || BACKED_BYTES > replay.policy.header_bytes
            {
                return Err(Refusal::Template);
            }
            let encoded = header.encode_to_vec();
            let prefix = &encoded[..HEADER_PREFIX_BYTES];
            if prefix != replay.template.encode_to_vec() {
                return Err(Refusal::Stale);
            }
            let message = score_message(self.pin.net, prefix, &self.pin.id)?;
            if let Err(error) = self
                .pin
                .check_amount(replay.parent, replay.post_tx, required)
            {
                self.lock();
                return Err(error);
            }
            allowance.charge()?;
            let witness = secret.sign(&message).map_err(|_| Refusal::Unverified)?;
            let mut proof = self.pin.id.to_vec();
            proof.extend(witness.to_nbe().map_err(|_| Refusal::Unverified)?);
            let checked = verify_mining_score(
                replay.parent,
                replay.post_tx,
                self.pin.net,
                prefix,
                &proof,
                replay.policy,
            )
            .map_err(|_| Refusal::Unverified)?;
            let mut header = header.clone();
            header.score_auth = Some(ScoreAuthority::new(proof).map_err(|_| Refusal::Template)?);
            if header.encoded_len() != BACKED_BYTES || checked.block_id(header.nonce) != header.id()
            {
                return Err(Refusal::Unverified);
            }
            allowance.check_time(Instant::now())?;
            Ok(header)
        }

        /// Sign the producer's exported candidate and install the proof. The
        /// export's own check runs again before the work is searchable.
        fn attest_work(
            &mut self,
            current: WorkBinding,
            work: &BackedWorkTemplate,
        ) -> Result<CheckedWorkTemplate, Refusal> {
            let header = work.header();
            if work.binding() != (current.parent, current.key) {
                return Err(Refusal::Stale);
            }
            if work.grant() != self.pin.id
                || header.producer != self.pin.payout
                || Net::new(header.network, header.fork) != Ok(self.pin.net)
            {
                return Err(Refusal::WrongGrant);
            }
            let secret = self.secret.as_ref().ok_or(Refusal::Locked)?;
            if let Err(error) = self.pin.check_amount(
                work.parent_ledger(),
                work.post_tx_ledger(),
                work.required_bond(),
            ) {
                self.lock();
                return Err(error);
            }
            let message = work.signing_message().map_err(|_| Refusal::Template)?;
            let witness = secret.sign(&message).map_err(|_| Refusal::Unverified)?;
            let mut proof = self.pin.id.to_vec();
            proof.extend(witness.to_nbe().map_err(|_| Refusal::Unverified)?);
            work.attest(&proof).map_err(|_| Refusal::Unverified)
        }
    }

    /// The local signer holds one mining identity pinned to one grant.
    pub(crate) struct HostSigner(Signer);

    impl HostSigner {
        pub(crate) fn unlock(
            identity: LockedIdentity,
            pin: GrantPin,
            password: &str,
            parent: &Ledger,
        ) -> Result<Self, Refusal> {
            let mut signer = Signer::locked(identity, pin)?;
            signer.enable(password, parent)?;
            Ok(Self(signer))
        }

        /// Unlock with the seeds the host's OS-protected store returned,
        /// without a password. The grant checks are the same.
        pub(crate) fn unlock_sealed(
            identity: LockedIdentity,
            pin: GrantPin,
            seeds: &[u8],
            parent: &Ledger,
        ) -> Result<Self, Refusal> {
            let mut signer = Signer::locked(identity, pin)?;
            signer.enable_with(parent, |identity| identity.open_seeds(seeds))?;
            Ok(Self(signer))
        }
    }

    impl MiningSigner for HostSigner {
        fn enable(&mut self) -> nacre_order::node::Result<()> {
            if self.0.secret.is_some() {
                Ok(())
            } else {
                Err(Failure::Unverified)
            }
        }

        fn recheck(&mut self, parent: At, ledger: &Ledger) -> Result<(), SignerRefusal> {
            self.0.recheck(parent, ledger).map_err(Refusal::signer)
        }

        fn attest(
            &mut self,
            current: WorkBinding,
            work: &BackedWorkTemplate,
        ) -> Result<CheckedWorkTemplate, SignerRefusal> {
            self.0.attest_work(current, work).map_err(Refusal::signer)
        }

        fn public_key(&self) -> Option<&[u8]> {
            Some(&self.0.pin.key)
        }
    }

    pub(super) fn score_message(
        net: Net,
        prefix: &[u8],
        grant: &[u8],
    ) -> Result<SigningMessage, Refusal> {
        if prefix.len() != HEADER_PREFIX_BYTES || grant.len() != 32 {
            return Err(Refusal::Template);
        }
        let mut core = [0; CORE_BYTES];
        core[..HEADER_PREFIX_BYTES].copy_from_slice(prefix);
        core[HEADER_PREFIX_BYTES..].copy_from_slice(grant);
        SigningMessage::from_core(net, SigningPurpose::ScoreAttest, &core)
            .map_err(|_| Refusal::Template)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use nacre_codec::{Decode, Encode, Hash, HashContext, h, merkle_root};
    use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose, Witness};
    use nacre_ledger::{
        Account, AuthRule, BlockContext, BlockKind, ClosedHeight, HeightClose, HeightJournal,
        Ledger, LedgerKey, LedgerLeaf, Outcome, Proof, ScoreAttestation, ScoreTemplate,
        SettledLedger, SettlementParameters, SettlementState, Signer, TransactionRequest,
        TxParticipant, TxSender, verify_mining_score,
    };
    use nacre_order::{
        BackingRefusal, BlockHeader, HEADER_PREFIX_BYTES, OrderParameters, WorkDatasetKey,
        node::{At, BranchSnapshot},
    };
    use nacre_rules::ParameterTable;

    use super::super::work::WorkBinding;
    use super::super::work::lifecycle::{MiningSigner, SignerRefusal};
    use super::backing::{
        self, Allowance, GrantPin, HostSigner, Refusal, Replay, authorize_candidate, score_message,
    };
    use super::{LockedIdentity, PublicKey, SEALED_BYTES};

    const UNFUNDED_HEIGHT: u64 = 10;
    const PASSWORD: &str = "disposable signer fixture";
    const CORE: &[u8; 606] =
        include_bytes!("../../../nacre-ledger/tests/fixtures/authority/mining-score-core.bin");
    const ZERO: Hash = [0; 32];

    fn net() -> Net {
        Net::new(1, 0).unwrap()
    }

    fn account(key: &HybridSecretKey) -> (Hash, AuthRule) {
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        (h(HashContext::Account, &rule.encode_to_vec()), rule)
    }

    fn starting_ledger(payout: Hash, rule: AuthRule) -> SettledLedger {
        let mut ledger = Ledger::new();
        let mut account = Account::with_balance(110_000_000);
        account.auth = Some(rule);
        ledger
            .insert(
                LedgerKey::Account(payout),
                LedgerLeaf::Account(Box::new(account)),
            )
            .unwrap();
        SettledLedger::from_state(
            UNFUNDED_HEIGHT,
            1,
            SettlementState {
                ledger: ledger.root(),
                minimum: 1,
                supply: ledger.holdings().unwrap(),
                epoch_supply: 0,
                tail: false,
                base_rate: 1,
                upgrade: ZERO,
            },
            ledger,
        )
        .unwrap()
    }

    fn context(parent: Hash, scored: bool) -> BlockContext {
        BlockContext {
            net: net(),
            genesis: [9; 32],
            parent,
            pool: [10; 32],
            kind: BlockKind::Activation { migration: scored },
        }
    }

    fn mining_action(
        journal: &mut HeightJournal<'_>,
        terms: &SettlementParameters,
        base_rate: u128,
        authority: &HybridSecretKey,
        nonce: u64,
        action: &[u8],
    ) -> Hash {
        let mut core = vec![1, 0];
        net().network_id().encode(&mut core);
        net().fork_id().encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: account(authority).0,
                lane: 0,
                nonce,
                initial: None,
            },
            signer: Signer::Master,
        }
        .encode_with_caps(terms.authority_policy().caps, &mut core)
        .unwrap();
        base_rate.encode(&mut core);
        0u128.encode(&mut core);
        500_000u64.encode(&mut core);
        journal.height().encode(&mut core);
        core.extend([0, 1]); // No sponsor, one action.
        core.extend_from_slice(action);
        core.push(0); // No memo.
        let message = SigningMessage::from_core(net(), SigningPurpose::Tx, &core).unwrap();
        let proof = Proof::new(vec![authority.sign(&message).unwrap()]).unwrap();
        let authority = journal
            .include_transaction(&TransactionRequest {
                net: net(),
                core: &core,
                sender_proof: &proof,
                payer_proof: None,
                base_rate,
            })
            .unwrap();
        journal.execute_mining_grant().unwrap();
        assert_eq!(journal.receipts().last().unwrap().tx_id, authority.id());
        authority.id()
    }

    fn closing(payout: Hash) -> HeightClose<'static> {
        HeightClose {
            accepted: &[],
            gain: 0,
            model: [11; 32],
            minimum: 1,
            upgrade: ZERO,
            producer: payout,
        }
    }

    fn preview(
        journal: &HeightJournal<'_>,
        context: BlockContext,
        terms: &SettlementParameters,
        payout: Hash,
        grant: Option<Hash>,
    ) -> BlockHeader {
        let mut bytes = CORE[..HEADER_PREFIX_BYTES].to_vec();
        bytes[HEADER_PREFIX_BYTES - 16..].fill(0);
        bytes.extend([0; 17]); // None and zero nonce.
        let mut header = BlockHeader::decode_exact(&bytes).unwrap();
        let roots = journal.transaction_roots();
        header.network = context.net.network_id();
        header.fork = context.net.fork_id();
        header.genesis = context.genesis;
        header.parent = context.parent;
        header.height = journal.height();
        header.producer = payout;
        header.parameters = terms.hash();
        header.pool = context.pool;
        header.model = closing(payout).model;
        header.improvements = 1;
        header.gain = 0;
        header.tx_count = roots.count;
        header.tx_root = roots.transactions;
        header.witness_root = roots.witnesses;
        header.receipt_root = roots.receipts;
        if grant.is_none() {
            header.item_count = 0;
            header.item_root = merkle_root(&[] as &[Hash]);
        } else {
            header.item_count = 1544;
            header.bond = journal.score_bond(payout).unwrap();
        }
        header.state = journal
            .preview_state_with_mining(closing(payout), grant)
            .unwrap()
            .hash();
        header
    }

    fn score_template(header: &BlockHeader) -> ScoreTemplate {
        ScoreTemplate::decode_exact(&header.encode_to_vec()[..HEADER_PREFIX_BYTES]).unwrap()
    }

    fn finish(
        journal: HeightJournal<'_>,
        header: &BlockHeader,
        score: Option<&ScoreAttestation>,
    ) -> ClosedHeight {
        journal
            .close(
                closing(header.producer),
                &score_template(header),
                score,
                header.nonce,
            )
            .unwrap()
    }

    fn open_grant(
        unfunded: &SettledLedger,
        terms: &SettlementParameters,
        authority: &HybridSecretKey,
        key: &[u8],
        limit: u128,
        duplicate: bool,
    ) -> (SettledLedger, Hash) {
        let payout = account(authority).0;
        let block = context([21; 32], false);
        let mut journal = unfunded.begin_height(terms, block).unwrap();
        let mut action = vec![42];
        action.extend_from_slice(key);
        limit.encode(&mut action);
        let grant = mining_action(
            &mut journal,
            terms,
            unfunded.state().base_rate,
            authority,
            0,
            &action,
        );
        assert_eq!(journal.receipts()[0].outcome, Outcome::Success);
        if duplicate {
            let competing = mining_action(
                &mut journal,
                terms,
                unfunded.state().base_rate,
                authority,
                1,
                &action,
            );
            assert_ne!(competing, grant);
            assert_eq!(journal.receipts()[1].outcome, Outcome::Reverted(0));
        }
        let entry = journal.ledger().mining_grant(payout).unwrap().unwrap();
        assert_eq!(
            (entry.id, entry.limit, entry.free, entry.locked),
            (grant, limit, limit, 0)
        );
        let header = preview(&journal, block, terms, payout, None);
        (finish(journal, &header, None).settled, grant)
    }

    fn binding(parent: &SettledLedger, id: Hash, key: Hash) -> WorkBinding {
        WorkBinding {
            parent: BranchSnapshot {
                head: At {
                    network: net().network_id(),
                    fork: net().fork_id(),
                    height: parent.height(),
                    block_id: id,
                },
                split_id: ZERO,
                revision: 0,
            },
            key: WorkDatasetKey::for_child([12; 32], parent.height() + 1, |_| Some(key)).unwrap(),
        }
    }

    fn allowance(attempts: u64) -> Allowance {
        Allowance {
            attempts,
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }

    fn length_and_domain_checks(
        header: &BlockHeader,
        order: &OrderParameters,
        parent: &Ledger,
        post_tx: &Ledger,
        policy: nacre_ledger::AuthorityPolicy,
    ) {
        let bytes = header.encode_to_vec();
        assert_eq!(bytes.len(), 3997);
        let prefix = &bytes[..574];
        let proof = header.score_auth.as_ref().unwrap().as_slice();
        assert_eq!(proof.len(), 3406);
        assert!(matches!(
            Witness::from_nbe(&proof[32..]).unwrap(),
            Witness::Hybrid { .. }
        ));
        assert_eq!(proof[32], 0);
        for (prefix_len, id_len) in [(573, 32), (574, 31), (574, 32), (575, 32), (574, 33)] {
            let id = &proof[..id_len];
            let checked = score_message(net(), &bytes[..prefix_len], id);
            assert_eq!(checked.is_ok(), prefix_len == 574 && id_len == 32);
        }
        let verify =
            |prefix, proof| verify_mining_score(parent, post_tx, net(), prefix, proof, policy);
        for size in [3996, 3997, 3998] {
            let mut probe = bytes.clone();
            probe.resize(size, 0);
            assert_eq!(
                BlockHeader::decode_with(&probe, order).is_ok(),
                size == 3997
            );
        }
        assert!(verify(prefix, proof).is_ok());
        let mut other_tag = proof.to_vec();
        other_tag[32] = 1;
        assert!(verify(prefix, &other_tag).is_err());
        let mut foreign = header.clone();
        foreign.fork += 1;
        let foreign = foreign.encode_to_vec();
        assert_eq!(
            score_message(net(), &foreign[..574], &proof[..32]),
            Err(Refusal::Template)
        );
        let signed_message = score_message(net(), prefix, &proof[..32]).unwrap();
        let wrong_purpose = SigningMessage::from_digest(net(), SigningPurpose::Tx, &[9; 32]);
        let key = PublicKey::from_nbe(&parent.mining_grant(header.producer).unwrap().unwrap().key)
            .unwrap();
        let witness = Witness::from_nbe(&proof[32..]).unwrap();
        key.verify(&signed_message, &witness).unwrap();
        assert!(key.verify(&wrong_purpose, &witness).is_err());
    }

    fn check_free_boundaries(
        unfunded: &SettledLedger,
        terms: &SettlementParameters,
        master: &HybridSecretKey,
        record: &[u8],
        key: &[u8; super::HYBRID_KEY_BYTES],
        required: u128,
    ) {
        let payout = account(master).0;
        for expected_free in [required - 1, required, required + 1] {
            let (before, grant) = open_grant(
                unfunded,
                terms,
                master,
                key,
                required + expected_free,
                false,
            );
            let block = context([26; 32], true);
            let journal = before.begin_height(terms, block).unwrap();
            let header = preview(&journal, block, terms, payout, Some(grant));
            let current = binding(&before, block.parent, [9; 32]);
            let template = score_template(&header);
            let replay = Replay {
                binding: current,
                template: &template,
                parent: before.ledger(),
                post_tx: journal.ledger(),
                terms: terms.mining,
                exposure: journal.score_exposure(),
                policy: terms.authority_policy(),
            };
            let pin = GrantPin::configure(key, net(), payout, grant, before.ledger()).unwrap();
            let identity = LockedIdentity::read_locked(record).unwrap();
            let mut signer = backing::Signer::locked(identity, pin.clone()).unwrap();
            signer.enable(PASSWORD, before.ledger()).unwrap();
            let signed = signer
                .attest(current, &header, &replay, &mut allowance(1))
                .unwrap();
            let proof = verify_mining_score(
                replay.parent,
                replay.post_tx,
                net(),
                &template.encode_to_vec(),
                signed.score_auth.as_ref().unwrap().as_slice(),
                replay.policy,
            )
            .unwrap();
            let locked = finish(journal, &signed, Some(&proof)).settled;
            assert_eq!(
                locked.ledger().mining_grant(payout).unwrap().unwrap().free,
                expected_free
            );
            let expected = if expected_free < required {
                Err(Refusal::ShortGrant)
            } else {
                Ok(())
            };
            assert_eq!(
                pin.check_amount(before.ledger(), locked.ledger(), required),
                expected
            );
            assert_eq!(
                pin.check_amount(locked.ledger(), before.ledger(), required),
                expected
            );
        }
    }

    #[test]
    fn pilot_backing_isolated_signer() {
        let table = ParameterTable::private_tiny();
        let order = OrderParameters::from_table(&table).unwrap();
        let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
        let required = terms.mining.required(0, 0).unwrap();
        let master = HybridSecretKey::from_seeds(&[5; 32], &[6; 32]).unwrap();
        let (payout, rule) = account(&master);
        let unfunded = starting_ledger(payout, rule);
        let identity = LockedIdentity::generate(PASSWORD).unwrap();
        let key = *identity.public_key();
        assert_eq!((key.len(), key[0]), (1985, 0));
        assert_ne!(key.as_slice(), master.public_key().unwrap().to_nbe());
        let mut record = Vec::new();
        identity.write_locked(&mut record).unwrap();
        drop(identity);
        for len in [record.len() - 1, record.len(), record.len() + 1] {
            let mut probe = record.clone();
            probe.resize(len, 0);
            assert_eq!(
                LockedIdentity::read_locked(probe.as_slice()).is_ok(),
                len == record.len()
            );
        }
        assert_eq!(
            GrantPin::configure(&key, net(), payout, ZERO, unfunded.ledger()).err(),
            Some(Refusal::MissingGrant)
        );

        // Exercise the one-grant space using signed, inert Tx 42, then
        // bracket the principal demand independently of replay header bytes.
        for limit in [required - 1, required, required + 1] {
            let (funded, grant) = open_grant(&unfunded, &terms, &master, &key, limit, false);
            let pin = GrantPin::configure(&key, net(), payout, grant, funded.ledger()).unwrap();
            assert_eq!(
                pin.check_amount(funded.ledger(), funded.ledger(), required),
                if limit < required {
                    Err(Refusal::ShortGrant)
                } else {
                    Ok(())
                },
            );
        }

        let (funded, grant) = open_grant(&unfunded, &terms, &master, &key, required, true);
        let pin = GrantPin::configure(&key, net(), payout, grant, funded.ledger()).unwrap();
        check_free_boundaries(&unfunded, &terms, &master, &record, &key, required);
        let mut wrong_key = key;
        wrong_key[1] ^= 1;
        assert_eq!(
            GrantPin::configure(&wrong_key, net(), payout, grant, funded.ledger()).err(),
            Some(Refusal::WrongGrant)
        );
        let mut stale_epoch = funded.ledger().clone();
        let mut owner = stale_epoch.account(payout).unwrap().unwrap();
        owner.auth_epoch += 1;
        stale_epoch.update_account(payout, owner).unwrap();
        assert_eq!(
            pin.check_amount(funded.ledger(), &stale_epoch, required),
            Err(Refusal::StaleEpoch)
        );
        assert_eq!(
            pin.check_amount(&stale_epoch, funded.ledger(), required),
            Err(Refusal::StaleEpoch)
        );
        let block = context([22; 32], true);
        let journal = funded.begin_height(&terms, block).unwrap();
        let header = preview(&journal, block, &terms, payout, Some(grant));
        assert_eq!(header.bond, required);
        let bound = binding(&funded, block.parent, [9; 32]);
        let template = score_template(&header);
        let replay = Replay {
            binding: bound,
            template: &template,
            parent: funded.ledger(),
            post_tx: journal.ledger(),
            terms: terms.mining,
            exposure: journal.score_exposure(),
            policy: terms.authority_policy(),
        };
        let open = || LockedIdentity::read_locked(record.as_slice()).unwrap();
        let mut signer = backing::Signer::locked(open(), pin.clone()).unwrap();
        let mut budget = allowance(1);
        assert_eq!(
            signer.attest(bound, &header, &replay, &mut budget),
            Err(Refusal::Locked)
        );
        assert_eq!(
            signer.enable("wrong password", funded.ledger()),
            Err(Refusal::Locked)
        );
        signer.enable(PASSWORD, funded.ledger()).unwrap();

        // A locked or idle signer is irrelevant even with zero caller allowance.
        let rowless = funded
            .begin_height(&terms, context(block.parent, false))
            .unwrap();
        let keyless = preview(&rowless, context(block.parent, false), &terms, payout, None);
        for size in [590, 591, 592] {
            let mut raw = keyless.encode_to_vec();
            raw.resize(size, 0);
            assert_eq!(BlockHeader::decode_with(&raw, &order).is_ok(), size == 591);
        }
        assert_eq!(
            authorize_candidate(None, bound, &keyless, &replay, &mut allowance(0)),
            Ok(None)
        );
        assert_eq!(
            authorize_candidate(None, bound, &header, &replay, &mut allowance(1)),
            Err(Refusal::Locked)
        );

        for time in [
            budget.deadline - Duration::from_nanos(1),
            budget.deadline,
            budget.deadline + Duration::from_nanos(1),
        ] {
            assert_eq!(budget.check_time(time).is_ok(), time < budget.deadline);
        }
        let expired = Allowance {
            attempts: 1,
            deadline: Instant::now(),
        };
        assert_eq!(
            signer.attest(bound, &header, &replay, &mut { expired }),
            Err(Refusal::Allowance)
        );

        let mut wrong = header.clone();
        wrong.producer = [33; 32];
        assert_eq!(
            signer.attest(bound, &wrong, &replay, &mut budget),
            Err(Refusal::Template)
        );
        wrong = header.clone();
        wrong.fork += 1;
        let wrong_domain = score_template(&wrong);
        assert_eq!(
            signer.attest(
                bound,
                &wrong,
                &Replay {
                    template: &wrong_domain,
                    ..replay
                },
                &mut budget
            ),
            Err(Refusal::Template)
        );
        for bond in [required - 1, required + 1] {
            wrong = header.clone();
            wrong.bond = bond;
            assert_eq!(
                signer.attest(bound, &wrong, &replay, &mut budget),
                Err(Refusal::Template)
            );
        }
        for stale in [
            binding(&funded, [23; 32], [9; 32]),
            binding(&funded, block.parent, [10; 32]),
            WorkBinding {
                parent: BranchSnapshot {
                    revision: 1,
                    ..bound.parent
                },
                ..bound
            },
        ] {
            assert_eq!(
                signer.attest(stale, &header, &replay, &mut budget),
                Err(Refusal::Stale)
            );
        }
        assert_eq!(budget.attempts, 1);

        let mut signed = None;
        for attempts in 0..=2 {
            let mut budget = allowance(attempts);
            let result = signer.attest(bound, &header, &replay, &mut budget);
            if attempts == 0 {
                assert_eq!(result, Err(Refusal::Allowance));
            } else {
                let output = result.unwrap();
                length_and_domain_checks(
                    &output,
                    &order,
                    replay.parent,
                    replay.post_tx,
                    replay.policy,
                );
                assert_eq!(score_template(&output), template);
                signed = Some(output);
            }
            assert_eq!(budget.attempts, attempts.saturating_sub(1));
        }
        let signed = signed.unwrap();
        let check = |header: &BlockHeader| {
            verify_mining_score(
                replay.parent,
                replay.post_tx,
                net(),
                &header.encode_to_vec()[..574],
                signed.score_auth.as_ref().unwrap().as_slice(),
                replay.policy,
            )
        };
        let score = check(&signed).unwrap();
        let mut new_nonce = signed.clone();
        new_nonce.nonce = 1;
        assert_eq!(check(&new_nonce).unwrap().block_id(1), new_nonce.id());
        let mut changed = header.clone();
        changed.time_ms += 1;
        assert!(check(&changed).is_err());
        assert_eq!(
            signer.attest(bound, &changed, &replay, &mut budget),
            Err(Refusal::Stale)
        );
        let renewed = score_template(&changed);
        let changed = signer
            .attest(
                bound,
                &changed,
                &Replay {
                    template: &renewed,
                    ..replay
                },
                &mut budget,
            )
            .unwrap();
        assert_ne!(changed.score_auth, signed.score_auth);
        assert_eq!(
            signer.attest(bound, &header, &replay, &mut budget),
            Err(Refusal::Allowance)
        );

        signer.lock();
        assert_eq!(
            signer.attest(bound, &header, &replay, &mut allowance(1)),
            Err(Refusal::Locked)
        );
        drop(signer);
        let mut reopened = backing::Signer::locked(open(), pin.clone()).unwrap();
        assert_eq!(
            reopened.attest(bound, &header, &replay, &mut allowance(1)),
            Err(Refusal::Locked)
        );
        reopened.enable(PASSWORD, funded.ledger()).unwrap();

        // A Close in the candidate's transaction list removes its backing
        // even while the selected parent still has sufficient free principal.
        let mut close_action = vec![43];
        grant.encode(&mut close_action);
        let nonce = funded.ledger().account(payout).unwrap().unwrap().lanes[0];
        let mut ending = funded.begin_height(&terms, block).unwrap();
        mining_action(
            &mut ending,
            &terms,
            funded.state().base_rate,
            &master,
            nonce,
            &close_action,
        );
        assert_eq!(ending.receipts()[0].outcome, Outcome::Success);
        let closed_post = Replay {
            post_tx: ending.ledger(),
            ..replay
        };
        let mut remaining = allowance(1);
        assert_eq!(
            reopened.attest(bound, &header, &closed_post, &mut remaining),
            Err(Refusal::MissingGrant)
        );
        assert_eq!(
            reopened.attest(bound, &header, &replay, &mut remaining),
            Err(Refusal::Locked)
        );
        assert_eq!(remaining.attempts, 1);
        reopened.enable(PASSWORD, funded.ledger()).unwrap();

        let landed = finish(journal, &signed, Some(&score)).settled;
        let locked = landed.ledger().mining_grant(payout).unwrap().unwrap();
        assert_eq!(
            (locked.limit, locked.free, locked.locked),
            (required, 0, required)
        );
        assert_eq!(locked.view(payout).remaining_loss().unwrap(), required);
        assert_eq!(
            reopened.enable(PASSWORD, landed.ledger()),
            Err(Refusal::ShortGrant)
        );
        assert_eq!(
            reopened.attest(
                bound,
                &header,
                &replay_for_parent(&funded, &header, bound, &template, &terms),
                &mut allowance(1)
            ),
            Err(Refusal::Locked)
        );

        let mut revoked = landed
            .begin_height(&terms, context(signed.id(), false))
            .unwrap();
        let nonce = landed.ledger().account(payout).unwrap().unwrap().lanes[0];
        mining_action(
            &mut revoked,
            &terms,
            landed.state().base_rate,
            &master,
            nonce,
            &close_action,
        );
        assert_eq!(revoked.receipts()[0].outcome, Outcome::Success);
        assert!(
            revoked
                .ledger()
                .mining_grant(payout)
                .unwrap()
                .unwrap()
                .revoked
        );
        assert_eq!(
            pin.check_amount(funded.ledger(), revoked.ledger(), required),
            Err(Refusal::Revoked)
        );
        let revoke_header = preview(&revoked, context(signed.id(), false), &terms, payout, None);
        let mut parent = finish(revoked, &revoke_header, None).settled;
        let h = landed.height();
        for height in h + 2..=h + 26 {
            let block = context([24; 32], false);
            let journal = parent.begin_height(&terms, block).unwrap();
            assert_eq!(journal.height(), height);
            if height >= h + 24 {
                let entry = journal.ledger().mining_grant(payout).unwrap().unwrap();
                assert_eq!(
                    (entry.free, entry.locked),
                    if height < h + 25 {
                        (0, required)
                    } else {
                        (required, 0)
                    }
                );
                assert_eq!(entry.view(payout).remaining_loss().unwrap(), required);
            }
            let header = preview(&journal, block, &terms, payout, None);
            parent = finish(journal, &header, None).settled;
        }
        let mut closing_grant = parent
            .begin_height(&terms, context([25; 32], false))
            .unwrap();
        mining_action(
            &mut closing_grant,
            &terms,
            parent.state().base_rate,
            &master,
            nonce + 1,
            &close_action,
        );
        assert_eq!(closing_grant.receipts()[0].outcome, Outcome::Success);
        assert!(
            closing_grant
                .ledger()
                .mining_grant(payout)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            pin.check_amount(funded.ledger(), closing_grant.ledger(), required),
            Err(Refusal::MissingGrant)
        );

        // The earlier branch retains its original principal and the host
        // still needs explicit enablement after a failed authorization.
        assert_eq!(
            pin.check_amount(funded.ledger(), funded.ledger(), required),
            Ok(())
        );
        assert_eq!(
            reopened.attest(
                bound,
                &header,
                &replay_for_parent(&funded, &header, bound, &template, &terms),
                &mut allowance(1)
            ),
            Err(Refusal::Locked)
        );
    }

    fn replay_for_parent<'a>(
        parent: &'a SettledLedger,
        header: &BlockHeader,
        binding: WorkBinding,
        template: &'a ScoreTemplate,
        terms: &SettlementParameters,
    ) -> Replay<'a> {
        assert_eq!(header.height, parent.height() + 1);
        Replay {
            binding,
            template,
            parent: parent.ledger(),
            post_tx: parent.ledger(),
            terms: terms.mining,
            exposure: (0, 0),
            policy: terms.authority_policy(),
        }
    }

    /// Frame exact signed bytes and run the mining action they carry.
    fn include_signed(
        parent: &SettledLedger,
        terms: &SettlementParameters,
        block: BlockContext,
        wire: &[u8],
        payout: Hash,
    ) -> (SettledLedger, Outcome) {
        let mut journal = parent.begin_height(terms, block).unwrap();
        let mut reader = nacre_codec::Reader::new(wire);
        let signed = nacre_ledger::SignedTx::read(&mut reader, terms.authority_policy()).unwrap();
        assert_eq!(reader.remaining(), 0);
        let authority = journal
            .include_transaction(&signed.request(net(), parent.state().base_rate))
            .unwrap();
        journal.execute_mining_grant().unwrap();
        let receipt = journal.receipts().last().unwrap().clone();
        assert_eq!(receipt.tx_id, authority.id());
        let header = preview(&journal, block, terms, payout, None);
        (finish(journal, &header, None).settled, receipt.outcome)
    }

    /// Fund, revoke and close one grant for the host's fresh key. The
    /// review is confirmed once, the confirmed Tx ID is the grant ID the host
    /// pins, and key reuse, refill and same-block use are refused.
    #[test]
    fn one_grant() {
        use super::super::grant::{GrantRefusal, Kind, Review, Terms, fingerprint};

        let table = ParameterTable::private_tiny();
        let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
        let required = terms.mining.required(0, 0).unwrap();
        let master = HybridSecretKey::from_seeds(&[7; 32], &[8; 32]).unwrap();
        let (payout, rule) = account(&master);
        let unfunded = starting_ledger(payout, rule);
        // mining key-create returns only the fresh public key.
        let identity = LockedIdentity::generate(PASSWORD).unwrap();
        let key = *identity.public_key();
        let mut record = Vec::new();
        identity.write_locked(&mut record).unwrap();
        drop(identity);
        let submit = |parent: &SettledLedger| Terms {
            net: net(),
            height: parent.height() + 1,
            owner: payout,
            lane: 0,
            nonce: parent.ledger().account(payout).unwrap().unwrap().lanes[0],
            max_base_fee: parent.state().base_rate,
            tip: 0,
            unit_limit: 500_000,
            valid_until: parent.height() + 1,
        };
        let limit = 2 * required;
        let setup = |parent: &SettledLedger,
                     host: &[u8; super::HYBRID_KEY_BYTES],
                     key: &[u8],
                     enrolled: &[Hash]| {
            Review::setup(
                parent.ledger(),
                &terms,
                submit(parent),
                host,
                key,
                limit,
                enrolled,
            )
        };

        // Fresh host key only: never the Master key, another key or an
        // earlier enrolment.
        let master_key = master.public_key().unwrap().to_nbe();
        let master_host: [u8; super::HYBRID_KEY_BYTES] = master_key.clone().try_into().unwrap();
        let mut other = key;
        other[1] ^= 1;
        assert_eq!(
            setup(&unfunded, &key, &master_key, &[]).err(),
            Some(GrantRefusal::NotFresh)
        );
        assert_eq!(
            setup(&unfunded, &key, &other, &[]).err(),
            Some(GrantRefusal::NotFresh)
        );
        assert_eq!(
            setup(&unfunded, &master_host, &master_key, &[]).err(),
            Some(GrantRefusal::KeyReuse)
        );
        assert_eq!(
            setup(&unfunded, &key, &key, &[fingerprint(&key)]).err(),
            Some(GrantRefusal::KeyReuse)
        );
        let stale = Terms {
            nonce: 1,
            ..submit(&unfunded)
        };
        assert_eq!(
            Review::setup(unfunded.ledger(), &terms, stale, &key, &key, limit, &[]).err(),
            Some(GrantRefusal::Stale)
        );
        assert_eq!(
            Review::setup(
                unfunded.ledger(),
                &terms,
                submit(&unfunded),
                &key,
                &key,
                110_000_000,
                &[]
            )
            .err(),
            Some(GrantRefusal::Funds)
        );

        // A declined confirmation consumes the review and signs nothing.
        let declined = setup(&unfunded, &key, &key, &[])
            .unwrap()
            .confirm(|_| Err(GrantRefusal::Invalid));
        assert_eq!(declined.err(), Some(GrantRefusal::Invalid));
        let review = setup(&unfunded, &key, &key, &[]).unwrap();
        let Kind::Setup { deposit, .. } = review.kind() else {
            panic!("setup review");
        };
        assert!(deposit > 0);
        let mut shown = Vec::new();
        let confirmed = review
            .confirm(|text| {
                shown.push(text.to_owned());
                Ok::<_, GrantRefusal>(())
            })
            .unwrap();
        assert_eq!(shown.len(), 1, "42 is confirmed once");
        for expected in [
            "tag 42".to_owned(),
            format!("Non-replenishing limit: {limit}"),
            format!("Storage deposit: {deposit}"),
            "Only this wallet can revoke or close it.".to_owned(),
        ] {
            assert!(shown[0].contains(&expected), "{expected} in {}", shown[0]);
        }
        let id = confirmed.id();
        assert_eq!(id, h(HashContext::Tx, confirmed.core()));
        let witness = master.sign(&confirmed.message().unwrap()).unwrap();
        let wire = confirmed.finish(witness).unwrap();
        let (funded, outcome) =
            include_signed(&unfunded, &terms, context([31; 32], false), &wire, payout);
        assert_eq!(outcome, Outcome::Success);
        let entry = funded.ledger().mining_grant(payout).unwrap().unwrap();
        assert_eq!(
            (entry.id, entry.limit, entry.free, entry.locked, entry.key),
            (id, limit, limit, 0, key)
        );
        let owner = |ledger: &SettledLedger| ledger.ledger().account(payout).unwrap().unwrap();
        assert_eq!(owner(&funded).locked_deposit, deposit);

        // The bound Tx ID pins the signer to this grant.
        let pin = GrantPin::configure(&key, net(), payout, id, funded.ledger()).unwrap();
        assert_eq!(
            GrantPin::configure(&key, net(), payout, [5; 32], funded.ledger()).err(),
            Some(Refusal::WrongGrant)
        );
        // A grant never refills, even with the same fresh key.
        assert_eq!(
            setup(&funded, &key, &key, &[]).err(),
            Some(GrantRefusal::Refill)
        );
        // Same-block use: the parent must already hold the grant.
        assert_eq!(
            pin.check_amount(unfunded.ledger(), funded.ledger(), required),
            Err(Refusal::MissingGrant)
        );
        assert_eq!(
            pin.check_amount(funded.ledger(), funded.ledger(), required),
            Ok(())
        );
        // Nothing to close for a different grant.
        assert_eq!(
            Review::close(funded.ledger(), &terms, submit(&funded), [5; 32]).err(),
            Some(GrantRefusal::NoGrant)
        );

        // Back one candidate so principal is locked.
        let block = context([32; 32], true);
        let journal = funded.begin_height(&terms, block).unwrap();
        let header = preview(&journal, block, &terms, payout, Some(id));
        assert_eq!(header.bond, required);
        let current = binding(&funded, block.parent, [9; 32]);
        let template = score_template(&header);
        let replay = Replay {
            binding: current,
            template: &template,
            parent: funded.ledger(),
            post_tx: journal.ledger(),
            terms: terms.mining,
            exposure: journal.score_exposure(),
            policy: terms.authority_policy(),
        };
        let mut signer = backing::Signer::locked(
            LockedIdentity::read_locked(record.as_slice()).unwrap(),
            pin.clone(),
        )
        .unwrap();
        signer.enable(PASSWORD, funded.ledger()).unwrap();
        let signed = signer
            .attest(current, &header, &replay, &mut allowance(1))
            .unwrap();
        let proof = verify_mining_score(
            replay.parent,
            replay.post_tx,
            net(),
            &template.encode_to_vec(),
            signed.score_auth.as_ref().unwrap().as_slice(),
            replay.policy,
        )
        .unwrap();
        let locked = finish(journal, &signed, Some(&proof)).settled;
        let h = locked.height();
        let entry = locked.ledger().mining_grant(payout).unwrap().unwrap();
        assert_eq!((entry.free, entry.locked), (limit - required, required));

        // Revoke while locked: free principal stops backing at once.
        let review = Review::close(locked.ledger(), &terms, submit(&locked), id).unwrap();
        assert_eq!(
            review.kind(),
            Kind::Revoke {
                grant: id,
                free: limit - required,
                locked: required
            }
        );
        assert!(review.text().contains("plus 25"));
        let confirmed = review.confirm(|_| Ok::<_, GrantRefusal>(())).unwrap();
        let witness = master.sign(&confirmed.message().unwrap()).unwrap();
        let (revoked, outcome) = include_signed(
            &locked,
            &terms,
            context(signed.id(), false),
            &confirmed.finish(witness).unwrap(),
            payout,
        );
        assert_eq!(outcome, Outcome::Success);
        let entry = revoked.ledger().mining_grant(payout).unwrap().unwrap();
        assert!(entry.revoked);
        assert_eq!(entry.locked, required);
        assert_eq!(
            pin.check_amount(revoked.ledger(), revoked.ledger(), 1),
            Err(Refusal::Revoked)
        );
        // Each newly bound parent rechecks the pin. A usable grant
        // keeps the key open and revocation locks it. The bond is checked
        // per candidate instead.
        let at = |fork| At {
            network: net().network_id(),
            fork,
            height: 0,
            block_id: ZERO,
        };
        let fork = net().fork_id();
        // Seeds from the host's OS-protected store open the same pinned
        // signer without the password; a revoked grant refuses them too.
        let stored = LockedIdentity::read_locked(record.as_slice())
            .unwrap()
            .seeds(PASSWORD)
            .unwrap();
        let mut sealed = HostSigner::unlock_sealed(
            LockedIdentity::read_locked(record.as_slice()).unwrap(),
            pin.clone(),
            stored.expose(),
            locked.ledger(),
        )
        .unwrap();
        assert!(sealed.enable().is_ok());
        assert_eq!(
            sealed.public_key(),
            Some(
                &LockedIdentity::read_locked(record.as_slice())
                    .unwrap()
                    .public_key()[..]
            )
        );
        assert!(
            HostSigner::unlock_sealed(
                LockedIdentity::read_locked(record.as_slice()).unwrap(),
                pin.clone(),
                stored.expose(),
                revoked.ledger(),
            )
            .is_err()
        );
        assert!(
            HostSigner::unlock_sealed(
                LockedIdentity::read_locked(record.as_slice()).unwrap(),
                pin.clone(),
                &[7; SEALED_BYTES],
                locked.ledger(),
            )
            .is_err()
        );
        let mut open = HostSigner::unlock(
            LockedIdentity::read_locked(record.as_slice()).unwrap(),
            pin.clone(),
            PASSWORD,
            locked.ledger(),
        )
        .unwrap();
        assert_eq!(open.recheck(at(fork), locked.ledger()), Ok(()));
        assert!(open.enable().is_ok());
        assert_eq!(
            open.recheck(at(fork), revoked.ledger()),
            Err(SignerRefusal::Grant(BackingRefusal::Revoked))
        );
        assert!(open.enable().is_err(), "revocation locks the key");
        assert_eq!(
            pin.check_bound(at(fork + 1), locked.ledger()),
            Err(Refusal::WrongGrant)
        );
        let mut stale_epoch = locked.ledger().clone();
        let mut owner_entry = stale_epoch.account(payout).unwrap().unwrap();
        owner_entry.auth_epoch += 1;
        stale_epoch.update_account(payout, owner_entry).unwrap();
        assert_eq!(
            pin.check_bound(at(fork), &stale_epoch),
            Err(Refusal::StaleEpoch)
        );
        assert_eq!(
            Review::close(revoked.ledger(), &terms, submit(&revoked), id).err(),
            Some(GrantRefusal::Pending)
        );

        // The lock returns at h+25. Only then does the final close return
        // principal and deposit.
        let mut parent = revoked;
        while parent.height() < h + 25 {
            let block = context([33; 32], false);
            let journal = parent.begin_height(&terms, block).unwrap();
            let header = preview(&journal, block, &terms, payout, None);
            parent = finish(journal, &header, None).settled;
            let entry = parent.ledger().mining_grant(payout).unwrap().unwrap();
            if parent.height() < h + 25 {
                assert_eq!(entry.locked, required, "at {}", parent.height());
                assert_eq!(
                    Review::close(parent.ledger(), &terms, submit(&parent), id).err(),
                    Some(GrantRefusal::Pending)
                );
            } else {
                assert_eq!((entry.free, entry.locked), (limit, 0));
            }
        }
        let review = Review::close(parent.ledger(), &terms, submit(&parent), id).unwrap();
        assert_eq!(
            review.kind(),
            Kind::Close {
                grant: id,
                returned: limit + deposit
            }
        );
        let before = owner(&parent);
        let confirmed = review.confirm(|_| Ok::<_, GrantRefusal>(())).unwrap();
        let witness = master.sign(&confirmed.message().unwrap()).unwrap();
        let (closed, outcome) = include_signed(
            &parent,
            &terms,
            context([34; 32], false),
            &confirmed.finish(witness).unwrap(),
            payout,
        );
        assert_eq!(outcome, Outcome::Success);
        assert!(closed.ledger().mining_grant(payout).unwrap().is_none());
        let after = owner(&closed);
        assert_eq!(after.locked_deposit, before.locked_deposit - deposit);
        assert!(after.balance + 500_000 >= before.balance + limit + deposit);
        assert_eq!(
            pin.check_amount(closed.ledger(), closed.ledger(), 1),
            Err(Refusal::MissingGrant)
        );
        // The closed key is never enrolled again.
        assert_eq!(
            setup(&closed, &key, &key, &[fingerprint(&key)]).err(),
            Some(GrantRefusal::KeyReuse)
        );
        assert!(
            setup(&closed, &key, &key, &[]).is_ok(),
            "only the host record knows the old key"
        );
        assert_eq!(
            pin.check_bound(at(fork), closed.ledger()),
            Err(Refusal::MissingGrant)
        );
        // A replacement grant is never the pinned one, even with this key.
        let confirmed = setup(&closed, &key, &key, &[])
            .unwrap()
            .confirm(|_| Ok::<_, GrantRefusal>(()))
            .unwrap();
        let witness = master.sign(&confirmed.message().unwrap()).unwrap();
        let (replaced, outcome) = include_signed(
            &closed,
            &terms,
            context([35; 32], false),
            &confirmed.finish(witness).unwrap(),
            payout,
        );
        assert_eq!(outcome, Outcome::Success);
        let replacement = replaced.ledger().mining_grant(payout).unwrap().unwrap();
        assert_ne!(replacement.id, id);
        assert_eq!(replacement.key, key);
        assert_eq!(
            pin.check_bound(at(fork), replaced.ledger()),
            Err(Refusal::WrongGrant)
        );
    }
}
