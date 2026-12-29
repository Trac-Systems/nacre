//! Test market: funded Master accounts and real settlement at chosen heights.
//!
//! Every state change runs the signed transaction through the ledger's own
//! inclusion and dispatch, so local reviews are checked against consensus.

use nacre_codec::{BoundedBytes, Encode, Hash, HashContext, Reader, VarU64, h};
use nacre_crypto::{HybridSecretKey, Net, PublicKey, SigningMessage, SigningPurpose};
use nacre_ledger::{
    Account, AuthRule, AuthorityPolicy, BlockContext, BlockKind, Ledger, LedgerKey, LedgerLeaf,
    Outcome, Proof, SettledLedger, SettlementParameters, SettlementState, SignedTx, Signer,
    TrainingAttempt, TxParticipant, TxSender,
};
use nacre_rules::ParameterTable;
use nacre_store::{Point, Release};

pub(in crate::local) const FUNDS: u128 = 10_000_000_000_000;
pub(in crate::local) const UNIT_LIMIT: u64 = 8_000_000;

/// 14 §1 test public key K(i): ML seed i, Ed seed i+1.
pub(in crate::local) fn key(i: u8) -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[i; 32], &[i + 1; 32]).unwrap()
}

pub(in crate::local) fn public(i: u8) -> PublicKey {
    key(i).public_key().unwrap()
}

pub(in crate::local) struct Party {
    pub(in crate::local) secret: HybridSecretKey,
    pub(in crate::local) rule: AuthRule,
    pub(in crate::local) account: Hash,
    pub(in crate::local) nonce: u64,
}

impl Party {
    fn new(i: u8) -> Self {
        let secret = key(i);
        let rule = AuthRule::Single(Box::new(secret.public_key().unwrap()));
        let account = h(HashContext::Account, &rule.encode_to_vec());
        Self {
            secret,
            rule,
            account,
            nonce: 0,
        }
    }
}

pub(in crate::local) struct Market {
    pub(in crate::local) terms: SettlementParameters,
    pub(in crate::local) policy: AuthorityPolicy,
    pub(in crate::local) net: Net,
    pub(in crate::local) ledger: Ledger,
    pub(in crate::local) owner: Party,
    pub(in crate::local) client: Party,
}

impl Market {
    /// Owner Single(K(1)) and a separate client Single(K(11)), both funded.
    pub(in crate::local) fn new() -> Self {
        Self::with_table(ParameterTable::default())
    }

    /// The same market under the founding table (16).
    pub(in crate::local) fn founding() -> Self {
        Self::with_table(ParameterTable::founding(nacre_rules::SafetyMoney::default()).unwrap())
    }

    fn with_table(table: ParameterTable) -> Self {
        let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
        let policy = AuthorityPolicy::from_table(&table).unwrap();
        let mut ledger = Ledger::new();
        let owner = Party::new(1);
        let client = Party::new(11);
        for party in [&owner, &client] {
            ledger
                .insert(
                    LedgerKey::Account(party.account),
                    LedgerLeaf::Account(Box::new(Account::with_balance(FUNDS))),
                )
                .unwrap();
        }
        Self {
            terms,
            policy,
            net: Net::new(4, 0).unwrap(),
            ledger,
            owner,
            client,
        }
    }

    fn party(&self, client: bool) -> &Party {
        if client { &self.client } else { &self.owner }
    }

    /// One Master action with no sponsor and an empty memo.
    pub(in crate::local) fn core(&self, client: bool, action: &[u8], valid_until: u64) -> Vec<u8> {
        let party = self.party(client);
        let installed = self
            .ledger
            .account(party.account)
            .unwrap()
            .is_some_and(|account| account.auth.is_some());
        let mut tx = self.policy.transaction_version().encode_to_vec();
        self.net.network_id().encode(&mut tx);
        self.net.fork_id().encode(&mut tx);
        TxSender {
            participant: TxParticipant {
                account: party.account,
                lane: 0,
                nonce: party.nonce,
                initial: (!installed).then(|| party.rule.clone()),
            },
            signer: Signer::Master,
        }
        .encode_with_caps(self.policy.caps, &mut tx)
        .unwrap();
        1u128.encode(&mut tx);
        0u128.encode(&mut tx);
        UNIT_LIMIT.encode(&mut tx);
        valid_until.encode(&mut tx);
        None::<TxParticipant>.encode(&mut tx);
        tx.push(1);
        tx.extend_from_slice(action);
        tx.push(0);
        tx
    }

    pub(in crate::local) fn sign(&self, client: bool, core: &[u8]) -> Vec<u8> {
        let version = self.policy.transaction_version();
        let message =
            SigningMessage::from_core_version(self.net, SigningPurpose::Tx, version, core).unwrap();
        let witness = self.party(client).secret.sign(&message).unwrap();
        let mut signed = version.encode_to_vec();
        signed.extend_from_slice(core);
        Proof::new(vec![witness]).unwrap().encode(&mut signed);
        signed.push(0);
        signed
    }

    /// The settled parent for a block at `height`.
    pub(in crate::local) fn parent(&self, height: u64) -> SettledLedger {
        SettledLedger::from_state(
            height - 1,
            0,
            SettlementState {
                ledger: self.ledger.root(),
                minimum: 1,
                supply: self.ledger.outstanding().unwrap(),
                epoch_supply: 0,
                tail: false,
                base_rate: 1,
                upgrade: [0; 32],
            },
            self.ledger.clone(),
        )
        .unwrap()
    }

    /// Settle one signed action at `height` and keep the resulting ledger.
    pub(in crate::local) fn apply(&mut self, height: u64, client: bool, action: &[u8]) -> Outcome {
        let core = self.core(client, action, height);
        let signed = self.sign(client, &core);
        let parent = self.parent(height);
        let context = BlockContext {
            net: self.net,
            genesis: [0; 32],
            parent: [0; 32],
            pool: [0; 32],
            kind: BlockKind::Ordinary(TrainingAttempt {
                net: self.net,
                anchor: [0; 32],
                start: height,
                trial: 0,
            }),
        };
        let mut journal = parent.begin_height(&self.terms, context).unwrap();
        let tx = SignedTx::read(&mut Reader::new(&signed), self.policy).unwrap();
        journal
            .include_transaction(&tx.request(self.net, 1))
            .unwrap();
        journal.execute_actions().unwrap();
        let outcome = journal.receipts().last().unwrap().outcome;
        self.ledger = journal.ledger().clone();
        if client {
            self.client.nonce += 1;
        } else {
            self.owner.nonce += 1;
        }
        outcome
    }

    /// Replace a party's Master rule with Single(K(i)) through tag 2.
    pub(in crate::local) fn rotate(&mut self, height: u64, client: bool, i: u8) -> Outcome {
        let secret = key(i);
        let rule = AuthRule::Single(Box::new(secret.public_key().unwrap()));
        let mut action = vec![2];
        rule.encode(&mut action);
        let outcome = self.apply(height, client, &action);
        if outcome == Outcome::Success {
            let party = if client {
                &mut self.client
            } else {
                &mut self.owner
            };
            party.secret = secret;
            party.rule = rule;
        }
        outcome
    }

    /// Use Single(K(i)) for later signatures without a ledger change.
    pub(in crate::local) fn rotate_secret(&mut self, client: bool, i: u8) {
        let party = if client {
            &mut self.client
        } else {
            &mut self.owner
        };
        party.secret = key(i);
        party.rule = AuthRule::Single(Box::new(party.secret.public_key().unwrap()));
    }

    /// The object ID that tag `tag` at action 0 creates in `space`.
    pub(in crate::local) fn created(
        &self,
        client: bool,
        action: &[u8],
        height: u64,
        space: u8,
    ) -> Hash {
        let core = self.core(client, action, height);
        nacre_state::object_id(&h(HashContext::Tx, &core), 0, 0, space)
    }
}

/// 14 §1 ProviderRegister/ProviderUpdate fields with the vector's public parts.
pub(in crate::local) fn provider_fields(tag: u8, peer: u8, signing: u8, stake: Hash) -> Vec<u8> {
    let mut action = vec![tag];
    ed_part(peer).encode(&mut action);
    action.extend_from_slice(&kem());
    BoundedBytes::<4096>::new(public(signing).to_nbe())
        .unwrap()
        .encode(&mut action);
    stake.encode(&mut action);
    action
}

/// The Ed25519 public bytes of K(i).
pub(in crate::local) fn ed_part(i: u8) -> Hash {
    let wire = public(i).to_nbe();
    wire[wire.len() - 32..].try_into().unwrap()
}

/// 09 then 00×31 for X25519, 00×1152 then 11×32 for the ML-KEM ek.
pub(in crate::local) fn kem() -> [u8; 1216] {
    let mut kem = [0; 1216];
    kem[0] = 9;
    kem[1184..].fill(0x11);
    kem
}

pub(in crate::local) fn stake_action(amount: u128, delay: u64) -> Vec<u8> {
    let mut action = vec![25];
    true.encode(&mut action);
    amount.encode(&mut action);
    delay.encode(&mut action);
    action
}

pub(in crate::local) fn release(net: Net, height: u64) -> Release {
    Release::new(
        net.network_id(),
        net.fork_id(),
        [height as u8; 32],
        Point {
            height,
            model: [0x5a; 32],
        },
    )
    .unwrap()
}

/// A signed Announcement core for `owner` under K(signing).
#[allow(clippy::too_many_arguments)]
pub(in crate::local) fn announcement(
    net: Net,
    owner: Hash,
    epoch: u64,
    peer: Hash,
    releases: &[Release],
    prices: [u128; 2],
    valid_until: u64,
    signing: u8,
) -> Vec<u8> {
    let mut core = 1u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    owner.encode(&mut core);
    epoch.encode(&mut core);
    peer.encode(&mut core);
    (releases.len() as u8).encode(&mut core);
    for release in releases {
        core.extend_from_slice(&release.encode());
    }
    prices[0].encode(&mut core);
    prices[1].encode(&mut core);
    128u32.encode(&mut core);
    64u32.encode(&mut core);
    0u32.encode(&mut core);
    valid_until.encode(&mut core);
    let message = SigningMessage::from_core(net, SigningPurpose::ProviderAnnounce, &core).unwrap();
    let witness = key(signing).sign(&message).unwrap().to_nbe().unwrap();
    VarU64(witness.len() as u64).encode(&mut core);
    core.extend_from_slice(&witness);
    core
}

fn witness(signing: u8, net: Net, purpose: SigningPurpose, core: &[u8]) -> Vec<u8> {
    let message = SigningMessage::from_core(net, purpose, core).unwrap();
    let mut sig = Vec::new();
    BoundedBytes::<8192>::new(key(signing).sign(&message).unwrap().to_nbe().unwrap())
        .unwrap()
        .encode(&mut sig);
    sig
}

/// One provider response fixture: the request, quote, generation and the
/// provider's signed receipt, as 14 §§3 and 5 frame them.
pub(in crate::local) struct Service {
    pub(in crate::local) request: Vec<u8>,
    pub(in crate::local) quote: Vec<u8>,
    pub(in crate::local) generation: Vec<u8>,
    pub(in crate::local) receipt: Vec<u8>,
    pub(in crate::local) receipt_sig: Vec<u8>,
}

pub(in crate::local) struct ServiceTerms {
    pub(in crate::local) peer: Hash,
    pub(in crate::local) limit: u32,
    pub(in crate::local) valid_until: u64,
}

impl Service {
    /// `output` IDs with reason byte `reason` for prompt `[7]`, max 4 tokens.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::local) fn new(
        net: Net,
        owner: Hash,
        epoch: u64,
        anchor: Hash,
        tab: Hash,
        seq: u64,
        output: &[u32],
        reason: u8,
        signing: u8,
        prices: [u128; 2],
        billed: Option<u128>,
    ) -> Self {
        Self::with_release(
            release(net, 12087),
            net,
            owner,
            epoch,
            anchor,
            tab,
            seq,
            output,
            reason,
            signing,
            prices,
            billed,
            ServiceTerms {
                peer: ed_part(3),
                limit: 4,
                valid_until: 12200,
            },
        )
    }

    /// The same fixture for an exact Release `r`, such as one on a test chain.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::local) fn with_release(
        r: Release,
        net: Net,
        owner: Hash,
        epoch: u64,
        anchor: Hash,
        tab: Hash,
        seq: u64,
        output: &[u32],
        reason: u8,
        signing: u8,
        prices: [u128; 2],
        billed: Option<u128>,
        terms: ServiceTerms,
    ) -> Self {
        Self::with_quote_releases(
            r,
            &[r],
            net,
            owner,
            epoch,
            anchor,
            tab,
            seq,
            output,
            reason,
            signing,
            prices,
            billed,
            terms,
        )
    }

    /// Build signed evidence against a quote containing several releases.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::local) fn with_quote_releases(
        r: Release,
        releases: &[Release],
        net: Net,
        owner: Hash,
        epoch: u64,
        anchor: Hash,
        tab: Hash,
        seq: u64,
        output: &[u32],
        reason: u8,
        signing: u8,
        prices: [u128; 2],
        billed: Option<u128>,
        terms: ServiceTerms,
    ) -> Self {
        let mut quote = 1u16.encode_to_vec();
        net.network_id().encode(&mut quote);
        net.fork_id().encode(&mut quote);
        owner.encode(&mut quote);
        epoch.encode(&mut quote);
        terms.peer.encode(&mut quote);
        let mut releases = releases.to_vec();
        releases.sort_by_key(Release::encode);
        (releases.len() as u8).encode(&mut quote);
        for release in releases {
            quote.extend_from_slice(&release.encode());
        }
        prices[0].encode(&mut quote);
        prices[1].encode(&mut quote);
        128u32.encode(&mut quote);
        64u32.encode(&mut quote);
        0u32.encode(&mut quote);
        terms.valid_until.encode(&mut quote);
        let mut request = 1u16.encode_to_vec();
        net.network_id().encode(&mut request);
        net.fork_id().encode(&mut request);
        tab.encode(&mut request);
        seq.encode(&mut request);
        owner.encode(&mut request);
        epoch.encode(&mut request);
        anchor.encode(&mut request);
        request.extend_from_slice(&r.encode());
        h(HashContext::ProviderQuote, &quote).encode(&mut request);
        VarU64(1).encode(&mut request);
        7u32.encode(&mut request);
        None::<Hash>.encode(&mut request);
        terms.limit.encode(&mut request);
        5_000_000u128.encode(&mut request);
        10_000_000u128.encode(&mut request);
        let mut generation = Vec::new();
        VarU64(output.len() as u64).encode(&mut generation);
        for id in output {
            id.encode(&mut generation);
        }
        reason.encode(&mut generation);
        let mut receipt = request[..10].to_vec();
        owner.encode(&mut receipt);
        epoch.encode(&mut receipt);
        anchor.encode(&mut receipt);
        receipt.extend_from_slice(&r.encode());
        tab.encode(&mut receipt);
        seq.encode(&mut receipt);
        h(HashContext::InferRequest, &request).encode(&mut receipt);
        h(HashContext::InferOutput, &generation).encode(&mut receipt);
        1u32.encode(&mut receipt);
        (output.len() as u32).encode(&mut receipt);
        prices[0].encode(&mut receipt);
        prices[1].encode(&mut receipt);
        billed
            .unwrap_or_else(|| nacre_ledger::service_cost(prices, 1, output.len()).unwrap())
            .encode(&mut receipt);
        let quote_sig = witness(signing, net, SigningPurpose::ProviderAnnounce, &quote);
        quote.extend_from_slice(&quote_sig);
        let receipt_sig = witness(signing, net, SigningPurpose::ProviderResponse, &receipt);
        Self {
            request,
            quote,
            generation,
            receipt,
            receipt_sig,
        }
    }

    /// ProviderDispute fields at output `position`.
    pub(in crate::local) fn dispute(&self, position: u32) -> Vec<u8> {
        let mut fields = self.receipt.clone();
        fields.extend_from_slice(&self.receipt_sig);
        fields.extend_from_slice(&self.request);
        fields.extend_from_slice(&self.quote);
        fields.extend_from_slice(&self.generation);
        position.encode(&mut fields);
        fields
    }

    /// The 14 §3 Response object: v, output and the signed receipt.
    pub(in crate::local) fn response(&self) -> Vec<u8> {
        let mut response = 1u16.encode_to_vec();
        response.extend_from_slice(&self.generation);
        response.extend_from_slice(&self.receipt);
        response.extend_from_slice(&self.receipt_sig);
        response
    }
}
