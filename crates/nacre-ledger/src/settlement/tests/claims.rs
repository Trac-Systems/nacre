//! Founding-profile session claim permissions through the real journal:
//! an expired escrow refund, a due stake withdrawal, a name renewal and a
//! tab redemption, each signed by a revocable session key. The rule fixes
//! every payee; amounts count only on that session's own ring. A revoked
//! mining grant returns to its owner once its last lock clears.

use nacre_codec::{BoundedBytes, Encode, Hash, HashContext, List, SortedSet, h};
use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
use nacre_rules::{ParameterTable, SafetyMoney};

use super::*;
use crate::{
    AccountSigningContext, AssetLimit, AuthRule, AuthorityPolicy, ESCROW_REFUND, NAME_RENEW, Proof,
    Ring, STAKE_WITHDRAW, SessionEntry, SessionGrant, Signer, TAB_REDEEM, TrainingAttempt,
    TransactionRequest, TxParticipant, TxSender,
    objects::{Stored, Tab},
};

const START: u64 = 10_063;
const BALANCE: u128 = 1_000_000_000_000;
/// The session holder, a third party and an arbiter or client.
const HOLDER: u8 = 1;
const OTHER: u8 = 3;
const THIRD: u8 = 5;
const SESSION: u8 = 41;
const LANE: u16 = 1;

fn key(seed: u8) -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap()
}

fn rule(seed: u8) -> AuthRule {
    AuthRule::Single(Box::new(key(seed).public_key().unwrap()))
}

fn account(seed: u8) -> Hash {
    h(HashContext::Account, &rule(seed).encode_to_vec())
}

fn net() -> Net {
    Net::new(1, 0).unwrap()
}

fn founding() -> SettlementParameters {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap()
}

fn grant(actions: u64, expiry: u64, limit: u128, recipients: Option<Vec<Hash>>) -> SessionGrant {
    SessionGrant {
        key: Box::new(key(SESSION).public_key().unwrap()),
        co_key: None,
        expiry_height: expiry,
        max_per_day: List::new(vec![AssetLimit { asset: ZERO, limit }]).unwrap(),
        recipients: recipients.map(|mut list| {
            list.sort_unstable();
            SortedSet::new(list).unwrap()
        }),
        actions,
        lane: LANE,
        calls: SortedSet::new(vec![]).unwrap(),
    }
}

struct Chain {
    terms: SettlementParameters,
    parent: SettledLedger,
}

impl Chain {
    /// Three funded Master accounts at START−1. The holder also has session
    /// key 0 under `grant` when given; `extra` adds objects before the
    /// supply is counted.
    fn new(grant: Option<SessionGrant>, extra: impl FnOnce(&mut Ledger, u128)) -> Self {
        Self::with_terms(founding(), grant, extra)
    }

    fn with_terms(
        terms: SettlementParameters,
        grant: Option<SessionGrant>,
        extra: impl FnOnce(&mut Ledger, u128),
    ) -> Self {
        let mut ledger = Ledger::new();
        ledger.bind_safety(terms.safety().copied()).unwrap();
        for seed in [HOLDER, OTHER, THIRD] {
            let mut body = Account::with_balance(BALANCE);
            body.auth = Some(rule(seed));
            ledger
                .insert(
                    LedgerKey::Account(account(seed)),
                    LedgerLeaf::Account(Box::new(body)),
                )
                .unwrap();
        }
        if let Some(grant) = grant {
            grant.validate(START, terms.authority_policy()).unwrap();
            let holder = account(HOLDER);
            let entry = SessionEntry {
                depositor: holder,
                rate: terms.deposit_rate,
                deposit: 0,
                epoch: 0,
                grant,
                spent: List::new(vec![Ring::default()]).unwrap(),
            };
            let entry = SessionEntry {
                deposit: entry.required_deposit().unwrap(),
                ..entry
            };
            let mut body = ledger.account(holder).unwrap().unwrap();
            body.session_key_next_id = 1;
            body.session_count = 1;
            body.balance -= entry.deposit;
            body.locked_deposit += entry.deposit;
            ledger.update_account(holder, body).unwrap();
            ledger.write_session(holder, 0, entry, false).unwrap();
        }
        extra(&mut ledger, terms.deposit_rate);
        let state = SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: ledger.outstanding().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: ZERO,
        };
        Self {
            terms,
            parent: SettledLedger::from_state(START - 1, 0, state, ledger).unwrap(),
        }
    }

    fn block(&self) -> BlockContext {
        BlockContext {
            net: net(),
            genesis: ZERO,
            parent: [31; 32],
            pool: [33; 32],
            kind: BlockKind::Ordinary(TrainingAttempt {
                net: net(),
                anchor: [31; 32],
                start: self.parent.height() + 1,
                trial: 0,
            }),
        }
    }

    fn policy(&self) -> AuthorityPolicy {
        self.terms.authority_policy()
    }

    fn walk_to(&mut self, height: u64) {
        while self.parent.height() < height {
            let journal = self.parent.begin_height(&self.terms, self.block()).unwrap();
            self.parent = journal
                .close_fixture(closing(&[], PRODUCER))
                .unwrap()
                .settled;
        }
    }

    /// Include and execute one sole action at the next height. Inclusion
    /// errors leave the chain unchanged; otherwise the height closes.
    fn run(&mut self, sender: u8, signer: Signer, action: &[u8]) -> Result<Outcome, Error> {
        let account = account(sender);
        let lane = if matches!(signer, Signer::Master) {
            0
        } else {
            LANE
        };
        let nonce = self
            .parent
            .ledger()
            .account(account)
            .unwrap()
            .unwrap()
            .lanes[usize::from(lane)];
        let height = self.parent.height() + 1;
        let mut core = 3u16.encode_to_vec();
        1u32.encode(&mut core);
        0u32.encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account,
                lane,
                nonce,
                initial: None,
            },
            signer: signer.clone(),
        }
        .encode_with_caps(self.policy().caps, &mut core)
        .unwrap();
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        2_000_000u64.encode(&mut core);
        height.encode(&mut core);
        core.extend([0, 1]); // No sponsor, one action.
        core.extend_from_slice(action);
        core.push(0); // Empty memo.
        let signing = AccountSigningContext::from_transaction_core(
            net(),
            SigningPurpose::Tx,
            SigningPurpose::Tx.signer_role(),
            account,
            &core,
            self.policy(),
        )
        .unwrap();
        let seed = if matches!(signer, Signer::Master) {
            sender
        } else {
            SESSION
        };
        let proof = Proof::new(vec![key(seed).sign(signing.message()).unwrap()]).unwrap();
        let mut journal = self.parent.begin_height(&self.terms, self.block()).unwrap();
        match journal.include_transaction(&TransactionRequest {
            net: net(),
            core: &core,
            sender_proof: &proof,
            payer_proof: None,
            base_rate: 1,
        }) {
            Ok(_) => {}
            Err(SettlementError::Ledger(error)) => return Err(error),
            Err(error) => panic!("unexpected inclusion error {error:?}"),
        }
        if matches!(action.first(), Some(42 | 43)) {
            journal.execute_mining_grant().unwrap();
        } else {
            journal.execute_actions().unwrap();
        }
        let outcome = journal.receipts()[0].outcome;
        self.parent = journal
            .close_fixture(closing(&[], PRODUCER))
            .unwrap()
            .settled;
        Ok(outcome)
    }

    fn spendable(&self, seed: u8) -> u128 {
        self.parent.ledger().spendable(account(seed)).unwrap()
    }

    /// The NACRE the holder's session ring still allows at the next height.
    fn remaining(&self) -> u128 {
        self.parent
            .ledger()
            .session(account(HOLDER), 0)
            .unwrap()
            .unwrap()
            .remaining(self.parent.height() + 1, ZERO)
            .unwrap()
    }

    /// Delete the holder's session key 0 under Master (tag 4).
    fn revoke(&mut self) {
        let mut action = vec![4];
        account(HOLDER).encode(&mut action);
        0u32.encode(&mut action);
        assert_eq!(
            self.run(HOLDER, Signer::Master, &action),
            Ok(Outcome::Success)
        );
    }
}

fn escrows(ledger: &Ledger) -> Vec<Hash> {
    ledger
        .keys()
        .filter_map(|key| match key {
            LedgerKey::Escrow(id) => Some(id),
            _ => None,
        })
        .collect()
}

fn stakes(ledger: &Ledger) -> Vec<Hash> {
    ledger
        .keys()
        .filter_map(|key| match key {
            LedgerKey::Stake(id) => Some(id),
            _ => None,
        })
        .collect()
}

fn session() -> Signer {
    Signer::Session { key_id: 0 }
}

fn id_action(tag: u8, id: Hash) -> Vec<u8> {
    let mut action = vec![tag];
    id.encode(&mut action);
    action
}

fn permission_denied() -> Error {
    Error::InvalidValue("session lane or action permission")
}

const LIMIT: u128 = 10_000_000_000;

#[test]
fn only_the_founding_profile_grants_claim_permissions() {
    let founding = founding().authority_policy();
    let plain = AuthorityPolicy {
        safety: false,
        ..founding
    };
    for bit in [
        ESCROW_REFUND,
        STAKE_WITHDRAW,
        NAME_RENEW,
        TAB_REDEEM,
        45,
        55,
    ] {
        let claim = grant(1 << bit, START + 100, LIMIT, None);
        claim.validate(START, founding).unwrap();
        assert_eq!(
            claim.validate(START, plain).unwrap_err(),
            Error::InvalidValue("session grant constraints"),
            "bit {bit}"
        );
    }
    // Register, transfer, retarget, stake, unstake and early release stay
    // outside every session grant.
    for bit in [14, 25, 26, 28, 30, 31, 43, 44, 46] {
        assert!(
            grant(1 << bit, START + 100, LIMIT, None)
                .validate(START, founding)
                .is_err(),
            "bit {bit}"
        );
    }
}

/// An escrow from the holder to OTHER with THIRD as arbiter.
fn escrow_chain(grant: Option<SessionGrant>) -> (Chain, Hash, u64) {
    let mut chain = Chain::new(grant, |_, _| {});
    let deadline = START + 5;
    let mut open = vec![13];
    ZERO.encode(&mut open);
    5_000_000u128.encode(&mut open);
    account(OTHER).encode(&mut open);
    account(THIRD).encode(&mut open);
    deadline.encode(&mut open);
    assert_eq!(
        chain.run(HOLDER, Signer::Master, &open),
        Ok(Outcome::Success)
    );
    let id = escrows(chain.parent.ledger())[0];
    (chain, id, deadline)
}

#[test]
fn session_refunds_an_expired_escrow_to_its_creator_only() {
    let refund = 1 << ESCROW_REFUND;
    let (mut chain, id, deadline) = escrow_chain(Some(grant(refund, START + 100, LIMIT, None)));
    let action = id_action(15, id);
    // Before the deadline a session refund reverts; the payee's and the
    // arbiter's early refund stays Master.
    assert_eq!(
        chain.run(HOLDER, session(), &action),
        Ok(Outcome::Reverted(0))
    );
    chain.walk_to(deadline - 1);
    let creator = chain.spendable(HOLDER);
    let ring = chain.remaining();
    assert_eq!(chain.run(HOLDER, session(), &action), Ok(Outcome::Success));
    // The creator receives the principal and its storage deposit back,
    // less only the fee, which is the only debit on the ring.
    let receipt_fee = ring - chain.remaining();
    assert!(receipt_fee > 0);
    assert!(chain.spendable(HOLDER) > creator + 5_000_000 - receipt_fee - 1);
    assert_eq!(escrows(chain.parent.ledger()).len(), 0);

    // Without the bit the same refund is refused at inclusion.
    let (mut chain, id, deadline) = escrow_chain(Some(grant(1 << 12, START + 100, LIMIT, None)));
    chain.walk_to(deadline - 1);
    assert_eq!(
        chain.run(HOLDER, session(), &id_action(15, id)),
        Err(permission_denied())
    );
    // The Master refund after the deadline still works.
    assert_eq!(
        chain.run(HOLDER, Signer::Master, &id_action(15, id)),
        Ok(Outcome::Success)
    );
}

#[test]
fn revoked_or_expired_claim_sessions_are_refused() {
    let refund = 1 << ESCROW_REFUND;
    let (mut chain, id, deadline) = escrow_chain(Some(grant(refund, START + 100, LIMIT, None)));
    chain.walk_to(deadline - 1);
    chain.revoke();
    assert_eq!(
        chain.run(HOLDER, session(), &id_action(15, id)),
        Err(Error::InvalidValue("missing session grant"))
    );
    let (mut chain, id, deadline) = escrow_chain(Some(grant(refund, START + 4, LIMIT, None)));
    chain.walk_to(deadline - 1);
    assert_eq!(
        chain.run(HOLDER, session(), &id_action(15, id)),
        Err(Error::InvalidValue("session expired"))
    );
}

#[test]
fn a_third_party_session_refund_still_pays_the_creator_in_scope() {
    // OTHER opens the escrow; the holder's session refunds it after the
    // deadline. The payee is OTHER, which the recipient scope must allow.
    for (recipients, expected) in [
        (Some(vec![account(THIRD)]), Outcome::Reverted(0)),
        (None, Outcome::Success),
    ] {
        let mut chain = Chain::new(
            Some(grant(1 << ESCROW_REFUND, START + 100, LIMIT, recipients)),
            |_, _| {},
        );
        let deadline = START + 3;
        let mut open = vec![13];
        ZERO.encode(&mut open);
        7_000_000u128.encode(&mut open);
        account(HOLDER).encode(&mut open);
        account(THIRD).encode(&mut open);
        deadline.encode(&mut open);
        assert_eq!(
            chain.run(OTHER, Signer::Master, &open),
            Ok(Outcome::Success)
        );
        let id = escrows(chain.parent.ledger())[0];
        chain.walk_to(deadline);
        let creator = chain.spendable(OTHER);
        assert_eq!(
            chain.run(HOLDER, session(), &id_action(15, id)),
            Ok(expected)
        );
        if expected == Outcome::Success {
            assert!(chain.spendable(OTHER) >= creator + 7_000_000);
        } else {
            assert_eq!(chain.spendable(OTHER), creator);
        }
    }
}

#[test]
fn a_payee_session_cannot_refund_early_but_its_master_can() {
    // OTHER funds an escrow to the holder. Before the deadline the payee's
    // session refund reverts; the payee's Master refund succeeds.
    let mut chain = Chain::new(
        Some(grant(1 << ESCROW_REFUND, START + 100, LIMIT, None)),
        |_, _| {},
    );
    let mut open = vec![13];
    ZERO.encode(&mut open);
    7_000_000u128.encode(&mut open);
    account(HOLDER).encode(&mut open);
    account(THIRD).encode(&mut open);
    (START + 50).encode(&mut open);
    assert_eq!(
        chain.run(OTHER, Signer::Master, &open),
        Ok(Outcome::Success)
    );
    let id = escrows(chain.parent.ledger())[0];
    assert_eq!(
        chain.run(HOLDER, session(), &id_action(15, id)),
        Ok(Outcome::Reverted(0))
    );
    let creator = chain.spendable(OTHER);
    assert_eq!(
        chain.run(HOLDER, Signer::Master, &id_action(15, id)),
        Ok(Outcome::Success)
    );
    assert!(chain.spendable(OTHER) >= creator + 7_000_000);
}

#[test]
fn session_withdraws_only_its_owners_due_stake() {
    let mut chain = Chain::new(
        Some(grant(1 << STAKE_WITHDRAW, START + 100, LIMIT, None)),
        |_, _| {},
    );
    let mut stake = vec![25, 0];
    9_000_000u128.encode(&mut stake);
    1u64.encode(&mut stake);
    assert_eq!(
        chain.run(HOLDER, Signer::Master, &stake),
        Ok(Outcome::Success)
    );
    let id = stakes(chain.parent.ledger())[0];
    let withdraw = id_action(27, id);
    // Not yet released: the withdrawal reverts. Exit stays Master only.
    assert_eq!(
        chain.run(HOLDER, session(), &withdraw),
        Ok(Outcome::Reverted(0))
    );
    assert_eq!(
        chain.run(HOLDER, session(), &id_action(26, id)),
        Err(permission_denied())
    );
    assert_eq!(
        chain.run(HOLDER, Signer::Master, &id_action(26, id)),
        Ok(Outcome::Success)
    );
    chain.walk_to(chain.parent.height() + 1);
    let before = chain.spendable(HOLDER);
    let ring = chain.remaining();
    assert_eq!(
        chain.run(HOLDER, session(), &withdraw),
        Ok(Outcome::Success)
    );
    let fee = ring - chain.remaining();
    assert!(chain.spendable(HOLDER) >= before + 9_000_000 - fee);
    assert_eq!(stakes(chain.parent.ledger()).len(), 0);
}

#[test]
fn another_accounts_session_cannot_withdraw_a_stake() {
    let mut chain = Chain::new(
        Some(grant(1 << STAKE_WITHDRAW, START + 100, LIMIT, None)),
        |_, _| {},
    );
    let mut stake = vec![25, 0];
    9_000_000u128.encode(&mut stake);
    1u64.encode(&mut stake);
    assert_eq!(
        chain.run(OTHER, Signer::Master, &stake),
        Ok(Outcome::Success)
    );
    let id = stakes(chain.parent.ledger())[0];
    assert_eq!(
        chain.run(OTHER, Signer::Master, &id_action(26, id)),
        Ok(Outcome::Success)
    );
    chain.walk_to(chain.parent.height() + 1);
    // The owner, not the signing session, is the only payee.
    assert_eq!(
        chain.run(HOLDER, session(), &id_action(27, id)),
        Ok(Outcome::Reverted(0))
    );
    assert_eq!(stakes(chain.parent.ledger()).len(), 1);
}

fn name_action(tag: u8, name: &str, tail: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut action = vec![tag];
    nacre_codec::BoundedString::<63>::new(name.into())
        .unwrap()
        .encode(&mut action);
    tail(&mut action);
    action
}

#[test]
fn session_renews_its_own_name_and_counts_the_burn() {
    let mut chain = Chain::new(
        Some(grant(1 << NAME_RENEW, START + 100, LIMIT, None)),
        |_, _| {},
    );
    let register = name_action(28, "holder-name", |v| v.push(1));
    assert_eq!(
        chain.run(HOLDER, Signer::Master, &register),
        Ok(Outcome::Success)
    );
    let renew = name_action(29, "holder-name", |v| v.push(2));
    let ring = chain.remaining();
    assert_eq!(chain.run(HOLDER, session(), &renew), Ok(Outcome::Success));
    // Rent for two years of a name longer than six bytes, plus the fee.
    let rent = 2 * 10u128.pow(6);
    assert!(ring - chain.remaining() >= rent);
    // A ring below the rent reverts; register, transfer and retarget stay
    // Master.
    let mut small = Chain::new(
        Some(grant(1 << NAME_RENEW, START + 100, rent, None)),
        |_, _| {},
    );
    assert_eq!(
        small.run(HOLDER, Signer::Master, &register),
        Ok(Outcome::Success)
    );
    assert_eq!(
        small.run(HOLDER, session(), &renew),
        Ok(Outcome::Reverted(0))
    );
    for action in [
        name_action(28, "other-name", |v| v.push(1)),
        name_action(30, "holder-name", |v| account(OTHER).encode(v)),
        name_action(31, "holder-name", |v| account(OTHER).encode(v)),
    ] {
        assert_eq!(
            chain.run(HOLDER, session(), &action),
            Err(permission_denied())
        );
    }
    // Another owner's name cannot be renewed by this session.
    assert_eq!(
        chain.run(
            OTHER,
            Signer::Master,
            &name_action(28, "other-name", |v| v.push(1))
        ),
        Ok(Outcome::Success)
    );
    assert_eq!(
        chain.run(
            HOLDER,
            session(),
            &name_action(29, "other-name", |v| v.push(1))
        ),
        Ok(Outcome::Reverted(0))
    );
}

/// A tab from THIRD to `provider`, inserted with its storage deposit.
fn tab(provider: Hash, total_key: &HybridSecretKey) -> impl FnOnce(&mut Ledger, u128) {
    let public = total_key.public_key().unwrap().to_nbe();
    move |ledger, rate| {
        let client = account(THIRD);
        let entry = Stored::new(
            client,
            Tab {
                client,
                provider,
                deposit: 50_000_000,
                expiry: START + 4,
                total_key: BoundedBytes::new(public).unwrap(),
            },
            0,
            rate,
        )
        .unwrap();
        let mut body = ledger.account(client).unwrap().unwrap();
        body.balance -= entry.body.deposit + entry.deposit;
        body.locked_deposit += entry.deposit;
        ledger.update_account(client, body).unwrap();
        ledger
            .write_object(LedgerKey::Tab(TAB), LedgerLeaf::Tab(Box::new(entry)), false)
            .unwrap();
    }
}

const TAB: Hash = [0x7a; 32];

fn redeem(total_key: &HybridSecretKey, total: u128) -> Vec<u8> {
    let mut core = 1u16.encode_to_vec();
    1u32.encode(&mut core);
    0u32.encode(&mut core);
    TAB.encode(&mut core);
    3u64.encode(&mut core);
    total.encode(&mut core);
    let message = SigningMessage::from_core(net(), SigningPurpose::TabTotal, &core).unwrap();
    let witness = total_key.sign(&message).unwrap().to_nbe().unwrap();
    let mut action = vec![38];
    action.extend(core);
    BoundedBytes::<8192>::new(witness)
        .unwrap()
        .encode(&mut action);
    action
}

#[test]
fn provider_session_redeems_a_tab_and_only_the_provider_is_paid() {
    let total_key = key(61);
    // A restricted recipient list without the client: the client's
    // remainder is its own deposit returning, never a session payment.
    let scoped = Some(vec![account(OTHER)]);
    let mut chain = Chain::new(
        Some(grant(1 << TAB_REDEEM, START + 100, LIMIT, scoped)),
        tab(account(HOLDER), &total_key),
    );
    let provider = chain.spendable(HOLDER);
    let client = chain.spendable(THIRD);
    let ring = chain.remaining();
    assert_eq!(
        chain.run(HOLDER, session(), &redeem(&total_key, 20_000_000)),
        Ok(Outcome::Success)
    );
    let fee = ring - chain.remaining();
    assert_eq!(chain.spendable(HOLDER), provider + 20_000_000 - fee);
    assert!(chain.spendable(THIRD) >= client + 30_000_000);
    assert!(
        chain
            .parent
            .ledger()
            .get(&LedgerKey::Tab(TAB))
            .unwrap()
            .is_none()
    );

    // Without the bit, or at the deadline, nothing is paid.
    let mut chain = Chain::new(
        Some(grant(1 << 39, START + 100, LIMIT, None)),
        tab(account(HOLDER), &total_key),
    );
    assert_eq!(
        chain.run(HOLDER, session(), &redeem(&total_key, 20_000_000)),
        Err(permission_denied())
    );
    let mut chain = Chain::new(
        Some(grant(1 << TAB_REDEEM, START + 400, LIMIT, None)),
        tab(account(HOLDER), &total_key),
    );
    chain.walk_to(START + 4 + 143);
    assert_eq!(
        chain.run(HOLDER, session(), &redeem(&total_key, 20_000_000)),
        Ok(Outcome::Reverted(0))
    );
}

#[test]
fn a_session_of_a_non_provider_cannot_redeem() {
    let total_key = key(61);
    let mut chain = Chain::new(
        Some(grant(1 << TAB_REDEEM, START + 100, LIMIT, None)),
        tab(account(OTHER), &total_key),
    );
    let provider = chain.spendable(OTHER);
    assert_eq!(
        chain.run(HOLDER, session(), &redeem(&total_key, 20_000_000)),
        Ok(Outcome::Reverted(0))
    );
    assert_eq!(chain.spendable(OTHER), provider);
    // The provider's own Master redemption still works.
    assert_eq!(
        chain.run(OTHER, Signer::Master, &redeem(&total_key, 20_000_000)),
        Ok(Outcome::Success)
    );
    assert!(chain.spendable(OTHER) > provider);
}

const MINING: Hash = [12; 32];
const MINING_LIMIT: u128 = 50_000_000;

/// A holder grant with two score locks, returning at START+2 and START+4.
fn locked_grant(ledger: &mut Ledger, rate: u128) {
    let owner = account(HOLDER);
    let mining_key = key(71).public_key().unwrap();
    ledger
        .open_mining_grant(owner, MINING, &mining_key, MINING_LIMIT, rate)
        .unwrap();
    for (due, amount) in [(START + 2, 1_000), (START + 4, 2_000)] {
        let mut entry = ledger.mining_grant(owner).unwrap().unwrap();
        entry.free -= amount;
        entry.locked += amount;
        let event = nacre_rules::grants::GrantEvent {
            due,
            owner,
            grant_id: MINING,
            amount,
        };
        ledger.lock_mining_grant(entry, event).unwrap();
    }
}

fn mining(chain: &Chain) -> Option<crate::MiningGrantEntry> {
    chain.parent.ledger().mining_grant(account(HOLDER)).unwrap()
}

fn locked_deposit(chain: &Chain) -> u128 {
    let holder = chain.parent.ledger().account(account(HOLDER)).unwrap();
    holder.unwrap().locked_deposit
}

/// Revoke the holder grant at START under Master (43 with locks live).
fn revoked_chain(terms: SettlementParameters) -> Chain {
    let mut chain = Chain::with_terms(terms, None, locked_grant);
    assert_eq!(
        chain.run(HOLDER, Signer::Master, &id_action(43, MINING)),
        Ok(Outcome::Success)
    );
    let grant = mining(&chain).unwrap();
    assert!(grant.revoked);
    assert_eq!((grant.free, grant.locked), (MINING_LIMIT - 3_000, 3_000));
    chain
}

#[test]
fn revoked_grant_returns_to_its_owner_once_the_last_lock_clears() {
    let mut chain = revoked_chain(founding());
    // The first return leaves one lock live: the grant stays, revoked.
    chain.walk_to(START + 2);
    let grant = mining(&chain).unwrap();
    assert!(grant.revoked);
    assert_eq!((grant.free, grant.locked), (MINING_LIMIT - 2_000, 2_000));
    chain.walk_to(START + 3);
    let before = chain.parent.clone();
    let holder = chain.spendable(HOLDER);
    let others = [chain.spendable(OTHER), chain.spendable(THIRD)];
    let storage = locked_deposit(&chain);

    // The last return at START+4 closes it with no signature: free, the
    // returned lock and the storage deposit go to the recorded owner.
    let journal = chain
        .parent
        .begin_height(&chain.terms, chain.block())
        .unwrap();
    let closed = journal.close_fixture(closing(&[], PRODUCER)).unwrap();
    assert_eq!(
        closed.mining_effects,
        vec![MiningEffect::Closed {
            payout: account(HOLDER),
            grant: MINING,
            returned: MINING_LIMIT,
        }]
    );
    let kinds: Vec<_> = closed
        .wallet_events
        .iter()
        .filter(|event| event.account == account(HOLDER))
        .map(|event| (event.kind, event.id, event.amount))
        .collect();
    assert_eq!(
        kinds,
        [
            (WalletKind::GrantRelease, Some(MINING), 2_000),
            (WalletKind::GrantReturn, Some(MINING), MINING_LIMIT),
            (WalletKind::DepositReturn, Some(MINING), grant.deposit),
        ]
    );
    chain.parent = closed.settled;
    assert_eq!(mining(&chain), None);
    assert_eq!(
        chain.spendable(HOLDER),
        holder + MINING_LIMIT + grant.deposit
    );
    assert_eq!(locked_deposit(&chain), storage - grant.deposit);
    assert_eq!([chain.spendable(OTHER), chain.spendable(THIRD)], others);

    // Exactly once: later heights pay nothing more and a late Master
    // close finds no grant.
    chain.walk_to(START + 8);
    assert_eq!(
        chain.spendable(HOLDER),
        holder + MINING_LIMIT + grant.deposit
    );
    let paid = chain.spendable(HOLDER);
    let settled = chain.parent.ledger().root();
    assert_ne!(
        chain.run(HOLDER, Signer::Master, &id_action(43, MINING)),
        Ok(Outcome::Success)
    );
    assert!(chain.spendable(HOLDER) <= paid);

    // Branch-local: the checked parent is unchanged and replaying the same
    // heights from it reproduces the same state.
    assert_eq!(
        before.ledger().mining_grant(account(HOLDER)).unwrap(),
        Some(grant)
    );
    let mut replayed = Chain {
        terms: chain.terms,
        parent: before,
    };
    replayed.walk_to(START + 4);
    assert_eq!(mining(&replayed), None);
    replayed.walk_to(START + 8);
    assert_eq!(replayed.parent.ledger().root(), settled);
}

#[test]
fn an_unrevoked_grant_keeps_its_principal_after_the_last_return() {
    // A branch without the revocation keeps the whole grant free.
    let mut chain = Chain::new(None, locked_grant);
    chain.walk_to(START + 6);
    let grant = mining(&chain).unwrap();
    assert!(!grant.revoked);
    assert_eq!((grant.free, grant.locked), (MINING_LIMIT, 0));
}

#[test]
fn other_profiles_keep_the_second_master_close() {
    let revoke = |ledger: &mut Ledger, rate| {
        locked_grant(ledger, rate);
        let mut entry = ledger.mining_grant(account(HOLDER)).unwrap().unwrap();
        entry.revoked = true;
        ledger.write_mining_grant(account(HOLDER), entry).unwrap();
    };
    let mut chain = Chain::with_terms(crate::fixture_table::parameters(&[]), None, revoke);
    let holder = chain.spendable(HOLDER);
    chain.walk_to(START + 6);
    let grant = mining(&chain).unwrap();
    assert!(grant.revoked);
    assert_eq!((grant.free, grant.locked), (MINING_LIMIT, 0));
    assert_eq!(chain.spendable(HOLDER), holder);
}
